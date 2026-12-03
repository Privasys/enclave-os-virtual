// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessionrelay

// Serving wire version 2 (wirev2.go has its encodings and rules). Everything
// before the request envelope opens is answered in the clear; everything
// after it, the relay's own refusals included, is sealed.

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/Privasys/enclave-os-virtual/internal/edge"
)

// sealedRequests counts what each app still receives per wire version, so
// version 1 can be removed when nothing uses it. The host is the session's,
// which is always a loaded app's.
var sealedRequests = prometheus.NewCounterVec(
	prometheus.CounterOpts{
		Namespace: "enclave_os",
		Name:      "sealed_requests_total",
		Help:      "Sealed requests and WebSocket opens, by app host and wire version.",
	},
	[]string{"host", "wire"},
)

func init() { prometheus.MustRegister(sealedRequests) }

// v2Session is what a session needs to speak version 2.
type v2Session struct {
	keys     *v2Keys
	c2s, s2c cipher.AEAD
}

// enableV2 derives the version 2 keys of a session whose bootstrap presented
// an accepted voucher; voucherPayload is that voucher's raw payload. A
// session without one speaks version 1 only.
func (s *Session) enableV2(sessionID, shared, voucherPayload []byte) error {
	keys, err := newV2Keys(shared, sessionID, voucherPayload)
	if err != nil {
		return err
	}
	c2s, err := keys.aead(infoV2C2S)
	if err != nil {
		return err
	}
	s2c, err := keys.aead(infoV2S2C)
	if err != nil {
		return err
	}
	s.v2 = &v2Session{keys: keys, c2s: c2s, s2c: s2c}
	return nil
}

// useWire fixes the session's version at the first envelope it opens, and
// reports whether wire is that version. Caller holds m.mu.
func (s *Session) useWire(wire uint64) bool {
	if s.wire == 0 {
		s.wire = wire
	}
	if s.wire != wire {
		return false
	}
	sealedRequests.WithLabelValues(s.Host, strconv.FormatUint(wire, 10)).Inc()
	return true
}

type requestVerdict int

const (
	requestAccepted  requestVerdict = iota
	requestNoSession                // the session ended while the body arrived
	requestWrongWire                // the session uses the other version
	requestReplay                   // the counter was accepted before, or is too old to tell
	// A resend whose first copy the relay accepted, whose first copy is too old
	// to tell, and one that names a session it may not.
	requestAlreadyAccepted
	requestResendUnknown
	requestResendInvalid
)

// acceptRequest decides on an opened request envelope and records it, before
// the app is called. An accepted request extends the session; nothing else
// does. resend is nil unless the request replaces an earlier copy of itself: then
// that copy is marked as received in the same decision, so only one of the two
// runs.
func (m *Manager) acceptRequest(sess *Session, wire, ctr uint64, resend *v2Resend) requestVerdict {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	// The session was looked up before the body was read, which can take as
	// long as the sender likes.
	if m.sessions[sess.ID] != sess || now.After(sess.ExpiresAt) {
		return requestNoSession
	}
	if sess.wire != 0 && sess.wire != wire {
		return requestWrongWire
	}
	if sess.window == nil {
		sess.window = &counterWindow{}
	}
	if sess.window.take(ctr, now) != counterNew {
		return requestReplay
	}
	sess.useWire(wire)
	sess.ExpiresAt = now.Add(m.ttl)
	if resend != nil {
		return m.claimResendLocked(sess, resend, now)
	}
	return requestAccepted
}

// serveV2 serves one version 2 request. body is the outer body.
func (m *Manager) serveV2(w http.ResponseWriter, r *http.Request, next http.Handler, sess *Session, body []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "a sealed request is a POST", http.StatusMethodNotAllowed)
		return
	}
	if sess.v2 == nil {
		http.Error(w, "this session does not accept the envelope", http.StatusBadRequest)
		return
	}
	env, err := decodeEnvelopeV2(body)
	if err != nil {
		http.Error(w, "this session does not accept the envelope", http.StatusBadRequest)
		return
	}
	// The raw target, as the gateway and Caddy passed it on: never decoded. A
	// query is outside the seal, so whoever carries the request can add one. It
	// is refused before the envelope opens: a sealed refusal would tell the
	// caller that nothing ran, and spend the counter.
	path := r.RequestURI
	if strings.Contains(path, "?") {
		http.Error(w, "a sealed request has no outer query", http.StatusBadRequest)
		return
	}
	pt, err := openV2(sess.v2.c2s, env, aadV2Request(path, sess.ID))
	if err != nil {
		http.Error(w, "aead open", http.StatusUnauthorized)
		return
	}
	req, err := parseV2Request(pt, r.RequestURI)
	var resend *v2Resend
	if req != nil {
		resend = req.Resend
	}
	verdict := m.acceptRequest(sess, wireV2, env.Ctr, resend)
	if verdict == requestNoSession {
		http.Error(w, "unknown or expired session", http.StatusUnauthorized)
		return
	}

	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	sw := &v2RespWriter{outer: w, m: m, sess: sess, path: path, reqCtr: env.Ctr, header: make(http.Header), cancel: cancel}
	switch verdict {
	case requestWrongWire:
		err = refuseAs(http.StatusBadRequest, "version", "the session uses another wire version")
	case requestReplay:
		err = refuseAs(http.StatusConflict, "replay", "the request was received before, or is too old to tell")
	case requestAlreadyAccepted:
		err = refuseAs(http.StatusConflict, "already-accepted", "the first copy of the request was accepted")
	case requestResendUnknown:
		err = refuseAs(http.StatusConflict, "resend-unknown", "the first copy of the request is too old to tell whether it was accepted")
	case requestResendInvalid:
		err = refuseAs(http.StatusBadRequest, refusedResendInvalid, "the resend names a session that is not the caller's for this app")
	}
	if err != nil {
		sw.refuse(err)
		return
	}
	inner, err := innerRequest(ctx, r, sess, req)
	if err != nil {
		sw.refuse(refuse(http.StatusBadRequest, "the target"))
		return
	}
	defer func() {
		// A refused response is complete: cancelling the app's answer makes
		// the proxy abort, which must not abort the outer response too.
		if p := recover(); p != nil && !(p == http.ErrAbortHandler && sw.refused) {
			panic(p)
		}
	}()
	next.ServeHTTP(sw, inner)
	sw.finish()
}

// innerRequest is the request the app's handler sees: what the caller sealed,
// and nothing of the outer request but what the runtime or the gateway says.
func innerRequest(ctx context.Context, outer *http.Request, sess *Session, req *v2Request) (*http.Request, error) {
	u, err := url.ParseRequestURI(req.Target)
	if err != nil {
		return nil, err
	}
	h := sealedRequestHeader(req.Headers, sess)
	if v := outer.Header.Values(edge.Header); len(v) > 0 {
		h[edge.Header] = append([]string(nil), v...)
	}
	// Who the client is, as the gateway saw it. On a direct name, the name the
	// visitor asked for, which Caddy wrote.
	keep := []string{}
	if edge.Says(outer.Header, "terminate") {
		keep = []string{"X-Forwarded-For", "X-Forwarded-Proto"}
	} else if edge.Says(outer.Header, "direct") {
		keep = []string{"X-Forwarded-Host"}
	}
	for _, name := range keep {
		if v := outer.Header.Values(name); len(v) > 0 {
			h[name] = append([]string(nil), v...)
		}
	}
	in := (&http.Request{
		Method: req.Method, URL: u, RequestURI: req.Target,
		Proto: outer.Proto, ProtoMajor: outer.ProtoMajor, ProtoMinor: outer.ProtoMinor,
		Header: h, Host: outer.Host, RemoteAddr: outer.RemoteAddr, TLS: outer.TLS,
		Body: http.NoBody,
	}).WithContext(ctx)
	if len(req.Body) > 0 {
		in.Body = readCloser(req.Body)
		in.ContentLength = int64(len(req.Body))
	}
	return in, nil
}

// sealedRequestHeader is the caller's sealed headers and what the relay
// asserts beside them.
func sealedRequestHeader(hs []sealedHeader, sess *Session) http.Header {
	h := make(http.Header, len(hs)+3)
	for _, kv := range hs {
		h.Set(kv[0], kv[1])
	}
	if sess.Sub != "" {
		h.Set(edge.SubHeader, sess.Sub)
	}
	h.Set(TransportHeader, TransportSealed)
	return h
}

// ── Responses ───────────────────────────────────────────────────────

// ErrAnswerRefused is the cause of an inner request's cancelled context when
// the relay sent its own refusal in place of the app's answer: the caller did
// not receive what the app answered.
var ErrAnswerRefused = errors.New("sealed v2: the app's answer was refused")

// v2RespWriter seals the inner handler's answer: as one envelope, or as a
// stream once the handler flushes or answers with server-sent events.
type v2RespWriter struct {
	outer  http.ResponseWriter
	m      *Manager
	sess   *Session
	path   string
	reqCtr uint64
	cancel context.CancelCauseFunc

	header  http.Header
	wrote   bool // the status and headers are fixed
	status  int
	sealed  []sealedHeader
	buf     bytes.Buffer
	stream  bool
	frames  uint64
	refused bool // the relay answered instead of the app
}

func (w *v2RespWriter) Header() http.Header { return w.header }

func (w *v2RespWriter) WriteHeader(code int) {
	if w.wrote || code < 200 { // an informational answer is not the answer
		return
	}
	w.wrote, w.status = true, code
	hs, err := sealableResponseHeaders(w.header)
	if err != nil {
		w.refuse(refuse(http.StatusBadGateway, "the app's response headers are too large"))
		// Nothing more of the app's answer is wanted.
		w.cancel(ErrAnswerRefused)
		return
	}
	w.sealed = hs
}

func (w *v2RespWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if w.refused {
		return len(p), nil
	}
	if !w.stream && strings.HasPrefix(w.header.Get("Content-Type"), "text/event-stream") {
		if err := w.startStream(); err != nil {
			return 0, err
		}
	}
	if !w.stream {
		return w.buf.Write(p)
	}
	return len(p), w.chunk(p)
}

// Flush implements http.Flusher; the first one makes the answer a stream.
func (w *v2RespWriter) Flush() {
	w.WriteHeader(http.StatusOK)
	if w.refused {
		return
	}
	if !w.stream && w.startStream() != nil {
		return
	}
	w.flushOuter()
}

func (w *v2RespWriter) flushOuter() { _ = http.NewResponseController(w.outer).Flush() }

// seal seals pt under the next response counter.
func (w *v2RespWriter) seal(pt, aad []byte) []byte {
	w.m.mu.Lock()
	ctr := w.sess.S2CCtr
	w.sess.S2CCtr++
	w.m.mu.Unlock()
	return sealV2(w.sess.v2.s2c, ctr, pt, aad)
}

func (w *v2RespWriter) startStream() error {
	w.stream = true
	head, err := v2Enc.Marshal(v2StreamHead{Status: uint64(w.status), Headers: w.sealed})
	if err != nil {
		return err
	}
	w.outer.Header().Set("Content-Type", sealedStreamContentType)
	w.outer.Header().Set("Cache-Control", "no-store")
	w.outer.WriteHeader(http.StatusOK)
	if err := w.frame(head, aadV2Frame(w.path, w.sess.ID, w.reqCtr, 0)); err != nil {
		return err
	}
	buffered := w.buf.Bytes()
	w.buf = bytes.Buffer{}
	return w.chunk(buffered)
}

// chunk sends body bytes. An empty one sends nothing: an empty plaintext is
// the end of a stream.
func (w *v2RespWriter) chunk(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	return w.frame(p, aadV2Frame(w.path, w.sess.ID, w.reqCtr, w.frames))
}

func (w *v2RespWriter) frame(pt, aad []byte) error {
	env := w.seal(pt, aad)
	w.frames++
	_, err := w.outer.Write(append(binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(env)), uint32(len(env))), env...))
	return err
}

// finish completes the answer once the handler returned normally. A handler
// that aborted never gets here, and its stream has no end.
func (w *v2RespWriter) finish() {
	w.WriteHeader(http.StatusOK)
	switch {
	case w.refused:
	case w.stream:
		if w.frame(nil, aadV2End(w.path, w.sess.ID, w.reqCtr, w.frames)) == nil {
			_, _ = w.outer.Write(make([]byte, 4))
			w.flushOuter()
		}
	default:
		w.single(uint64(w.status), w.sealed, w.buf.Bytes())
	}
}

// refuse answers for the relay, sealed, before any of the app's answer left.
func (w *v2RespWriter) refuse(err error) {
	we, ok := err.(*wireError)
	if !ok {
		we = &wireError{status: http.StatusBadRequest, code: refusedInvalid, msg: err.Error()}
	}
	w.wrote, w.refused = true, true
	w.single(uint64(we.status), []sealedHeader{{"content-type", "text/plain; charset=utf-8"}, {refusedHeader, we.code}}, []byte(we.Error()+"\n"))
	w.flushOuter()
}

func (w *v2RespWriter) single(status uint64, hs []sealedHeader, body []byte) {
	pt, err := v2Enc.Marshal(v2Response{Status: status, Headers: hs, Body: body})
	if err != nil {
		panic(http.ErrAbortHandler) // text and bytes always encode
	}
	env := w.seal(pt, aadV2Response(w.path, w.sess.ID, w.reqCtr))
	w.outer.Header().Set("Content-Type", sealedContentType)
	w.outer.Header().Set("Cache-Control", "no-store")
	w.outer.Header().Set("Content-Length", strconv.Itoa(len(env)))
	w.outer.WriteHeader(http.StatusOK)
	_, _ = w.outer.Write(env)
}

type bytesBody struct{ *bytes.Reader }

func (bytesBody) Close() error { return nil }

func readCloser(b []byte) bytesBody { return bytesBody{bytes.NewReader(b)} }

// ── WebSockets ──────────────────────────────────────────────────────

// dialApp opens the app's WebSocket through the same handler as a sealed
// request, on both versions: it must pass every gate, and lose every
// credential the app may not have, exactly where a request does.
func (st *muxStream) dialApp(ctx context.Context, target string, headers []sealedHeader) (*websocket.Conn, error) {
	h := sealedRequestHeader(headers, st.sess)
	h.Set(edge.Header, "terminate") // the mux is the gateway's
	conn, _, err := websocket.Dial(ctx, "ws://"+st.sess.Host+target, &websocket.DialOptions{
		HTTPClient: st.mc.m.inner.client(),
		HTTPHeader: h,
	})
	return conn, err
}

// innerServer serves the middleware's inner handler on in-memory
// connections, for a WebSocket client inside the relay.
type innerServer struct {
	handler http.Handler

	once  sync.Once
	c     *http.Client
	conns chan net.Conn
}

func (s *innerServer) client() *http.Client {
	s.once.Do(func() {
		s.conns = make(chan net.Conn)
		srv := &http.Server{
			Handler:           s.handler,
			ReadHeaderTimeout: 10 * time.Second,
			// The end of the stream ends the request: the proxy reads a closed
			// pipe as a half-close, and would wait for the container.
			ConnContext: func(ctx context.Context, c net.Conn) context.Context {
				ctx, cancel := context.WithCancel(ctx)
				context.AfterFunc(c.(innerConn).ended, cancel)
				return ctx
			},
		}
		go srv.Serve(s) //nolint:errcheck // Accept never fails
		s.c = &http.Client{
			CheckRedirect: noRedirect,
			Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					client, server := net.Pipe()
					ended, end := context.WithCancel(context.Background())
					select {
					case s.conns <- innerConn{server, ended}:
						return clientConn{client, end}, nil
					case <-ctx.Done():
						end()
						return nil, ctx.Err()
					}
				},
			},
		}
	})
	return s.c
}

// innerConn is the server's end of an in-memory connection; ended is done
// once the client closed its end, a clientConn.
type innerConn struct {
	net.Conn
	ended context.Context
}

type clientConn struct {
	net.Conn
	end context.CancelFunc
}

func (c clientConn) Close() error {
	c.end()
	return c.Conn.Close()
}

// Accept, Close and Addr implement net.Listener.
func (s *innerServer) Accept() (net.Conn, error) { return <-s.conns, nil }
func (s *innerServer) Close() error              { return nil }
func (s *innerServer) Addr() net.Addr            { return &net.UnixAddr{Name: "sessionrelay", Net: "unix"} }
