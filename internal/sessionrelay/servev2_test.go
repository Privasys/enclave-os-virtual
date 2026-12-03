// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessionrelay

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/fxamacker/cbor/v2"

	"github.com/Privasys/enclave-os-virtual/internal/edge"
)

// v2Client is the SDK's side of one session.
type v2Client struct {
	t    *testing.T
	h    http.Handler
	sess *Session
	ctr  uint64
}

func newV2Client(t *testing.T, m *Manager, next http.HandlerFunc) *v2Client {
	t.Helper()
	sess, _ := testSession(t, m, "user-1")
	if err := sess.enableV2(sess.Salt, sess.IKM, []byte("a voucher payload")); err != nil {
		t.Fatal(err)
	}
	return &v2Client{t: t, h: m.Middleware(next), sess: sess}
}

// outer builds the outer request for a sealed one and returns its counter.
func (c *v2Client) outer(req v2Request) (*http.Request, uint64) {
	c.t.Helper()
	ctr := c.ctr
	c.ctr++
	path, _, _ := strings.Cut(req.Target, "?")
	env := sealV2(c.sess.v2.c2s, ctr, mustEnc(c.t, req), aadV2Request(path, c.sess.ID))
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(env))
	r.Header.Set("Content-Type", sealedContentType)
	r.Header.Set("Authorization", authScheme+" "+c.sess.ID)
	return r, ctr
}

func (c *v2Client) serve(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	return w
}

func (c *v2Client) single(w *httptest.ResponseRecorder, path string, ctr uint64) v2Response {
	c.t.Helper()
	if w.Code != 200 || w.Header().Get("Content-Type") != sealedContentType || w.Header().Get("X-Privasys-Inner-Status") != "" {
		c.t.Fatalf("outer answer: %d %v %q", w.Code, w.Header(), w.Body)
	}
	env, err := decodeEnvelopeV2(w.Body.Bytes())
	if err != nil {
		c.t.Fatal(err)
	}
	pt, err := openV2(c.sess.v2.s2c, env, aadV2Response(path, c.sess.ID, ctr))
	if err != nil {
		c.t.Fatal(err)
	}
	var res v2Response
	if err := cbor.Unmarshal(pt, &res); err != nil {
		c.t.Fatal(err)
	}
	return res
}

// refusedCode is the relay's own code on a sealed answer, or "" on the app's.
func refusedCode(res v2Response) string {
	for _, h := range res.Headers {
		if h[0] == refusedHeader {
			return h[1]
		}
	}
	return ""
}

func TestServeV2SealsTheRequestAndTheAnswer(t *testing.T) {
	var got *http.Request
	var body []byte
	c := newV2Client(t, NewManager(), func(w http.ResponseWriter, r *http.Request) {
		got = r
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("X-Answer", "yes")
		w.Header().Set("Set-Cookie", "a=b")
		w.Header().Set("X-Privasys-Refused", "replay") // only the relay says this
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, "the app's own 401")
	})
	r, ctr := c.outer(v2Request{Method: "PUT", Target: "//a%2Fb?q=1&x=a|b",
		Headers: []sealedHeader{{"authorization", "Bearer app"}, {"content-type", "text/csv"}}, Body: []byte("1,2")})
	// Nothing the caller did not seal may reach the app.
	r.Header.Set("X-App-Auth", "outer")
	r.Header.Set("X-Billing-Approved", "9 credits")
	r.Header.Set("Cookie", "outer=1")
	r.Header.Set("X-Privasys-Voucher", "outer")
	r.Header.Set(edge.Header, "terminate")
	r.Header.Set("X-Forwarded-For", "192.0.2.7")
	r.Header.Set("X-Forwarded-Host", "outer.example")

	res := c.single(c.serve(r), "//a%2Fb", ctr)
	if res.Status != 401 || string(res.Body) != "the app's own 401" || len(res.Headers) != 1 || res.Headers[0] != (sealedHeader{"x-answer", "yes"}) {
		t.Fatalf("answer: %+v", res)
	}
	want := http.Header{
		"Authorization": {"Bearer app"}, "Content-Type": {"text/csv"}, edge.SubHeader: {"user-1"},
		TransportHeader: {TransportSealed}, edge.Header: {"terminate"}, "X-Forwarded-For": {"192.0.2.7"},
	}
	if len(got.Header) != len(want) {
		t.Errorf("headers: %v", got.Header)
	}
	for k, v := range want {
		if got.Header.Get(k) != v[0] {
			t.Errorf("%s = %q, want %q", k, got.Header.Get(k), v[0])
		}
	}
	if got.Method != "PUT" || got.URL.RequestURI() != "//a%2Fb?q=1&x=a|b" || got.Host != "example.com" || string(body) != "1,2" || got.ContentLength != 3 {
		t.Errorf("request: %s %s host=%s len=%d body=%q", got.Method, got.URL.RequestURI(), got.Host, got.ContentLength, body)
	}
}

// Off the gateway's leg, the forwarded address is the client's own claim.
func TestServeV2KeepsForwardedHeadersOfTheirLegOnly(t *testing.T) {
	var got http.Header
	c := newV2Client(t, NewManager(), func(_ http.ResponseWriter, r *http.Request) { got = r.Header })
	for leg, want := range map[string]string{"": "", "terminate": "X-Forwarded-For", "direct": "X-Forwarded-Host"} {
		r, _ := c.outer(v2Request{Method: "GET", Target: "/"})
		r.Header.Set("X-Forwarded-For", "192.0.2.7")
		r.Header.Set("X-Forwarded-Host", "name.example")
		if leg != "" {
			r.Header.Set(edge.Header, leg)
		}
		c.serve(r)
		for _, n := range []string{"X-Forwarded-For", "X-Forwarded-Host"} {
			if (got.Get(n) != "") != (n == want) {
				t.Errorf("leg %q: %s = %q", leg, n, got.Get(n))
			}
		}
	}
}

func TestServeV2Stream(t *testing.T) {
	abort := false
	c := newV2Client(t, NewManager(), func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusEarlyHints) // not the answer
		io.WriteString(w, "one")
		io.WriteString(w, "") // sends nothing: an empty frame would be the end
		w.(http.Flusher).Flush()
		io.WriteString(w, "two")
		if abort {
			panic(http.ErrAbortHandler)
		}
	})
	r, ctr := c.outer(v2Request{Method: "GET", Target: "/events"})
	w := c.serve(r)
	if w.Header().Get("Content-Type") != sealedStreamContentType {
		t.Fatalf("content type %q", w.Header().Get("Content-Type"))
	}
	s := katV2Strm{Path: "/events", RequestCtr: ctr}
	if err := readKatStream(c.sess.v2.s2c, s, w.Body.Bytes(), c.sess.ID); err != nil {
		t.Fatal(err)
	}
	// The head, two chunks, the end, then the terminator.
	frames := 0
	for b := w.Body.Bytes(); len(b) > 4; frames++ {
		b = b[4+binary.BigEndian.Uint32(b):]
	}
	if frames != 4 {
		t.Fatalf("%d frames", frames)
	}

	// An answer the app aborted has no end.
	abort = true
	r, ctr = c.outer(v2Request{Method: "GET", Target: "/events"})
	w = httptest.NewRecorder()
	func() {
		defer func() {
			if recover() != http.ErrAbortHandler {
				t.Error("the abort did not reach the server")
			}
		}()
		c.h.ServeHTTP(w, r)
	}()
	s = katV2Strm{Path: "/events", RequestCtr: ctr, FirstCtr: 4}
	if err := readKatStream(c.sess.v2.s2c, s, w.Body.Bytes(), c.sess.ID); err == nil {
		t.Fatal("a cut stream reads as complete")
	}
}

func TestServeV2SealsItsOwnRefusals(t *testing.T) {
	c := newV2Client(t, NewManager(), func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/large" {
			t.Errorf("%s reached the app", r.URL.Path)
		}
		w.Header().Set("X-Large", strings.Repeat("a", maxSealedHeaderBytes))
		io.WriteString(w, "never sent")
		if r.Context().Err() == nil {
			t.Error("the app's answer was not cancelled")
		}
		panic(http.ErrAbortHandler) // what the proxy does when it is cancelled
	})
	r, ctr := c.outer(v2Request{Method: "GET", Target: "/a", Headers: []sealedHeader{{"x-privasys-sub", "someone"}}})
	if res := c.single(c.serve(r), "/a", ctr); res.Status != 400 || refusedCode(res) != "invalid" {
		t.Errorf("an asserted name: %d %s", res.Status, res.Body)
	}
	r, ctr = c.outer(v2Request{Method: "GET", Target: "/a"})
	r.RequestURI = "/a?outer=1"
	if w := c.serve(r); w.Code != 400 || w.Header().Get("Content-Type") == sealedContentType {
		t.Errorf("an outer query: %d %s", w.Code, w.Body)
	}
	r, ctr = c.outer(v2Request{Method: "GET", Target: "/large"})
	if res := c.single(c.serve(r), "/large", ctr); res.Status != 502 || refusedCode(res) != "response-too-large" {
		t.Errorf("large response headers: %d %s", res.Status, res.Body)
	}
}

func TestServeV2RefusesInTheClearBeforeItOpens(t *testing.T) {
	m := NewManager()
	c := newV2Client(t, m, func(http.ResponseWriter, *http.Request) { t.Error("reached the app") })
	check := func(name string, r *http.Request, want int) {
		t.Helper()
		if w := c.serve(r); w.Code != want || strings.HasPrefix(w.Header().Get("Content-Type"), "application/privasys-sealed") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	r, _ := c.outer(v2Request{Method: "GET", Target: "/a"})
	r.RequestURI = "/b"
	check("another path", r, 401)
	r, _ = c.outer(v2Request{Method: "GET", Target: "/a"})
	r.Method = http.MethodGet
	check("an outer GET", r, 405)
	r, _ = c.outer(v2Request{Method: "GET", Target: "/a"})
	r.Host = "other.example"
	check("another host", r, 401)

	// A session without a voucher has no version 2.
	anon, _ := testSession(t, m, "")
	r, _ = c.outer(v2Request{Method: "GET", Target: "/a"})
	r.Header.Set("Authorization", authScheme+" "+anon.ID)
	check("an anonymous session", r, 400)
}

func TestSessionKeepsItsFirstVersion(t *testing.T) {
	served := 0
	next := func(http.ResponseWriter, *http.Request) { served++ }
	v1 := func(c *v2Client, ctr uint64) *http.Request {
		ct := c.sess.Aead.Seal(nil, makeNonce(c.sess.C2SPrefix[:], ctr), nil, []byte("POST:/a:"+c.sess.ID))
		r := httptest.NewRequest(http.MethodPost, "/a", bytes.NewReader(encodeSealed(sealedEnvelope{V: 1, Ctr: ctr, Ct: ct})))
		r.Header.Set("Content-Type", sealedContentType)
		r.Header.Set("Authorization", authScheme+" "+c.sess.ID)
		return r
	}
	c := newV2Client(t, NewManager(), next)
	r, _ := c.outer(v2Request{Method: "GET", Target: "/a"})
	replay := r.Clone(r.Context())
	b, _ := io.ReadAll(r.Body)
	r.Body, replay.Body = io.NopCloser(bytes.NewReader(b)), io.NopCloser(bytes.NewReader(b))
	if c.serve(r); served != 1 {
		t.Fatal("version 2 was not served")
	}
	if res := c.single(c.serve(replay), "/a", 0); res.Status != 409 || refusedCode(res) != "replay" || served != 1 {
		t.Fatalf("replay: %+v", res)
	}
	if w := c.serve(v1(c, 5)); w.Code != 400 || served != 1 {
		t.Fatalf("version 1 on a version 2 session: %d", w.Code)
	}
	c = newV2Client(t, NewManager(), next)
	if c.serve(v1(c, 0)); served != 2 {
		t.Fatal("version 1 was not served")
	}
	c.ctr = 5
	r, _ = c.outer(v2Request{Method: "GET", Target: "/a"})
	if res := c.single(c.serve(r), "/a", 5); res.Status != 400 || refusedCode(res) != "version" || served != 2 {
		t.Fatalf("version 2 on a version 1 session: %+v", res)
	}
}

// ── WebSockets ──────────────────────────────────────────────────────

type v2Stream struct {
	t   *testing.T
	mux *muxClient
	c   *v2Client
	id  uint64
	hex string
	aad []byte
}

func (s *v2Stream) env(ctr uint64, pt []byte) []byte {
	return sealV2(mustAEAD(s.t, s.c.sess.v2.keys, infoV2WSC2S+s.hex), ctr, pt, s.aad)
}

// read returns the next frame's plaintext, or the close code.
func (s *v2Stream) read(ctr uint64) (string, websocket.StatusCode) {
	s.t.Helper()
	typ, _, _, p := s.mux.read()
	if typ == muxTypeClose {
		code, _ := parseMuxClose(p)
		return "", code
	}
	env, err := decodeEnvelopeV2(p)
	if err != nil || env.Ctr != ctr {
		s.t.Fatalf("frame: ctr %d, want %d: %v", env.Ctr, ctr, err)
	}
	pt, err := openV2(mustAEAD(s.t, s.c.sess.v2.keys, infoV2WSS2C+s.hex), env, s.aad)
	if err != nil {
		s.t.Fatal(err)
	}
	return string(pt), 0
}

func openV2Stream(t *testing.T, c *v2Client, mux *muxClient, id uint64, open v2WSOpen) *v2Stream {
	t.Helper()
	path, _, _ := strings.Cut(open.Target, "?")
	s := &v2Stream{t: t, mux: mux, c: c, id: id, hex: hex.EncodeToString(binary.BigEndian.AppendUint64(nil, id))}
	s.aad = aadV2WS(path, c.sess.ID, s.hex)
	mux.write(muxTypeOpen, c.sess.ID, id, mux.openPayload("example.com", path, s.env(0, mustEnc(t, open))))
	return s
}

func TestServeV2WebSocket(t *testing.T) {
	m := NewManager()
	m.SetWSUpstream(func(string) (string, bool) { return "127.0.0.1:1", true }) // never dialled by version 2
	opened := make(chan *http.Request, 1)
	c := newV2Client(t, m, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://other.example/ws", http.StatusFound)
			return
		}
		opened <- r
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		ws.SetReadLimit(-1)
		for {
			typ, b, err := ws.Read(r.Context())
			if err != nil || ws.Write(r.Context(), typ, b) != nil {
				return
			}
		}
	})
	srv := httptest.NewServer(c.h)
	t.Cleanup(srv.Close)
	mux := dialMux(t, strings.TrimPrefix(srv.URL, "http://"))

	s := openV2Stream(t, c, mux, 7, v2WSOpen{Target: "/ws?room=1", Headers: []sealedHeader{{"authorization", "Bearer app"}}})
	if pt, code := s.read(0); pt != "ack" {
		t.Fatalf("ack: %q %d", pt, code)
	}
	var r *http.Request
	select {
	case r = <-opened:
	case <-time.After(5 * time.Second):
		t.Fatal("no request")
	}
	if r.Host != "example.com" || r.URL.RequestURI() != "/ws?room=1" || r.Header.Get("Authorization") != "Bearer app" ||
		r.Header.Get(edge.SubHeader) != "user-1" || r.Header.Get(TransportHeader) != TransportSealed {
		t.Fatalf("%s %s %v", r.Host, r.URL.RequestURI(), r.Header)
	}
	big := strings.Repeat("x", 300_000)
	for i, msg := range []string{"one", big} {
		mux.write(muxTypeData, c.sess.ID, 7, s.env(uint64(i+1), []byte(msg)))
		if pt, code := s.read(uint64(i + 1)); pt != msg {
			t.Fatalf("echo %d: %d bytes, close %d", i, len(pt), code)
		}
	}
	// Counter 3 is dropped on the way: 4 is refused.
	mux.write(muxTypeData, c.sess.ID, 7, s.env(4, []byte("late")))
	if pt, code := s.read(3); code != websocket.StatusProtocolError {
		t.Fatalf("a gap: %q %d", pt, code)
	}

	for i, tc := range []struct {
		name string
		open v2WSOpen
		code websocket.StatusCode
	}{
		{"an asserted name", v2WSOpen{Target: "/ws", Headers: []sealedHeader{{"x-privasys-sub", "someone"}}}, websocket.StatusPolicyViolation},
		{"an open over the limit", v2WSOpen{Target: "/ws", Headers: []sealedHeader{{"x-app", strings.Repeat("a", maxWSOpenBytes)}}}, websocket.StatusPolicyViolation},
		{"a redirect is not followed", v2WSOpen{Target: "/redirect"}, websocket.StatusBadGateway},
	} {
		s := openV2Stream(t, c, mux, uint64(20+i), tc.open)
		if pt, code := s.read(0); code != tc.code {
			t.Errorf("%s: %q close %d, want %d", tc.name, pt, code, tc.code)
		}
	}
	if len(opened) != 0 {
		t.Error("a refused open reached the app")
	}
}

// The end of a stream ends the app's request, whatever the app does with its
// socket: otherwise each closed stream would leave a handler behind.
func TestServeV2WebSocketEndsWithItsStream(t *testing.T) {
	m := NewManager()
	m.SetWSUpstream(func(string) (string, bool) { return "127.0.0.1:1", true })
	ended := make(chan struct{})
	c := newV2Client(t, m, func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		<-r.Context().Done() // never reads its socket
		close(ended)
	})
	srv := httptest.NewServer(c.h)
	t.Cleanup(srv.Close)
	mux := dialMux(t, strings.TrimPrefix(srv.URL, "http://"))
	s := openV2Stream(t, c, mux, 1, v2WSOpen{Target: "/ws"})
	if pt, code := s.read(0); pt != "ack" {
		t.Fatalf("ack: %q %d", pt, code)
	}
	mux.write(muxTypeClose, c.sess.ID, 1, encodeMuxClose(websocket.StatusNormalClosure, ""))
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the app's request outlives its stream")
	}
}
