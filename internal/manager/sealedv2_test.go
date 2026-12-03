//go:build testhooks

package manager

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/fxamacker/cbor/v2"
	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/apifees"
	"github.com/Privasys/enclave-os-virtual/internal/auth"
	"github.com/Privasys/enclave-os-virtual/internal/edge"
	"github.com/Privasys/enclave-os-virtual/internal/launcher"
	"github.com/Privasys/enclave-os-virtual/internal/sessionrelay"
)

type acceptVoucher struct{ sub string }

func (a acceptVoucher) Verify(*sessionrelay.EncAuthEnvelope, sessionrelay.VerifyContext) (*sessionrelay.EncAuthPayload, error) {
	return &sessionrelay.EncAuthPayload{Sub: a.sub, SID: "sid"}, nil
}

// sealedClient speaks wire version 2 to a running manager from the outside,
// with none of the relay's own code.
type sealedClient struct {
	t            *testing.T
	base, host   string
	sid          string
	shared, salt []byte
	ctr          uint64
}

func newSealedClient(t *testing.T, base, host string) *sealedClient {
	t.Helper()
	return bootstrapClient(t, base, host, true)
}

// bootstrapClient makes a session, with a voucher or an anonymous one.
func bootstrapClient(t *testing.T, base, host string, withVoucher bool) *sealedClient {
	t.Helper()
	b64 := base64.RawURLEncoding
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	voucher := []byte("the payload of a voucher")
	init := map[string]any{"sdk_pub": b64.EncodeToString(priv.PublicKey().Bytes())}
	if withVoucher {
		init["encauth"] = map[string]any{"v": 1, "payload": b64.EncodeToString(voucher)}
	}
	body, _ := json.Marshal(init)
	c := &sealedClient{t: t, base: base, host: host}
	res := c.do(http.MethodPost, "/__privasys/session-bootstrap", "application/json", "", body)
	defer res.Body.Close()
	var r struct {
		SessionID string `json:"session_id"`
		EncPub    string `json:"enc_pub"`
		Sub       string `json:"sub"`
		Wire      []int  `json:"wire"`
	}
	if err := json.NewDecoder(res.Body).Decode(&r); err != nil || (r.Sub != "") != withVoucher || slices.Equal(r.Wire, []int{1, 2}) != withVoucher {
		t.Fatalf("bootstrap: %d %+v %v", res.StatusCode, r, err)
	}
	raw, _ := b64.DecodeString(r.EncPub)
	pub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if c.shared, err = priv.ECDH(pub); err != nil {
		t.Fatal(err)
	}
	c.sid = r.SessionID
	c.salt, _ = b64.DecodeString(r.SessionID)
	h := sha256.Sum256(voucher)
	c.salt = append(c.salt, h[:]...)
	return c
}

func (c *sealedClient) do(method, path, ct, session string, body []byte) *http.Response {
	c.t.Helper()
	r, err := http.NewRequest(method, c.base+path, bytes.NewReader(body))
	if err != nil {
		c.t.Fatal(err)
	}
	r.Host = c.host
	r.Header.Set("Content-Type", ct)
	r.Header.Set(edge.Header, "terminate")
	if session != "" {
		r.Header.Set("Authorization", "PrivasysSession "+session)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		c.t.Fatal(err)
	}
	return res
}

func (c *sealedClient) aead(info string) cipher.AEAD {
	key, err := hkdf.Key(sha256.New, c.shared, c.salt, "privasys-session/v2/"+info, 32)
	if err != nil {
		c.t.Fatal(err)
	}
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	return g
}

func nonceOf(ctr uint64) []byte { return binary.BigEndian.AppendUint64(make([]byte, 4), ctr) }

func (c *sealedClient) seal(info string, ctr uint64, aad string, pt []byte) []byte {
	ct := c.aead(info).Seal(nil, nonceOf(ctr), pt, []byte(aad))
	// {"v","ctr","ct"} in this order, which no canonical CBOR map has.
	out := []byte{0xa3, 0x61, 'v', 2, 0x63, 'c', 't', 'r'}
	n, _ := cbor.Marshal(ctr)
	b, _ := cbor.Marshal(ct)
	return append(append(append(out, n...), 0x62, 'c', 't'), b...)
}

func (c *sealedClient) open(info, aad string, in []byte) []byte {
	c.t.Helper()
	var env struct {
		Ctr uint64 `cbor:"ctr"`
		Ct  []byte `cbor:"ct"`
	}
	if err := cbor.Unmarshal(in, &env); err != nil {
		c.t.Fatalf("envelope: %v in %q", err, in)
	}
	pt, err := c.aead(info).Open(nil, nonceOf(env.Ctr), env.Ct, []byte(aad))
	if err != nil {
		c.t.Fatalf("%s: %v", aad, err)
	}
	return pt
}

// call sends one sealed request and returns the status the app, or the
// runtime, answered inside the seal.
func (c *sealedClient) call(method, target string, headers [][2]string, body string) int {
	c.t.Helper()
	if headers == nil {
		headers = [][2]string{}
	}
	pt, err := cbor.Marshal(struct {
		M string      `cbor:"1,keyasint"`
		T string      `cbor:"2,keyasint"`
		H [][2]string `cbor:"3,keyasint"`
		B []byte      `cbor:"4,keyasint"`
	}{method, target, headers, []byte(body)})
	if err != nil {
		c.t.Fatal(err)
	}
	path, _, _ := strings.Cut(target, "?")
	ctr := c.ctr
	c.ctr++
	aad := "privasys-sealed/v2:req:" + path + ":" + c.sid
	res := c.do(http.MethodPost, path, "application/privasys-sealed+cbor", c.sid, c.seal("c2s", ctr, aad, pt))
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != 200 {
		c.t.Fatalf("%s: outer %d %q %v", target, res.StatusCode, b, err)
	}
	suffix := ":" + path + ":" + c.sid + ":" + strconv.FormatUint(ctr, 10)
	var head struct {
		Status int `cbor:"1,keyasint"`
	}
	if res.Header.Get("Content-Type") == "application/privasys-sealed-stream+cbor" {
		first := b[4 : 4+binary.BigEndian.Uint32(b)]
		b = c.open("s2c", "privasys-sealed/v2:frame"+suffix+":0", first)
	} else {
		b = c.open("s2c", "privasys-sealed/v2:res"+suffix, b)
	}
	if err := cbor.Unmarshal(b, &head); err != nil {
		c.t.Fatal(err)
	}
	return head.Status
}

// ws opens a sealed WebSocket over a new mux connection, as the gateway does,
// and reports whether the app was reached.
func (c *sealedClient) ws(path string, headers [][2]string) bool {
	c.t.Helper()
	aad := "privasys-sealed/v2:ws:" + path + ":" + c.sid + ":" + wsStream
	pt, err := cbor.Marshal(struct {
		T string      `cbor:"2,keyasint"`
		H [][2]string `cbor:"3,keyasint"`
	}{path, headers})
	if err != nil {
		c.t.Fatal(err)
	}
	answer, ok := c.muxOpen(path, c.seal("ws-c2s/"+wsStream, 0, aad, pt))
	return ok && string(c.open("ws-s2c/"+wsStream, aad, answer)) == "ack"
}

// wsV1 opens a version 1 WebSocket, which carries no header.
func (c *sealedClient) wsV1(path string) bool {
	c.t.Helper()
	derive := func(info string, n int) []byte {
		b, err := hkdf.Key(sha256.New, c.shared, c.salt[:16], info, n)
		if err != nil {
			c.t.Fatal(err)
		}
		return b
	}
	b, _ := aes.NewCipher(derive("privasys-session/v1", 32))
	g, _ := cipher.NewGCM(b)
	aad := []byte("WS:" + path + ":" + c.sid + ":" + wsStream)
	ct, _ := cbor.Marshal(g.Seal(nil, append(derive("privasys-dir/ws-c2s/"+wsStream, 4), make([]byte, 8)...), []byte("open"), aad))
	answer, ok := c.muxOpen(path, append([]byte{0xa3, 0x61, 'v', 1, 0x63, 'c', 't', 'r', 0, 0x62, 'c', 't'}, ct...))
	if !ok {
		return false
	}
	var env struct {
		Ct []byte `cbor:"ct"`
	}
	if err := cbor.Unmarshal(answer, &env); err != nil {
		c.t.Fatal(err)
	}
	pt, err := g.Open(nil, append(derive("privasys-dir/ws-s2c/"+wsStream, 4), make([]byte, 8)...), env.Ct, aad)
	return err == nil && string(pt) == "ack"
}

const wsStream = "0000000000000001"

// muxOpen sends a stream open and returns the first frame that answers it; ok
// is false when the stream was closed.
func (c *sealedClient) muxOpen(path string, env []byte) (answer []byte, ok bool) {
	c.t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(c.base, "http://"))
	if err != nil {
		c.t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(conn, "GET /__privasys/ws-mux HTTP/1.1\r\nHost: "+c.host+"\r\nUpgrade: privasys-mux/1\r\nConnection: Upgrade\r\n\r\n")
	br := bufio.NewReader(conn)
	if res, err := http.ReadResponse(br, nil); err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		c.t.Fatalf("mux: %v %v", res, err)
	}
	p := binary.BigEndian.AppendUint16(nil, uint16(len(c.host)))
	p = binary.BigEndian.AppendUint16(append(p, c.host...), uint16(len(path)))
	p = append(append(p, path...), env...)
	f := append([]byte{1 /* OPEN */, byte(len(c.sid))}, c.sid...)
	f = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint64(f, 1), uint32(len(p)))
	if _, err := conn.Write(append(f, p...)); err != nil {
		c.t.Fatal(err)
	}
	hdr := make([]byte, 2+len(c.sid)+12)
	if _, err := io.ReadFull(br, hdr); err != nil {
		c.t.Fatal(err)
	}
	answer = make([]byte, binary.BigEndian.Uint32(hdr[len(hdr)-4:]))
	if _, err := io.ReadFull(br, answer); err != nil {
		c.t.Fatal(err)
	}
	if hdr[0] != 2 { // not DATA: the stream was closed
		return nil, false
	}
	return answer, true
}

// TestSealedV2FromEnvelopeToContainer drives the manager's whole handler with
// version 2 envelopes. The caller's own Authorization is inside the seal: the
// runtime's gates must see it, and a container must never receive a platform
// token, over HTTP or a WebSocket.
func TestSealedV2FromEnvelopeToContainer(t *testing.T) {
	_, iss := newIdentityServer(t)
	log := zap.NewNop()
	const aud = "privasys-platform-test" // an audience the strip knows
	v, err := auth.NewVerifier(&auth.OIDCConfig{Issuer: iss.issuer, Audience: aud}, log)
	if err != nil {
		t.Fatal(err)
	}
	l := launcher.New(launcher.Config{}, log)
	s := New(Config{}, log, l, v)
	s.sessionRelay.SetEncAuthVerifier(acceptVoucher{sub: "p1"})

	seen := make(chan http.Header, 1)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		if r.Header.Get("Upgrade") != "" {
			if ws, err := websocket.Accept(w, r, nil); err == nil {
				ws.Read(r.Context())
				ws.CloseNow()
			}
			return
		}
		if r.URL.Query().Has("large") {
			w.Header().Set("X-Large", strings.Repeat("a", 64<<10))
		}
		io.WriteString(w, "ok")
	}))
	t.Cleanup(app.Close)
	const host, paused = "sealed.apps.test", "paused.apps.test"
	st := launcher.FreezeState{AppID: toolAppHex, ConfigAPI: &launcher.ConfigAPISpec{Method: http.MethodPost, Path: "/configure"}}
	launcher.RegisterAppForTest(l, "sealed", host, st, apifees.Table{"/priced": {Tool: "priced", Rule: apifees.PriceRule{Credits: 1}}})
	frozen := st
	frozen.Configured, frozen.BillingFrozen, frozen.BillingReason = true, true, "credits exhausted"
	launcher.RegisterAppForTest(l, "paused", paused, frozen, nil)
	s.RegisterAppHost(host, strings.TrimPrefix(app.URL, "http://"))
	s.RegisterAppHost(paused, strings.TrimPrefix(app.URL, "http://"))
	srv := httptest.NewServer(s.handler())
	t.Cleanup(srv.Close)

	reached := func() http.Header {
		t.Helper()
		select {
		case h := <-seen:
			return h
		case <-time.After(5 * time.Second):
			t.Fatal("the request did not reach the app")
			return nil
		}
	}
	notReached := func(what string) {
		t.Helper()
		if len(seen) != 0 {
			t.Fatalf("%s reached the app: %v", what, <-seen)
		}
	}
	owner := iss.token(t, "p1", aud, map[string]any{"roles": []string{aud + ":app:" + toolAppHex + ":owner"}})
	other := iss.token(t, "p1", aud, nil)
	own := iss.token(t, "p1", "app:"+toolAppHex, nil)
	bearer := func(tok string) [][2]string { return [][2]string{{"authorization", "Bearer " + tok}} }

	c := newSealedClient(t, srv.URL, host)
	if got := c.call("POST", "/configure", nil, "{}"); got != 403 {
		t.Fatalf("configure without a token: %d", got)
	}
	if got := c.call("POST", "/configure", bearer(other), "{}"); got != 403 {
		t.Fatalf("configure by someone else: %d", got)
	}
	notReached("a refused configure")

	// The owner's platform token opens the gate and stops there.
	first := append(bearer(owner), [2]string{"x-privasys-voucher", "raw"},
		[2]string{"x-privasys-wallet-attestation", "wia"}, [2]string{"x-privasys-wallet-proof", "proof"})
	if got := c.call("POST", "/configure", first, "{}"); got != 200 {
		t.Fatalf("configure by the owner: %d", got)
	}
	h := reached()
	if h.Get("Authorization") != "" || h.Get(ConfigureAuthorizedHeader) != "role=owner; sub=p1" || h.Get(edge.SubHeader) != "p1" {
		t.Fatalf("the container got %v", h)
	}
	for _, n := range []string{voucherHeader, auth.WalletAttestationHeader, auth.WalletProofHeader} {
		if h.Get(n) != "" {
			t.Errorf("the first configure gave the container %s", n)
		}
	}

	// The app's own token is the app's. A platform one never is, in either
	// header, and the wallet's proofs stop at the runtime.
	if c.call("GET", "/x", [][2]string{{"authorization", "Bearer\t" + owner}}, ""); reached().Get("Authorization") != "" {
		t.Fatal("a tab after the scheme carried a platform token to the container")
	}
	if c.call("GET", "/x?y=1", bearer(own), ""); reached().Get("Authorization") != "Bearer "+own {
		t.Fatal("the app's own token did not reach it")
	}
	carry := [][2]string{
		{"authorization", "Bearer " + owner}, {"x-app-auth", owner}, {"x-app", "kept"},
		{"x-privasys-wallet-attestation", "wia"}, {"x-privasys-wallet-proof", "proof"},
	}
	clean := func(leg string, h http.Header) {
		t.Helper()
		for _, n := range []string{"Authorization", "X-App-Auth", auth.WalletAttestationHeader, auth.WalletProofHeader, ConfigureAuthorizedHeader} {
			if h.Get(n) != "" {
				t.Errorf("%s: the container got %s", leg, n)
			}
		}
		if h.Get("X-App") != "kept" || h.Get(edge.SubHeader) != "p1" || h.Get(TransportHeader) != TransportSealed {
			t.Errorf("%s: the container got %v", leg, h)
		}
	}
	c.call("GET", "/x", carry, "")
	clean("http", reached())
	if !c.ws("/ws", carry) {
		t.Fatal("the WebSocket did not open")
	}
	clean("websocket", reached())

	// What the runtime cannot honour is refused, never passed on.
	for _, name := range []string{"x-privasys-spend", "x-privasys-voucher"} {
		hs := [][2]string{{name, "forged"}}
		if got := c.call("GET", "/x", hs, ""); got != 403 {
			t.Errorf("%s: %d", name, got)
		}
		if newSealedClient(t, srv.URL, host).ws("/ws", hs) {
			t.Errorf("%s opened a WebSocket", name)
		}
	}
	// An answer the relay refused is not charged.
	consent := [][2]string{{"x-billing-approved", "1 credits"}}
	for _, p := range []struct {
		target       string
		status, fees int
	}{{"/priced", 200, 1}, {"/priced?large", 502, 1}} {
		got := c.call("GET", p.target, consent, "")
		reached()
		if fees := len(s.apiFees.Pull(nil, "")); got != p.status || fees != p.fees {
			t.Errorf("%s: %d with %d fees, want %d with %d", p.target, got, fees, p.status, p.fees)
		}
	}
	// A paused app is paused on both.
	p := newSealedClient(t, srv.URL, paused)
	if got := p.call("GET", "/x", nil, ""); got != 503 {
		t.Errorf("a paused app: %d", got)
	}
	if p.ws("/ws", [][2]string{}) {
		t.Error("a paused app opened a WebSocket")
	}
	notReached("a refused request")
}
