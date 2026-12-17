package sessionrelay

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/Privasys/enclave-os-virtual/internal/edge"
)

const testIssuer = "https://privasys.id"

// bindFixture is one voucher and the keys around it: the enclave's, the
// wallet's, privasys.id's token key (idp_sig) and its voucher key (the
// statement, under kid "vk").
type bindFixture struct {
	now      time.Time
	encPub   []byte
	sdkPub   []byte
	env      *EncAuthEnvelope
	payload  []byte
	idpKey   *ecdsa.PrivateKey
	voucher  *ecdsa.PrivateKey
	verifier *DefaultEncAuthVerifier
}

func newBindFixture(t *testing.T) *bindFixture {
	t.Helper()
	f := &bindFixture{now: time.Unix(1_800_000_000, 0)}
	encPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.encPub = elliptic.Marshal(elliptic.P256(), encPriv.X, encPriv.Y)
	sdk, _ := ecdh.P256().GenerateKey(rand.Reader)
	f.sdkPub = sdk.PublicKey().Bytes()
	hw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.idpKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.voucher, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p := EncAuthPayload{V: 1, Sub: "user-1", SID: "sid-abc",
		WorkloadDigest: bytes32(0xa1), EncMeas: bytes32(0xe1), EncPub: f.encPub, QuoteHash: bytes32(0xb2),
		NotBefore: uint64(f.now.Unix()) - 10, NotAfter: uint64(f.now.Unix()) + 3600,
		HwPub: elliptic.Marshal(elliptic.P256(), hw.X, hw.Y)}
	em, _ := cbor.CTAP2EncOptions().EncMode()
	var err error
	if f.payload, err = em.Marshal(&p); err != nil {
		t.Fatal(err)
	}
	hwSig := signRaw64(t, hw, f.payload)
	idpSig := signRaw64(t, f.idpKey, append(append([]byte(nil), f.payload...), hwSig...))
	f.env = &EncAuthEnvelope{V: 1,
		Payload: base64.RawURLEncoding.EncodeToString(f.payload),
		HwSig:   base64.RawURLEncoding.EncodeToString(hwSig),
		IdpSig:  base64.RawURLEncoding.EncodeToString(idpSig)}
	f.verifier = &DefaultEncAuthVerifier{Issuer: testIssuer, Resolver: JWKSResolverFunc(
		func(_ context.Context, kid string) (*ecdsa.PublicKey, error) {
			switch kid {
			case "": // idp_sig
				return &f.idpKey.PublicKey, nil
			case "vk":
				return &f.voucher.PublicKey, nil
			case "tk": // the token key, under its own kid
				return &f.idpKey.PublicKey, nil
			}
			return nil, errors.New("kid not found")
		})}
	return f
}

func b64sha(b []byte) string {
	h := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// claims is a correct statement's claims for f, as privasys.id writes them.
func (f *bindFixture) claims() map[string]any {
	return map[string]any{
		"iss": testIssuer, "aud": bindAud, "sid": "sid-abc",
		"vch": b64sha(f.payload), "spk": b64sha(f.sdkPub),
		"cid": "privasys-platform", "org": "https://drive.privasys.org",
		"iat": f.now.Unix() - 5, "exp": f.now.Unix() + 115,
	}
}

func (f *bindFixture) sign(t *testing.T, key *ecdsa.PrivateKey, header map[string]any, claims map[string]any) string {
	t.Helper()
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	return in + "." + base64.RawURLEncoding.EncodeToString(signRaw64(t, key, []byte(in)))
}

func (f *bindFixture) statement(t *testing.T, edit func(h, c map[string]any)) string {
	h := map[string]any{"alg": "ES256", "typ": bindTyp, "kid": "vk"}
	c := f.claims()
	if edit != nil {
		edit(h, c)
	}
	return f.sign(t, f.voucher, h, c)
}

func (f *bindFixture) verify(bind string) (*EncAuthPayload, error) {
	env := *f.env
	env.Bind = bind
	return f.verifier.Verify(&env, VerifyContext{EncStaticPub: f.encPub, SDKPub: f.sdkPub, Now: f.now})
}

func TestBindAccepted(t *testing.T) {
	f := newBindFixture(t)
	p, err := f.verify(f.statement(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if p.Sub != "user-1" || p.ClientID != "privasys-platform" || p.Origin != "https://drive.privasys.org" {
		t.Fatalf("%+v", p)
	}
	// No org: the client only.
	p, err = f.verify(f.statement(t, func(_, c map[string]any) { delete(c, "org") }))
	if err != nil || p.ClientID != "privasys-platform" || p.Origin != "" {
		t.Fatalf("no org: %+v %v", p, err)
	}
	// An older statement with neither: accepted, no client known.
	p, err = f.verify(f.statement(t, func(_, c map[string]any) { delete(c, "org"); delete(c, "cid") }))
	if err != nil || p.ClientID != "" || p.Origin != "" {
		t.Fatalf("older statement: %+v %v", p, err)
	}
	// No statement at all: the voucher alone, no client or origin.
	p, err = f.verify("")
	if err != nil || p.ClientID != "" || p.Origin != "" {
		t.Fatalf("no statement: %+v %v", p, err)
	}
	// Unknown claims are ignored.
	if _, err := f.verify(f.statement(t, func(_, c map[string]any) { c["x-new"] = 1 })); err != nil {
		t.Fatal(err)
	}
	// Skew: 30 s either side.
	if _, err := f.verify(f.statement(t, func(_, c map[string]any) { c["iat"] = f.now.Unix() + 25; c["exp"] = f.now.Unix() + 200 })); err != nil {
		t.Fatalf("iat 25 s ahead: %v", err)
	}
}

// Every statement that fails a check refuses the voucher: never taken for
// "no statement". The reasons are voucher-invalid, or voucher-expired for the
// dates.
func TestBindRefused(t *testing.T) {
	f := newBindFixture(t)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherSDK, _ := ecdh.P256().GenerateKey(rand.Reader)
	cases := []struct {
		name   string
		bind   string
		reason string
	}{
		{"another voucher (vch)", f.statement(t, func(_, c map[string]any) { c["vch"] = b64sha([]byte("another")) }), RejectVoucherInvalid},
		{"another sdk_pub (replay, spk)", f.statement(t, func(_, c map[string]any) { c["spk"] = b64sha(otherSDK.PublicKey().Bytes()) }), RejectVoucherInvalid},
		{"another sid", f.statement(t, func(_, c map[string]any) { c["sid"] = "sid-other" }), RejectVoucherInvalid},
		{"expired", f.statement(t, func(_, c map[string]any) { c["iat"] = f.now.Unix() - 400; c["exp"] = f.now.Unix() - 100 }), RejectVoucherExpired},
		{"not yet valid", f.statement(t, func(_, c map[string]any) { c["iat"] = f.now.Unix() + 60; c["exp"] = f.now.Unix() + 300 }), RejectVoucherExpired},
		{"lives longer than 300 s", f.statement(t, func(_, c map[string]any) { c["exp"] = f.now.Unix() + 296 + 5 }), RejectVoucherInvalid},
		{"exp before iat", f.statement(t, func(_, c map[string]any) { c["exp"] = f.now.Unix() - 6 }), RejectVoucherInvalid},
		{"fractional iat", f.statement(t, func(_, c map[string]any) { c["iat"] = 1.5 }), RejectVoucherInvalid},
		{"no dates", f.statement(t, func(_, c map[string]any) { delete(c, "iat"); delete(c, "exp") }), RejectVoucherInvalid},
		{"another typ", f.statement(t, func(h, _ map[string]any) { h["typ"] = "JWT" }), RejectVoucherInvalid},
		{"another alg", f.statement(t, func(h, _ map[string]any) { h["alg"] = "ES384" }), RejectVoucherInvalid},
		{"no kid", f.statement(t, func(h, _ map[string]any) { delete(h, "kid") }), RejectVoucherInvalid},
		{"unknown kid", f.statement(t, func(h, _ map[string]any) { h["kid"] = "nope" }), RejectVoucherInvalid},
		{"another aud", f.statement(t, func(_, c map[string]any) { c["aud"] = "privasys-platform" }), RejectVoucherInvalid},
		{"aud as a list", f.statement(t, func(_, c map[string]any) { c["aud"] = []string{bindAud} }), RejectVoucherInvalid},
		{"another iss", f.statement(t, func(_, c map[string]any) { c["iss"] = "https://evil.example" }), RejectVoucherInvalid},
		{"malformed org (path)", f.statement(t, func(_, c map[string]any) { c["org"] = "https://drive.privasys.org/" }), RejectVoucherInvalid},
		{"malformed org (case)", f.statement(t, func(_, c map[string]any) { c["org"] = "https://Drive.privasys.org" }), RejectVoucherInvalid},
		{"malformed org (http)", f.statement(t, func(_, c map[string]any) { c["org"] = "http://drive.privasys.org" }), RejectVoucherInvalid},
		{"org without cid", f.statement(t, func(_, c map[string]any) { delete(c, "cid") }), RejectVoucherInvalid},
		{"empty cid", f.statement(t, func(_, c map[string]any) { c["cid"] = "" }), RejectVoucherInvalid},
		{"cid with a space", f.statement(t, func(_, c map[string]any) { c["cid"] = "a b" }), RejectVoucherInvalid},
		{"cid not a string", f.statement(t, func(_, c map[string]any) { c["cid"] = 7 }), RejectVoucherInvalid},
		{"signed by another key", f.sign(t, otherKey, map[string]any{"alg": "ES256", "typ": bindTyp, "kid": "vk"}, f.claims()), RejectVoucherInvalid},
		{"the token key under the voucher kid", f.sign(t, f.idpKey, map[string]any{"alg": "ES256", "typ": bindTyp, "kid": "vk"}, f.claims()), RejectVoucherInvalid},
		{"not a JWS", "a.b", RejectVoucherInvalid},
		{"tampered claims", func() string {
			s := f.statement(t, nil)
			p := strings.Split(s, ".")
			c := f.claims()
			c["org"] = "https://evil.example"
			cb, _ := json.Marshal(c)
			return p[0] + "." + base64.RawURLEncoding.EncodeToString(cb) + "." + p[2]
		}(), RejectVoucherInvalid},
		{"trailing data in the claims", func() string {
			cb, _ := json.Marshal(f.claims())
			hb, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": bindTyp, "kid": "vk"})
			in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(append(cb, []byte(`{}`)...))
			return in + "." + base64.RawURLEncoding.EncodeToString(signRaw64(t, f.voucher, []byte(in)))
		}(), RejectVoucherInvalid},
	}
	for _, tc := range cases {
		p, err := f.verify(tc.bind)
		if err == nil {
			t.Errorf("%s: accepted (%+v)", tc.name, p)
			continue
		}
		if got := RejectReason(err); got != tc.reason {
			t.Errorf("%s: reason %q, want %q (%v)", tc.name, got, tc.reason, err)
		}
	}

	// No issuer configured: a statement is refused, never skipped.
	f.verifier.Issuer = ""
	if _, err := f.verify(f.statement(t, nil)); err == nil {
		t.Error("a statement accepted with no issuer configured")
	}
	// No session key in the context: refused.
	f.verifier.Issuer = testIssuer
	env := *f.env
	env.Bind = f.statement(t, nil)
	if _, err := f.verifier.Verify(&env, VerifyContext{EncStaticPub: f.encPub, Now: f.now}); err == nil {
		t.Error("a statement accepted with no session key to check spk against")
	}
}

func TestIsSerialisedOrigin(t *testing.T) {
	for _, ok := range []string{"https://drive.privasys.org", "https://a.example:8443", "http://localhost:3000", "http://127.0.0.1:5173", "http://localhost"} {
		if !isSerialisedOrigin(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "https://drive.privasys.org/", "https://drive.privasys.org/x", "https://a.example?q", "https://a.example#f",
		"https://u@a.example", "HTTPS://a.example", "http://a.example", "http://[::1]:80", "ftp://a.example", "drive.privasys.org", "https://"} {
		if isSerialisedOrigin(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

// From the bootstrap to the app: a verified statement's client and origin are
// kept on the session and reach the app on a sealed request; the bootstrap
// hands the verifier the raw session key; a caller's own copies never pass.
func TestBindFromBootstrapToTheApp(t *testing.T) {
	var gotCtx VerifyContext
	m := NewManager()
	m.SetEncAuthVerifier(siteVerdict{ctx: &gotCtx, client: "privasys-platform", origin: "https://drive.privasys.org"})
	sdk, _ := ecdh.P256().GenerateKey(rand.Reader)
	body := `{"sdk_pub":"` + base64.RawURLEncoding.EncodeToString(sdk.PublicKey().Bytes()) + `","encauth":{"v":1,"payload":"YQ","bind":"x"}}`
	w := httptest.NewRecorder()
	m.Middleware(http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest(http.MethodPost, initPath, strings.NewReader(body)))
	var res struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || w.Code != 200 {
		t.Fatalf("bootstrap: %d %s", w.Code, w.Body)
	}
	if string(gotCtx.SDKPub) != string(sdk.PublicKey().Bytes()) {
		t.Fatal("the verifier was not given the bootstrap's session key")
	}
	m.mu.RLock()
	sess := m.sessions[res.SessionID]
	m.mu.RUnlock()
	if sess == nil || sess.ClientID != "privasys-platform" || sess.Origin != "https://drive.privasys.org" || sess.Sub != "user-1" {
		t.Fatalf("session %+v", sess)
	}
}

type siteVerdict struct {
	ctx            *VerifyContext
	client, origin string
}

func (v siteVerdict) Verify(_ *EncAuthEnvelope, vc VerifyContext) (*EncAuthPayload, error) {
	*v.ctx = vc
	return &EncAuthPayload{Sub: "user-1", SID: "sid", ClientID: v.client, Origin: v.origin}, nil
}

// Every leg: a sealed v1 request, a sealed v2 request and a v2 WebSocket
// open carry the session's client and origin to the app, and a caller's
// own copies are dropped (v1, outer headers) or refused (v2, sealed headers).
// A session without a statement sends neither.
func TestBindHeadersOnEveryLeg(t *testing.T) {
	t.Run("v1 sealed request", func(t *testing.T) {
		m := NewManager()
		var got http.Header
		srv := httptest.NewServer(m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = r.Header.Clone()
		})))
		defer srv.Close()
		for _, withSite := range []bool{true, false} {
			sess, seal := testSession(t, m, "user-1")
			sess.Host = hostKey(strings.TrimPrefix(srv.URL, "http://"))
			if withSite {
				sess.ClientID, sess.Origin = "privasys-platform", "https://drive.privasys.org"
			}
			req, _ := http.NewRequest(http.MethodPost, srv.URL+"/x", strings.NewReader(string(seal("POST", "/x", []byte(`{}`), 0))))
			req.Header.Set("Content-Type", sealedContentType)
			req.Header.Set("Authorization", authScheme+" "+sess.ID)
			req.Header.Set(edge.ClientHeader, "attacker")
			req.Header.Set(edge.OriginHeader, "https://evil.example")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			wantC, wantO := "", ""
			if withSite {
				wantC, wantO = "privasys-platform", "https://drive.privasys.org"
			}
			if got.Get(edge.ClientHeader) != wantC || got.Get(edge.OriginHeader) != wantO || len(got.Values(edge.OriginHeader)) > 1 {
				t.Fatalf("withSite %v: client %q origin %v", withSite, got.Get(edge.ClientHeader), got.Values(edge.OriginHeader))
			}
		}
		// Plaintext passthrough: a caller's copies are stripped.
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/plain", nil)
		req.Header.Set(edge.ClientHeader, "attacker")
		req.Header.Set(edge.OriginHeader, "https://evil.example")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got.Get(edge.ClientHeader) != "" || got.Get(edge.OriginHeader) != "" {
			t.Fatal("passthrough kept a caller's client or origin")
		}
	})

	t.Run("v2 sealed request", func(t *testing.T) {
		var got *http.Request
		c := newV2Client(t, NewManager(), func(w http.ResponseWriter, r *http.Request) { got = r })
		c.sess.ClientID, c.sess.Origin = "privasys-platform", "https://drive.privasys.org"
		r, ctr := c.outer(v2Request{Method: "GET", Target: "/x"})
		r.Header.Set(edge.OriginHeader, "https://evil.example") // outside the seal
		c.single(c.serve(r), "/x", ctr)
		if got.Header.Get(edge.ClientHeader) != "privasys-platform" || got.Header.Get(edge.OriginHeader) != "https://drive.privasys.org" {
			t.Fatalf("headers %v", got.Header)
		}
		// A caller's sealed copy is refused, never passed or merged.
		got = nil
		r, ctr = c.outer(v2Request{Method: "GET", Target: "/y", Headers: []sealedHeader{{"x-privasys-origin", "https://evil.example"}}})
		res := c.single(c.serve(r), "/y", ctr)
		if got != nil || refusedCode(res) == "" {
			t.Fatalf("a sealed x-privasys-origin was not refused (%d, %q)", res.Status, refusedCode(res))
		}
		// Without a statement: neither header.
		c.sess.ClientID, c.sess.Origin = "", ""
		r, ctr = c.outer(v2Request{Method: "GET", Target: "/z"})
		c.single(c.serve(r), "/z", ctr)
		if _, ok := got.Header[edge.ClientHeader]; ok {
			t.Fatal("client set without a statement")
		}
		if _, ok := got.Header[edge.OriginHeader]; ok {
			t.Fatal("origin set without a statement")
		}
	})

	t.Run("v2 WebSocket open", func(t *testing.T) {
		h := sealedRequestHeader([]sealedHeader{{"sec-websocket-protocol", "chat"}}, &Session{Sub: "user-1", ClientID: "privasys-platform", Origin: "https://drive.privasys.org"})
		if h.Get(edge.SubHeader) != "user-1" || h.Get(edge.ClientHeader) != "privasys-platform" || h.Get(edge.OriginHeader) != "https://drive.privasys.org" {
			t.Fatalf("ws open headers %v", h)
		}
		h = sealedRequestHeader(nil, &Session{Sub: "user-1"})
		if h.Get(edge.ClientHeader) != "" || h.Get(edge.OriginHeader) != "" {
			t.Fatalf("ws open without a statement %v", h)
		}
	})
}

// A member named twice is refused, in the claims and in the header: two
// readers could otherwise take different copies of what was signed.
func TestBindDuplicateMembersRefused(t *testing.T) {
	f := newBindFixture(t)
	signRawJSON := func(header, claims string) string {
		in := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(claims))
		return in + "." + base64.RawURLEncoding.EncodeToString(signRaw64(t, f.voucher, []byte(in)))
	}
	hdr := `{"alg":"ES256","typ":"` + bindTyp + `","kid":"vk"}`
	cb, _ := json.Marshal(f.claims())
	good := string(cb)
	if _, err := f.verify(signRawJSON(hdr, good)); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	dupOrg := strings.TrimSuffix(good, "}") + `,"org":"https://evil.example"}`
	if _, err := f.verify(signRawJSON(hdr, dupOrg)); err == nil || RejectReason(err) != RejectVoucherInvalid {
		t.Fatalf("a duplicated org was accepted (%v)", err)
	}
	dupKid := `{"alg":"ES256","typ":"` + bindTyp + `","kid":"nope","kid":"vk"}`
	if _, err := f.verify(signRawJSON(dupKid, good)); err == nil {
		t.Fatal("a duplicated kid was accepted")
	}
}

// A name that folds to one the statement is read for, without being it, is
// refused: never read as that member, never ignored next to it.
func TestBindCaseFoldedNamesRefused(t *testing.T) {
	f := newBindFixture(t)
	signRawJSON := func(header, claims string) string {
		in := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(claims))
		return in + "." + base64.RawURLEncoding.EncodeToString(signRaw64(t, f.voucher, []byte(in)))
	}
	hdr := `{"alg":"ES256","typ":"` + bindTyp + `","kid":"vk"}`
	claims := func(edit func(c map[string]any)) string {
		c := f.claims()
		edit(c)
		b, _ := json.Marshal(c)
		return string(b)
	}
	for name, st := range map[string]string{
		`"Org" beside "org"`:                signRawJSON(hdr, claims(func(c map[string]any) { c["Org"] = "https://evil.example" })),
		`"ORG" alone`:                       signRawJSON(hdr, claims(func(c map[string]any) { c["ORG"] = c["org"]; delete(c, "org") })),
		`"ſid" (U+017F) for sid`:            signRawJSON(hdr, claims(func(c map[string]any) { c["ſid"] = c["sid"]; delete(c, "sid") })),
		`"Cid" beside "cid"`:                signRawJSON(hdr, claims(func(c map[string]any) { c["Cid"] = "other-client" })),
		`"Kid" in the header`:               signRawJSON(`{"alg":"ES256","typ":"`+bindTyp+`","kid":"vk","Kid":"nope"}`, claims(func(map[string]any) {})),
		`"\u212aid" (Kelvin) in the header`: signRawJSON(`{"alg":"ES256","typ":"`+bindTyp+`","kid":"vk","\u212aid":"nope"}`, claims(func(map[string]any) {})),
	} {
		p, err := f.verify(st)
		if err == nil {
			t.Errorf("%s: accepted (%+v)", name, p)
		} else if RejectReason(err) != RejectVoucherInvalid {
			t.Errorf("%s: reason %q", name, RejectReason(err))
		}
	}
	// "ORG" refused, so it can never be read as org: a statement whose only
	// origin is ORG does not yield one either way.
	// An unknown member that folds to nothing known stays ignored.
	if _, err := f.verify(signRawJSON(hdr, claims(func(c map[string]any) { c["Origin"] = "x" }))); err != nil {
		t.Fatalf("an unknown member was refused: %v", err)
	}
}
