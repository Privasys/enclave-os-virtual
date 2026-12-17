package sessionrelay

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Privasys/enclave-os-virtual/internal/edge"
)

// The encauth-bind statement: privasys.id's signature, per bootstrap, that
// ties a voucher to the session key in front of it and names the client and
// the page origin that opened the session (voucher-key-binding.md §2,
// sealed-session-site.md §2). The frame sends it as encauth.bind.
//
// Checked when present: a statement that fails any check refuses the
// voucher, and is never taken for "no statement". A voucher without one is
// still accepted until statements are required (a later step); its session
// then carries no client and no origin.

const (
	bindTyp = "encauth-bind+jwt"
	bindAud = "privasys-encauth-bind"
	// bindMaxLife bounds exp - iat (privasys.id's EncAuthBindTTL).
	bindMaxLife = 300
	// bindSkew is the clock skew allowed on iat and exp.
	bindSkew = 30
	// bindMaxClientID bounds the client id a session carries to the app.
	bindMaxClientID = 256
)

var (
	// ErrBindInvalid: a statement that is malformed, badly signed, or for
	// another voucher, session key, issuer or audience.
	ErrBindInvalid = errors.New("encauth: bind statement invalid")
	// ErrBindExpired: a statement outside its dates on trusted time.
	ErrBindExpired = errors.New("encauth: bind statement expired")
)

type bindHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type bindClaims struct {
	Iss string          `json:"iss"`
	Aud json.RawMessage `json:"aud"`
	Sid string          `json:"sid"`
	Vch string          `json:"vch"`
	Spk string          `json:"spk"`
	Cid *string         `json:"cid"`
	Org *string         `json:"org"`
	Iat *json.Number    `json:"iat"`
	Exp *json.Number    `json:"exp"`
}

// boundSite is what a verified statement says about the session: the client
// (empty for an older statement that names none) and the page origin (empty
// when the frame named none).
type boundSite struct {
	ClientID string
	Origin   string
}

func bindErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrBindInvalid, fmt.Sprintf(format, a...))
}

// verifyBind checks a statement against the voucher payload it must name
// (payloadBytes, sid), the bootstrap's session key (sdkPub) and trusted time.
// The key is privasys.id's, from the resolver pinned to the configured issuer,
// chosen by the statement's kid: never a key the request carries.
func verifyBind(resolver JWKSResolver, issuer, jws string, payloadBytes []byte, sid string, sdkPub []byte, now time.Time) (boundSite, error) {
	var site boundSite
	if resolver == nil || issuer == "" {
		return site, bindErr("no issuer configured to check it against")
	}
	if len(sdkPub) == 0 {
		return site, bindErr("no session key to check it against")
	}
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		return site, bindErr("not a compact JWS")
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return site, bindErr("header encoding")
	}
	var hdr bindHeader
	if err := strictJSON(hb, &hdr); err != nil {
		return site, bindErr("header: %v", err)
	}
	if hdr.Alg != "ES256" || hdr.Typ != bindTyp || hdr.Kid == "" {
		return site, bindErr("header alg %q typ %q kid %q", hdr.Alg, hdr.Typ, hdr.Kid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return site, bindErr("signature encoding")
	}
	key, err := resolver.PublicKey(context.Background(), hdr.Kid)
	if err != nil {
		return site, bindErr("key %q: %v", hdr.Kid, err)
	}
	if err := verifyES256Raw(key, sig, []byte(parts[0]+"."+parts[1])); err != nil {
		return site, bindErr("signature")
	}

	cb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return site, bindErr("claims encoding")
	}
	var c bindClaims
	if err := strictJSON(cb, &c); err != nil {
		return site, bindErr("claims: %v", err)
	}
	if c.Iss != issuer {
		return site, bindErr("iss %q", c.Iss)
	}
	var aud string
	if err := json.Unmarshal(c.Aud, &aud); err != nil || aud != bindAud {
		return site, bindErr("aud")
	}
	if c.Sid == "" || c.Sid != sid {
		return site, bindErr("sid is not this voucher's")
	}
	vch := sha256.Sum256(payloadBytes)
	if c.Vch != base64.RawURLEncoding.EncodeToString(vch[:]) {
		return site, bindErr("vch is not this voucher's")
	}
	spk := sha256.Sum256(sdkPub)
	if c.Spk != base64.RawURLEncoding.EncodeToString(spk[:]) {
		return site, bindErr("spk is not this session's key")
	}
	iat, ok1 := unixSeconds(c.Iat)
	exp, ok2 := unixSeconds(c.Exp)
	if !ok1 || !ok2 || exp <= iat || exp-iat > bindMaxLife {
		return site, bindErr("dates iat %v exp %v", c.Iat, c.Exp)
	}
	t := now.Unix()
	if t+bindSkew < iat || t-bindSkew >= exp {
		return site, fmt.Errorf("%w: now %d, iat %d, exp %d", ErrBindExpired, t, iat, exp)
	}

	if c.Cid != nil {
		if !validClientID(*c.Cid) {
			return site, bindErr("cid %q", *c.Cid)
		}
		site.ClientID = *c.Cid
	}
	if c.Org != nil {
		if site.ClientID == "" {
			return site, bindErr("org without cid")
		}
		if !isSerialisedOrigin(*c.Org) {
			return site, bindErr("org %q is not a serialised origin", *c.Org)
		}
		site.Origin = *c.Org
	}
	return site, nil
}

// strictJSON decodes one JSON object and nothing after it. Unknown members
// are ignored (privasys.id may add claims); a member named twice and trailing
// data are refused: encoding/json alone would keep the last copy, so two
// readers could disagree on what was signed.
func strictJSON(b []byte, v any) error {
	if err := uniqueMembers(b); err != nil {
		return err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

func unixSeconds(n *json.Number) (int64, bool) {
	if n == nil {
		return 0, false
	}
	v, err := n.Int64()
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

// validClientID: a non-empty client id of visible ASCII, as it goes into a
// header value unchanged.
func validClientID(s string) bool {
	if s == "" || len(s) > bindMaxClientID {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// isSerialisedOrigin: scheme://host[:port], lower case, https (or http for
// localhost), nothing else: no user, path, query, fragment or trailing
// slash. It must be exactly the form it serialises to, as privasys.id's
// clients.NormaliseOrigin writes it.
func isSerialisedOrigin(s string) bool {
	if s == "" || s != strings.ToLower(s) {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Opaque != "" || u.Host == "" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return false
	}
	switch u.Scheme {
	case "https":
	case "http":
		if h := u.Hostname(); h != "localhost" && h != "127.0.0.1" {
			return false
		}
	default:
		return false
	}
	return u.Scheme+"://"+u.Host == s
}

// assert sets on h what the relay asserts about a sealed session's caller:
// the subject of an EncAuth-vouched session, and the client and page origin
// of one whose statement named them. The relay's entry stripped every
// inbound copy; a session without them leaves the headers absent.
func (s *Session) assert(h http.Header) {
	if s.Sub != "" {
		h.Set(edge.SubHeader, s.Sub)
	}
	if s.ClientID != "" {
		h.Set(edge.ClientHeader, s.ClientID)
	}
	if s.Origin != "" {
		h.Set(edge.OriginHeader, s.Origin)
	}
}

// uniqueMembers refuses a JSON object that names a member twice at its top
// level, where every value the statement is read for lives.
func uniqueMembers(b []byte) error {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return errors.New("not an object")
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		name, ok := t.(string)
		if !ok {
			return errors.New("member name")
		}
		if seen[name] {
			return fmt.Errorf("member %q named twice", name)
		}
		seen[name] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return err
		}
	}
	_, err = dec.Token() // the closing brace
	return err
}
