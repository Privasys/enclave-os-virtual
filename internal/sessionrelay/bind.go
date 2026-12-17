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
	hm, err := jsonMembers(hb, "alg", "typ", "kid")
	if err != nil {
		return site, bindErr("header: %v", err)
	}
	alg, _, err1 := memberString(hm, "alg")
	typ, _, err2 := memberString(hm, "typ")
	kid, _, err3 := memberString(hm, "kid")
	if err := errors.Join(err1, err2, err3); err != nil {
		return site, bindErr("header: %v", err)
	}
	if alg != "ES256" || typ != bindTyp || kid == "" {
		return site, bindErr("header alg %q typ %q kid %q", alg, typ, kid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return site, bindErr("signature encoding")
	}
	key, err := resolver.PublicKey(context.Background(), kid)
	if err != nil {
		return site, bindErr("key %q: %v", kid, err)
	}
	if err := verifyES256Raw(key, sig, []byte(parts[0]+"."+parts[1])); err != nil {
		return site, bindErr("signature")
	}

	cb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return site, bindErr("claims encoding")
	}
	c, err := jsonMembers(cb, "iss", "aud", "sid", "vch", "spk", "iat", "exp", "cid", "org")
	if err != nil {
		return site, bindErr("claims: %v", err)
	}
	iss, _, err1 := memberString(c, "iss")
	aud, _, err2 := memberString(c, "aud") // a string only, never a list
	csid, _, err3 := memberString(c, "sid")
	cvch, _, err4 := memberString(c, "vch")
	cspk, _, err5 := memberString(c, "spk")
	cid, hasCid, err6 := memberString(c, "cid")
	org, hasOrg, err7 := memberString(c, "org")
	if err := errors.Join(err1, err2, err3, err4, err5, err6, err7); err != nil {
		return site, bindErr("claims: %v", err)
	}
	if iss != issuer {
		return site, bindErr("iss %q", iss)
	}
	if aud != bindAud {
		return site, bindErr("aud")
	}
	if csid == "" || csid != sid {
		return site, bindErr("sid is not this voucher's")
	}
	vch := sha256.Sum256(payloadBytes)
	if cvch != base64.RawURLEncoding.EncodeToString(vch[:]) {
		return site, bindErr("vch is not this voucher's")
	}
	spk := sha256.Sum256(sdkPub)
	if cspk != base64.RawURLEncoding.EncodeToString(spk[:]) {
		return site, bindErr("spk is not this session's key")
	}
	iat, ok1 := unixSeconds(c["iat"])
	exp, ok2 := unixSeconds(c["exp"])
	if !ok1 || !ok2 || exp <= iat || exp-iat > bindMaxLife {
		return site, bindErr("dates iat %s exp %s", c["iat"], c["exp"])
	}
	t := now.Unix()
	if t+bindSkew < iat || t-bindSkew >= exp {
		return site, fmt.Errorf("%w: now %d, iat %d, exp %d", ErrBindExpired, t, iat, exp)
	}

	if hasCid {
		if !validClientID(cid) {
			return site, bindErr("cid %q", cid)
		}
		site.ClientID = cid
	}
	if hasOrg {
		if site.ClientID == "" {
			return site, bindErr("org without cid")
		}
		if !isSerialisedOrigin(org) {
			return site, bindErr("org %q is not a serialised origin", org)
		}
		site.Origin = org
	}
	return site, nil
}

// jsonMembers reads one JSON object into its members by their exact names,
// never into a struct: encoding/json matches struct fields without regard to
// case, with Unicode folding ("ORG", "ſid" with the long s), and keeps the
// last of two matches, so two readers could take different values for what
// was signed. Refused: trailing data, a member named twice, and a member
// whose name folds to one of known without being exactly it. Unknown members
// are otherwise ignored (privasys.id may add claims).
func jsonMembers(b []byte, known ...string) (map[string]json.RawMessage, error) {
	if err := uniqueMembers(b); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	var m map[string]json.RawMessage
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("not an object")
	}
	if dec.More() {
		return nil, errors.New("trailing data")
	}
	for name := range m {
		for _, k := range known {
			if name != k && strings.EqualFold(name, k) {
				return nil, fmt.Errorf("member %q is %q in another case", name, k)
			}
		}
	}
	return m, nil
}

// memberString reads member name as a JSON string. ok is false when it is
// absent; any other type is an error.
func memberString(m map[string]json.RawMessage, name string) (string, bool, error) {
	raw, ok := m[name]
	if !ok {
		return "", false, nil
	}
	var s string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return "", true, fmt.Errorf("%s is not a string", name)
	}
	return s, true, nil
}

// unixSeconds reads a JSON number that is a positive whole number of seconds.
func unixSeconds(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var n json.Number
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&n); err != nil {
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
