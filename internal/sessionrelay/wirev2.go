// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessionrelay

// Wire version 2 of the sealed session: the encodings, keys and rules
// (servev2.go serves it, and the bootstrap offers it with an accepted voucher).
//
//   - A request seals its method, its full target (path and query) and every
//     header the caller set, beside its body.
//   - A response seals its status and headers. A stream's first frame is its
//     head, and a sealed end frame precedes the zero-length terminator.
//   - Each direction, and each WebSocket stream, has its own key, derived from
//     the voucher the enclave accepted.
//   - Every AAD names its kind, and a response and its frames name the
//     request's counter, so an answer cannot be moved to another request.
//
// testdata/wirev2.json holds the vectors the other implementations reproduce.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
)

// wireV2 is the envelope version of a v2 sealed item.
const wireV2 = 2

const (
	// Limits on the sealed headers, counted on the encoded headers array.
	maxSealedHeaderBytes   = 64 << 10
	maxSealedHeaderEntries = 100
	// maxWSOpenBytes bounds the whole envelope of a WebSocket open: what the
	// gateway accepts before the enclave has answered (gwMuxOpenMaxBytes).
	maxWSOpenBytes = 4096
	// sessionIDLen is the length of a decoded session id.
	sessionIDLen = 16
)

// wireError is a refusal of a v2 request, with the status the relay answers.
type wireError struct {
	status int
	code   string
	msg    string
}

// refusedHeader is sealed on every answer the relay itself gives on version 2,
// with a code that says why. An app cannot produce it: its x-privasys-* headers
// are not sealed.
const refusedHeader = "x-privasys-refused"

// refusedResendInvalid is a 400 for a resend whose marker names no session of
// the caller's for this app. The first copy is not claimed, so it may still
// run; after a 400 "invalid" it cannot.
const refusedResendInvalid = "resend-invalid"

// The codes of refusals that depend on the status alone.
const (
	refusedInvalid          = "invalid"            // 400: the request breaks a rule
	refusedTooLarge         = "too-large"          // 431: its headers are over the limits
	refusedResponseTooLarge = "response-too-large" // 502: the app ran, and its headers are over them
)

func (e *wireError) Error() string { return "sealed v2: " + e.msg }

func refuse(status int, format string, args ...any) error {
	code := refusedInvalid
	switch status {
	case http.StatusRequestHeaderFieldsTooLarge:
		code = refusedTooLarge
	case http.StatusBadGateway:
		code = refusedResponseTooLarge
	}
	return refuseAs(status, code, format, args...)
}

func refuseAs(status int, code, format string, args ...any) error {
	return &wireError{status: status, code: code, msg: fmt.Sprintf(format, args...)}
}

// ── Keys ────────────────────────────────────────────────────────────

const (
	infoV2C2S   = "privasys-session/v2/c2s"
	infoV2S2C   = "privasys-session/v2/s2c"
	infoV2WSC2S = "privasys-session/v2/ws-c2s/"
	infoV2WSS2C = "privasys-session/v2/ws-s2c/"
)

// v2Keys derives the keys of one session.
type v2Keys struct{ shared, salt []byte }

// newV2Keys binds the keys to the session id and to the raw payload of the
// voucher the enclave accepted: without an accepted voucher there is no v2
// session.
func newV2Keys(shared, sessionID, voucherPayload []byte) (*v2Keys, error) {
	if len(sessionID) != sessionIDLen {
		return nil, fmt.Errorf("sealed v2: the session id is %d bytes, not %d", len(sessionID), sessionIDLen)
	}
	if len(voucherPayload) == 0 {
		return nil, errors.New("sealed v2: no voucher")
	}
	h := sha256.Sum256(voucherPayload)
	return &v2Keys{shared: bytes.Clone(shared), salt: append(bytes.Clone(sessionID), h[:]...)}, nil
}

func (k *v2Keys) raw(info string) []byte { return hkdf(k.shared, k.salt, []byte(info), 32) }

func (k *v2Keys) aead(info string) (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.raw(info))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealV2 seals pt as the envelope with counter ctr. The nonce is the counter
// alone, because the key belongs to one direction of one session or stream.
func sealV2(a cipher.AEAD, ctr uint64, pt, aad []byte) []byte {
	return encodeSealed(sealedEnvelope{V: wireV2, Ctr: ctr, Ct: a.Seal(nil, makeNonce(make([]byte, 4), ctr), pt, aad)})
}

// openV2 opens a decoded envelope.
func openV2(a cipher.AEAD, env sealedEnvelope, aad []byte) ([]byte, error) {
	return a.Open(nil, makeNonce(make([]byte, 4), env.Ctr), env.Ct, aad)
}

// decodeEnvelopeV2 decodes a v2 envelope and refuses every encoding but the
// one encodeSealed writes.
func decodeEnvelopeV2(in []byte) (sealedEnvelope, error) {
	env, err := decodeSealed(in)
	if err != nil {
		return env, err
	}
	if env.V != wireV2 {
		return env, fmt.Errorf("sealed v2: envelope version %d", env.V)
	}
	if !bytes.Equal(encodeSealed(env), in) {
		return env, errors.New("sealed v2: the envelope is not canonical")
	}
	return env, nil
}

// ── AAD ─────────────────────────────────────────────────────────────

// aadV2 is "privasys-sealed/v2:<kind>:<path>:<session id>", then ":<n>" for
// each number. path is the raw request target up to the first '?'.
func aadV2(kind, path, sessionID string, nums ...uint64) []byte {
	b := []byte("privasys-sealed/v2:" + kind + ":" + path + ":" + sessionID)
	for _, n := range nums {
		b = strconv.AppendUint(append(b, ':'), n, 10)
	}
	return b
}

func aadV2Request(path, sid string) []byte { return aadV2("req", path, sid) }

func aadV2Response(path, sid string, reqCtr uint64) []byte {
	return aadV2("res", path, sid, reqCtr)
}

// aadV2Frame is for stream frame i; frame 0 is the head.
func aadV2Frame(path, sid string, reqCtr, i uint64) []byte {
	return aadV2("frame", path, sid, reqCtr, i)
}

// aadV2End is for the end of a stream of the given number of frames.
func aadV2End(path, sid string, reqCtr, frames uint64) []byte {
	return aadV2("end", path, sid, reqCtr, frames)
}

// aadV2WS is for every frame of a WebSocket, both ways.
func aadV2WS(path, sid, streamHex string) []byte {
	return append(aadV2("ws", path, sid), ":"+streamHex...)
}

// ── Plaintexts ──────────────────────────────────────────────────────

// sealedHeader is one [name, value] pair.
type sealedHeader [2]string

type v2Request struct {
	Method  string         `cbor:"1,keyasint"`
	Target  string         `cbor:"2,keyasint"`
	Headers []sealedHeader `cbor:"3,keyasint"`
	Body    []byte         `cbor:"4,keyasint"`
	// Resend names the first copy of a request sent again after a rebind.
	Resend *v2Resend `cbor:"5,keyasint,omitempty"`
}

// v2Resend is [old session id, old counter].
type v2Resend struct {
	_       struct{} `cbor:",toarray"`
	Session []byte
	Ctr     uint64
}

type v2Response struct {
	Status  uint64         `cbor:"1,keyasint"`
	Headers []sealedHeader `cbor:"2,keyasint"`
	Body    []byte         `cbor:"3,keyasint"`
}

type v2StreamHead struct {
	Status  uint64         `cbor:"1,keyasint"`
	Headers []sealedHeader `cbor:"2,keyasint"`
}

type v2WSOpen struct {
	Target  string         `cbor:"2,keyasint"`
	Headers []sealedHeader `cbor:"3,keyasint"`
}

var v2Enc = func() cbor.EncMode {
	o := cbor.CoreDetEncOptions()
	o.NilContainers = cbor.NilContainerAsEmpty // no body is an empty bstr, never null
	m, err := o.EncMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// decodeV2 decodes a plaintext into v, a pointer to one of the structs above.
// The structs encode every key but an absent resend, so encoding the result again and
// comparing refuses whatever is not canonical: a missing, unknown, repeated
// or misplaced key, a long integer, an indefinite length, a null, a trailing
// byte.
func decodeV2(in []byte, v any) error {
	if err := cbor.Unmarshal(in, v); err != nil {
		return refuse(http.StatusBadRequest, "%v", err)
	}
	again, err := v2Enc.Marshal(v)
	if err != nil || !bytes.Equal(again, in) {
		return refuse(http.StatusBadRequest, "the plaintext is not canonical CBOR")
	}
	return nil
}

// parseV2Request decodes and checks a request's plaintext. outerPath is the
// raw target of the outer request, which carries no query. A request that
// decodes and breaks a rule is returned with the error: the copy its marker
// names must still be claimed.
func parseV2Request(pt []byte, outerPath string) (*v2Request, error) {
	var r v2Request
	if err := decodeV2(pt, &r); err != nil {
		return nil, err
	}
	if r.Resend != nil && len(r.Resend.Session) != sessionIDLen {
		return nil, refuseAs(http.StatusBadRequest, refusedResendInvalid, "the resend names no session id")
	}
	if !isToken(r.Method) || strings.EqualFold(r.Method, http.MethodConnect) {
		return &r, refuse(http.StatusBadRequest, "method %q", r.Method)
	}
	if err := checkTarget(r.Target, outerPath); err != nil {
		return &r, err
	}
	if err := checkRequestHeaders(r.Headers); err != nil {
		return &r, err
	}
	return &r, nil
}

// parseV2WSOpen decodes and checks the plaintext of a WebSocket open.
func parseV2WSOpen(pt []byte, outerPath string) (*v2WSOpen, error) {
	var o v2WSOpen
	if err := decodeV2(pt, &o); err != nil {
		return nil, err
	}
	if err := checkTarget(o.Target, outerPath); err != nil {
		return nil, err
	}
	if err := checkRequestHeaders(o.Headers); err != nil {
		return nil, err
	}
	return &o, nil
}

// checkTarget checks a sealed target against the outer one. The path may hold
// only what the gateway and Caddy pass on unchanged: they percent-encode any
// other byte, and the outer path would then differ from the sealed one.
func checkTarget(target, outerPath string) error {
	if strings.IndexByte(outerPath, '?') >= 0 {
		return refuse(http.StatusBadRequest, "the outer target has a query")
	}
	path, query, _ := strings.Cut(target, "?")
	if !strings.HasPrefix(path, "/") {
		return refuse(http.StatusBadRequest, "the target does not start with a slash")
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		switch {
		case isAlnum(c), strings.IndexByte("-._~!$&'()*+,;=:@/[]", c) >= 0:
		case c == '%' && i+2 < len(path) && isHex(path[i+1]) && isHex(path[i+2]):
			i += 2
		default:
			return refuse(http.StatusBadRequest, "the path of the target holds %q", c)
		}
	}
	for i := 0; i < len(query); i++ {
		if c := query[i]; c < 0x21 || c > 0x7e || c == '#' {
			return refuse(http.StatusBadRequest, "the query of the target holds %q", c)
		}
	}
	if path != outerPath {
		return refuse(http.StatusBadRequest, "the sealed path is not the outer one")
	}
	return nil
}

// ── Headers ─────────────────────────────────────────────────────────

// callerPrivasysHeaders are the x-privasys-* names a caller may seal: its
// credentials, which the manager reads and removes, and what an app reads
// from its callers. Any other x-privasys-* name is refused.
var callerPrivasysHeaders = map[string]bool{
	"x-privasys-spend":              true,
	"x-privasys-spend-proof":        true,
	"x-privasys-voucher":            true,
	"x-privasys-wallet-attestation": true,
	"x-privasys-wallet-proof":       true,
	"x-privasys-tools":              true,
	"x-privasys-tool-grant":         true,
	"x-privasys-dynamic-context":    true,
	"x-privasys-reproducibility":    true,
}

// refusedRequestHeaders are names a caller may not seal: what routing and
// framing own, and what a browser never lets a page set.
var refusedRequestHeaders = map[string]bool{
	"host": true, "content-length": true, "transfer-encoding": true,
	"connection": true, "keep-alive": true, "te": true, "trailer": true,
	"upgrade": true, "expect": true, "via": true, "date": true,
	"accept-encoding": true, // the browser would not decompress a sealed body
	"cookie":          true, "origin": true, "referer": true,
	"forwarded": true, "x-real-ip": true,
}

var refusedRequestPrefixes = []string{"sec-", "proxy-", "access-control-request-", "x-forwarded-"}

// checkHeaderLimits applies the limits on an encoded headers array.
func checkHeaderLimits(hs []sealedHeader) error {
	if len(hs) > maxSealedHeaderEntries {
		return refuse(http.StatusRequestHeaderFieldsTooLarge, "%d headers, at most %d", len(hs), maxSealedHeaderEntries)
	}
	if enc, err := v2Enc.Marshal(hs); err != nil || len(enc) > maxSealedHeaderBytes {
		return refuse(http.StatusRequestHeaderFieldsTooLarge, "the headers exceed %d bytes", maxSealedHeaderBytes)
	}
	return nil
}

// checkRequestHeaders applies the rules on a caller's sealed headers.
func checkRequestHeaders(hs []sealedHeader) error {
	if err := checkHeaderLimits(hs); err != nil {
		return err
	}
	seen := make(map[string]bool, len(hs))
	for _, h := range hs {
		name, value := h[0], h[1]
		// Many frameworks read X_Privasys_Sub and X-Privasys-Sub as one name.
		if !isToken(name) || name != strings.ToLower(name) || strings.Contains(name, "_") {
			return refuse(http.StatusBadRequest, "header name %q", name)
		}
		if seen[name] {
			return refuse(http.StatusBadRequest, "header %s is repeated", name)
		}
		seen[name] = true
		if !isFieldValue(value) {
			return refuse(http.StatusBadRequest, "the value of header %s", name)
		}
		refused := refusedRequestHeaders[name] ||
			strings.HasPrefix(name, "x-privasys-") && !callerPrivasysHeaders[name]
		for _, p := range refusedRequestPrefixes {
			refused = refused || strings.HasPrefix(name, p)
		}
		if name == "authorization" {
			scheme, _, _ := strings.Cut(strings.ReplaceAll(value, "\t", " "), " ")
			refused = strings.EqualFold(scheme, authScheme)
		}
		if refused {
			return refuse(http.StatusBadRequest, "header %s cannot be sealed", name)
		}
	}
	return nil
}

// droppedResponseHeaders are the app's headers that are not sealed: the
// hop-by-hop ones, the length of the unsealed body, and cookies, which page
// code would read even when HttpOnly.
var droppedResponseHeaders = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-connection": true,
	"proxy-authenticate": true, "proxy-authorization": true, "te": true,
	"trailer": true, "transfer-encoding": true, "upgrade": true,
	"content-length": true, "set-cookie": true,
}

// sealableResponseHeaders lists the headers of a response to seal, by
// lowercase name; the values of one name keep their order.
func sealableResponseHeaders(h http.Header) ([]sealedHeader, error) {
	out := make([]sealedHeader, 0, len(h))
	for name, values := range h {
		n := strings.ToLower(name)
		if droppedResponseHeaders[n] || strings.HasPrefix(n, "x-privasys-") {
			continue
		}
		for _, v := range values {
			out = append(out, sealedHeader{n, headerText(v)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out, checkHeaderLimits(out)
}

// headerText is v as text: a value that is not UTF-8 is read as Latin-1.
func headerText(v string) string {
	if utf8.ValidString(v) {
		return v
	}
	r := make([]rune, len(v))
	for i := 0; i < len(v); i++ {
		r[i] = rune(v[i])
	}
	return string(r)
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// isToken reports an RFC 9110 token.
func isToken(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isAlnum(s[i]) && strings.IndexByte("!#$%&'*+-.^_`|~", s[i]) < 0 {
			return false
		}
	}
	return s != ""
}

// isFieldValue reports an ASCII field value: no control character but tab,
// and no space or tab at either end.
func isFieldValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != '\t' && (c < 0x20 || c > 0x7e) {
			return false
		}
	}
	return s == strings.Trim(s, " \t")
}
