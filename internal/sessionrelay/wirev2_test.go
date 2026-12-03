// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessionrelay

import (
	"bytes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
)

// The vectors of wire v2. This file is the Go reference: it computes them from
// the fixed keys of v1 (kats_test.go) and the pinned voucher, and compares
// them with testdata/wirev2.json, which the SDK and the Rust relay reproduce.
// A change to the file is a change of the wire format.
//
// PRIVASYS_WRITE_KATS=1 writes the file instead of comparing it.
const katV2File = "testdata/wirev2.json"

const katV2StreamHex = "00000000000000a7"

type katV2 struct {
	Note           string       `json:"note"`
	SharedSecret   string       `json:"shared_secret"`
	SessionIDRaw   string       `json:"session_id_raw"`
	SessionID      string       `json:"session_id"`
	VoucherPayload string       `json:"voucher_payload"`
	Salt           string       `json:"salt"`
	Stream         string       `json:"stream"`
	Keys           []katV2Key   `json:"keys"`
	CallerPaths    []katV2Path  `json:"caller_paths"`
	Sealed         []katV2Item  `json:"sealed"`
	Streams        []katV2Strm  `json:"streams"`
	RefusedRequest []katV2Plain `json:"refused_requests"`
	RefusedOpen    []katV2Item  `json:"refused_envelopes"`
	RefusedIDs     []string     `json:"refused_session_ids_raw"`
	WorkloadDigest katV2Digest  `json:"workload_digest_no_image_ref"`
}

// katV2Path is a path as the caller gives it, after URL parsing, and as the
// SDK must send and seal it. The relay only checks the result.
type katV2Path struct {
	Caller string `json:"caller"`
	Sent   string `json:"sent"`
}

type katV2Key struct {
	Name string `json:"name"`
	Info string `json:"info"`
	Key  string `json:"key"`
}

// katV2Item is one envelope. In refused_envelopes, key, ctr and aad are what
// the receiver expects, and the envelope must not open with them.
type katV2Item struct {
	Name      string `json:"name"`
	Key       string `json:"key"`
	Ctr       uint64 `json:"ctr"`
	AAD       string `json:"aad"`
	Plaintext string `json:"plaintext,omitempty"`
	Envelope  string `json:"envelope"`
}

// katV2Strm is a whole response stream, with its length prefixes.
type katV2Strm struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	RequestCtr uint64 `json:"request_ctr"`
	FirstCtr   uint64 `json:"first_ctr"`
	Bytes      string `json:"bytes"`
	Valid      bool   `json:"valid"`
}

// katV2Plain is a request plaintext the relay answers with a sealed status.
type katV2Plain struct {
	Name      string `json:"name"`
	OuterPath string `json:"outer_path"`
	Plaintext string `json:"plaintext"`
	Status    int    `json:"status"`
}

type katV2Digest struct {
	Fields map[string]string `json:"fields"`
	Digest string            `json:"digest"`
}

func mustEnc(t *testing.T, v any) []byte {
	t.Helper()
	b, err := v2Enc.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func katV2Keys(t *testing.T) (*v2Keys, []byte, []byte, []byte) {
	t.Helper()
	sdk, enc := katScalars(t)
	shared, err := enc.ECDH(sdk.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	sid, _ := hex.DecodeString(katSessionIDRawHex)
	voucher, err := base64.RawURLEncoding.DecodeString(katEncAuthPayloadB64)
	if err != nil {
		t.Fatal(err)
	}
	k, err := newV2Keys(shared, sid, voucher)
	if err != nil {
		t.Fatal(err)
	}
	return k, shared, sid, voucher
}

func mustAEAD(t *testing.T, k *v2Keys, info string) cipher.AEAD {
	t.Helper()
	a, err := k.aead(info)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func frame(env []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(env))), env...)
}

func buildKatV2(t *testing.T) katV2 {
	keys, shared, sidRaw, voucher := katV2Keys(t)
	sid := base64.RawURLEncoding.EncodeToString(sidRaw)
	infos := []struct{ name, info string }{
		{"c2s", infoV2C2S}, {"s2c", infoV2S2C},
		{"ws_c2s", infoV2WSC2S + katV2StreamHex}, {"ws_s2c", infoV2WSS2C + katV2StreamHex},
	}
	out := katV2{
		Note:         "Vectors of the sealed session, wire version 2. Binary values are hex; aad is UTF-8 text.",
		SharedSecret: hex.EncodeToString(shared), SessionIDRaw: katSessionIDRawHex, SessionID: sid,
		VoucherPayload: hex.EncodeToString(voucher), Salt: hex.EncodeToString(keys.salt), Stream: katV2StreamHex,
		RefusedIDs: []string{katSessionIDRawHex[:30], katSessionIDRawHex + "b0"},
		CallerPaths: []katV2Path{
			{"/a|b", "/a%7Cb"}, {"/a^b", "/a%5Eb"}, {"/a%zz", "/a%25zz"}, {"/a%", "/a%25"},
			{"/é", "/%C3%A9"}, {"/%c3%a9", "/%c3%a9"}, {"//a%2Fb/[c]", "//a%2Fb/[c]"},
		},
	}
	aeads := map[string]cipher.AEAD{}
	for _, i := range infos {
		out.Keys = append(out.Keys, katV2Key{i.name, i.info, hex.EncodeToString(keys.raw(i.info))})
		aeads[i.name] = mustAEAD(t, keys, i.info)
	}
	add := func(name, key string, ctr uint64, aad, pt []byte) {
		out.Sealed = append(out.Sealed, katV2Item{name, key, ctr, string(aad),
			hex.EncodeToString(pt), hex.EncodeToString(sealV2(aeads[key], ctr, pt, aad))})
	}
	const path = "/v1/chat/completions"

	// Requests.
	add("request_post", "c2s", 0, aadV2Request(path, sid), mustEnc(t, v2Request{
		Method: "POST", Target: path + "?stream=1&q=a|b%20c",
		Headers: []sealedHeader{{"content-type", "application/json"}, {"authorization", "Bearer kat-token"}, {"x-app", "two words"}},
		Body:    []byte(katRequestPT),
	}))
	add("request_get_without_body", "c2s", 1, aadV2Request("/healthz", sid), mustEnc(t, v2Request{Method: "GET", Target: "/healthz"}))
	add("request_percent_encoded_path", "c2s", 2, aadV2Request("//a%2Fb/%c3%a9/a%7Cb", sid),
		mustEnc(t, v2Request{Method: "DELETE", Target: "//a%2Fb/%c3%a9/a%7Cb"}))
	add("request_caller_privasys_names", "c2s", 300, aadV2Request(path, sid), mustEnc(t, v2Request{
		Method: "POST", Target: path,
		Headers: []sealedHeader{{"x-privasys-spend", "kat-spend"}, {"x-privasys-tools", "kat-tools"}},
		Body:    []byte("{}"),
	}))

	add("request_resend", "c2s", 301, aadV2Request(path, sid), mustEnc(t, v2Request{
		Method: "POST", Target: path, Body: []byte("{}"),
		Resend: &v2Resend{Session: bytes.Repeat([]byte{0xb7}, sessionIDLen), Ctr: 1000},
	}))

	// Responses.
	add("response_single", "s2c", 0, aadV2Response(path, sid, 0), mustEnc(t, v2Response{
		Status: 201, Headers: []sealedHeader{{"content-type", "application/json"}, {"link", "</a>"}, {"link", "</b>"}}, Body: []byte(katResponsePT),
	}))
	add("response_relay_error_431", "s2c", 1, aadV2Response(path, sid, 1), mustEnc(t, v2Response{
		Status: 431, Headers: []sealedHeader{{"content-type", "text/plain; charset=utf-8"}, {"x-privasys-refused", "too-large"}}, Body: []byte("sealed headers too large\n"),
	}))

	add("response_relay_error_409_replay", "s2c", 100, aadV2Response(path, sid, 0), mustEnc(t, v2Response{
		Status: 409, Headers: []sealedHeader{{"content-type", "text/plain; charset=utf-8"}, {"x-privasys-refused", "replay"}}, Body: []byte("replay\n"),
	}))

	// WebSocket: the open, its acknowledgement and one message.
	wsAAD := aadV2WS("/ws", sid, katV2StreamHex)
	add("ws_open", "ws_c2s", 0, wsAAD, mustEnc(t, v2WSOpen{Target: "/ws?room=1", Headers: []sealedHeader{{"authorization", "Bearer kat-token"}}}))
	add("ws_ack", "ws_s2c", 0, wsAAD, []byte("ack"))
	add("ws_message", "ws_c2s", 1, wsAAD, []byte("hello"))

	// Streams, from response counter 2, answering request 2.
	const reqCtr, first = 2, 2
	s2c := aeads["s2c"]
	head := frame(sealV2(s2c, first, mustEnc(t, v2StreamHead{Status: 200, Headers: []sealedHeader{{"content-type", "text/event-stream"}}}), aadV2Frame(path, sid, reqCtr, 0)))
	one := frame(sealV2(s2c, first+1, []byte("data: 1\n\n"), aadV2Frame(path, sid, reqCtr, 1)))
	two := frame(sealV2(s2c, first+2, []byte("data: 2\n\n"), aadV2Frame(path, sid, reqCtr, 2)))
	end := frame(sealV2(s2c, first+3, nil, aadV2End(path, sid, reqCtr, 3)))
	badEnd := frame(sealV2(s2c, first+3, nil, aadV2End(path, sid, reqCtr, 2)))
	cutEnd := frame(sealV2(s2c, first+3, nil, aadV2Frame(path, sid, reqCtr, 3)))
	zero := make([]byte, 4)
	stream := func(name string, valid bool, parts ...[]byte) {
		out.Streams = append(out.Streams, katV2Strm{name, path, reqCtr, first, hex.EncodeToString(bytes.Join(parts, nil)), valid})
	}
	stream("head_two_chunks_end", true, head, one, two, end, zero)
	stream("no_end", false, head, one, two, zero)
	stream("no_terminator", false, head, one, two, end)
	stream("end_with_wrong_index", false, head, one, two, badEnd, zero)
	stream("empty_frame_is_not_the_end", false, head, one, two, cutEnd, zero)
	stream("missing_chunk", false, head, two, end, zero)

	// Requests that open and are then refused.
	plain := func(name, outer string, status int, pt []byte) {
		out.RefusedRequest = append(out.RefusedRequest, katV2Plain{name, outer, hex.EncodeToString(pt), status})
	}
	hdr := func(name string, hs ...sealedHeader) {
		plain(name, "/a", 400, mustEnc(t, v2Request{Method: "GET", Target: "/a", Headers: hs}))
	}
	target := func(name, outer, tgt string) {
		plain(name, outer, 400, mustEnc(t, v2Request{Method: "GET", Target: tgt}))
	}
	target("path_differs", "/a", "/b")
	target("path_differs_in_encoding_only", "/%41", "/A")
	target("raw_pipe_in_path", "/a|b", "/a|b")
	target("invalid_escape_in_path", "/a%zz", "/a%zz")
	target("fragment", "/a", "/a?x#y")
	target("space_in_query", "/a", "/a?x y")
	target("absolute_url", "https://h/a", "https://h/a")
	target("outer_query", "/a?x=1", "/a?x=1")
	plain("method_connect", "/a", 400, mustEnc(t, v2Request{Method: "CONNECT", Target: "/a"}))
	plain("method_not_a_token", "/a", 400, mustEnc(t, v2Request{Method: "GET /", Target: "/a"}))
	hdr("asserted_name", sealedHeader{"x-privasys-sub", "someone"})
	hdr("unknown_privasys_name", sealedHeader{"x-privasys-new", "1"})
	hdr("repeated_name", sealedHeader{"x-app", "1"}, sealedHeader{"x-app", "2"})
	hdr("underscore", sealedHeader{"x_app", "1"})
	hdr("uppercase_name", sealedHeader{"X-App", "1"})
	hdr("session_scheme", sealedHeader{"authorization", "privasyssession abc"})
	hdr("cookie", sealedHeader{"cookie", "a=b"})
	hdr("forwarded_for", sealedHeader{"x-forwarded-for", "192.0.2.1"})
	hdr("line_break_in_value", sealedHeader{"x-app", "1\r\nx-other: 2"})
	hdr("space_at_the_end_of_a_value", sealedHeader{"x-app", "1 "})
	hdr("non_ascii_value", sealedHeader{"x-app", "é"})
	many := make([]sealedHeader, maxSealedHeaderEntries+1)
	for i := range many {
		many[i] = sealedHeader{"x-" + string(rune('a'+i/26)) + string(rune('a'+i%26)), ""}
	}
	plain("too_many_headers", "/a", 431, mustEnc(t, v2Request{Method: "GET", Target: "/a", Headers: many}))

	// Plaintexts that are not canonical: {1:"GET",2:"/a",3:[],4:h''}, altered.
	const good = "a4" + "0163474554" + "02622f61" + "0380" + "0440"
	if got := hex.EncodeToString(mustEnc(t, v2Request{Method: "GET", Target: "/a"})); got != good {
		t.Fatalf("plain request = %s, want %s", got, good)
	}
	for _, c := range []struct{ name, hex string }{
		{"long_integer_key", "a4" + "180163474554" + "02622f61" + "0380" + "0440"},
		{"long_length", "a4" + "017803474554" + "02622f61" + "0380" + "0440"},
		{"keys_out_of_order", "a4" + "02622f61" + "0163474554" + "0380" + "0440"},
		{"trailing_byte", good + "00"},
		{"missing_body", "a3" + "0163474554" + "02622f61" + "0380"},
		{"null_body", "a4" + "0163474554" + "02622f61" + "0380" + "04f6"},
		{"unknown_key", "a5" + "0163474554" + "02622f61" + "0380" + "0440" + "0600"},
		{"repeated_key", "a5" + "0163474554" + "02622f61" + "0380" + "0440" + "0440"},
		{"indefinite_map", "bf" + good[2:] + "ff"},
		{"resend_null", "a5" + good[2:] + "05f6"},
		{"resend_without_a_counter", "a5" + good[2:] + "058150" + strings.Repeat("b7", 16)},
		{"resend_of_three", "a5" + good[2:] + "058350" + strings.Repeat("b7", 16) + "0000"},
		{"resend_session_id_of_15_bytes", "a5" + good[2:] + "05824f" + strings.Repeat("b7", 15) + "00"},
		{"resend_counter_long_integer", "a5" + good[2:] + "058250" + strings.Repeat("b7", 16) + "1800"},
		{"header_of_three", "a4" + "0163474554" + "02622f61" + "0381" + "83616161626163" + "0440"},
		{"header_of_one", "a4" + "0163474554" + "02622f61" + "0381" + "816161" + "0440"},
	} {
		b, err := hex.DecodeString(c.hex)
		if err != nil {
			t.Fatal(err)
		}
		plain(c.name, "/a", 400, b)
	}

	// Envelopes that must not open.
	other, err := newV2Keys(shared, sidRaw, append(bytes.Clone(voucher), 0))
	if err != nil {
		t.Fatal(err)
	}
	get := mustEnc(t, v2Request{Method: "GET", Target: "/a"})
	res := mustEnc(t, v2Response{Status: 200})
	reqAAD := aadV2Request("/a", sid)
	ok := sealV2(aeads["c2s"], 0, get, reqAAD)
	v1Env := bytes.Clone(ok)
	v1Env[3] = 1
	refusedEnv := func(name, key string, aad, env []byte) {
		out.RefusedOpen = append(out.RefusedOpen, katV2Item{Name: name, Key: key, AAD: string(aad), Envelope: hex.EncodeToString(env)})
	}
	refusedEnv("response_to_another_request", "s2c", aadV2Response("/a", sid, 1), sealV2(aeads["s2c"], 0, res, aadV2Response("/a", sid, 0)))
	refusedEnv("session_of_another_voucher", "c2s", reqAAD, sealV2(mustAEAD(t, other, infoV2C2S), 0, get, reqAAD))
	refusedEnv("v1_envelope", "c2s", reqAAD, v1Env)
	refusedEnv("envelope_with_a_trailing_byte", "c2s", reqAAD, append(bytes.Clone(ok), 0))
	// The same envelope with its counter as a one-byte integer.
	i := bytes.Index(ok, []byte("ctr")) + 3
	refusedEnv("envelope_with_a_long_integer", "c2s", reqAAD, bytes.Join([][]byte{ok[:i], {0x18, 0x00}, ok[i+1:]}, nil))

	fields := map[string]string{
		WorkloadConfigMerkleRoot: katWDConfigMerkleRoot, WorkloadCodeHash: katWDCodeHash,
		WorkloadImageRef: "", WorkloadKeySource: katWDKeySource,
	}
	d := WorkloadDigest(fields)
	out.WorkloadDigest = katV2Digest{fields, hex.EncodeToString(d[:])}
	return out
}

func TestWireV2KATs(t *testing.T) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(buildKatV2(t)); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("PRIVASYS_WRITE_KATS") == "1" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(katV2File, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Fatal("vectors written; run again without PRIVASYS_WRITE_KATS")
	}
	want := readKatV2File(t)
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("the code no longer produces %s", katV2File)
	}
}

func readKatV2File(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(katV2File)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")) // a Windows checkout
}

// TestWireV2FileAsReceiver reads the file as another implementation does.
func TestWireV2FileAsReceiver(t *testing.T) {
	var f katV2
	if err := json.Unmarshal(readKatV2File(t), &f); err != nil {
		t.Fatal(err)
	}
	un := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	keys, err := newV2Keys(un(f.SharedSecret), un(f.SessionIDRaw), un(f.VoucherPayload))
	if err != nil {
		t.Fatal(err)
	}
	aeads := map[string]cipher.AEAD{}
	for _, k := range f.Keys {
		aeads[k.Name] = mustAEAD(t, keys, k.Info)
	}
	open := func(it katV2Item) ([]byte, error) {
		env, err := decodeEnvelopeV2(un(it.Envelope))
		if err != nil {
			return nil, err
		}
		if env.Ctr != it.Ctr {
			return nil, errors.New("counter")
		}
		return openV2(aeads[it.Key], env, []byte(it.AAD))
	}
	for _, it := range f.Sealed {
		pt, err := open(it)
		if err != nil || hex.EncodeToString(pt) != it.Plaintext {
			t.Errorf("%s: %v", it.Name, err)
			continue
		}
		if outer, ok := strings.CutPrefix(it.AAD, "privasys-sealed/v2:req:"); ok {
			if _, err := parseV2Request(pt, strings.TrimSuffix(outer, ":"+f.SessionID)); err != nil {
				t.Errorf("%s: %v", it.Name, err)
			}
		}
		if it.Name == "ws_open" {
			if _, err := parseV2WSOpen(pt, "/ws"); err != nil {
				t.Errorf("%s: %v", it.Name, err)
			}
		}
	}
	for _, it := range f.RefusedOpen {
		if _, err := open(it); err == nil {
			t.Errorf("%s: opened", it.Name)
		}
	}
	for _, p := range f.CallerPaths {
		if err := checkTarget(p.Sent+"?q=a|b", p.Sent); err != nil {
			t.Errorf("%s: %v", p.Sent, err)
		}
		if err := checkTarget(p.Caller, p.Caller); (err == nil) != (p.Caller == p.Sent) {
			t.Errorf("%s unencoded: %v", p.Caller, err)
		}
	}
	for _, p := range f.RefusedRequest {
		_, err := parseV2Request(un(p.Plaintext), p.OuterPath)
		var we *wireError
		if !errors.As(err, &we) || we.status != p.Status {
			t.Errorf("%s: got %v, want status %d", p.Name, err, p.Status)
		}
	}
	for _, s := range f.Streams {
		err := readKatStream(aeads["s2c"], s, un(s.Bytes), f.SessionID)
		if (err == nil) != s.Valid {
			t.Errorf("stream %s: valid=%v, got %v", s.Name, s.Valid, err)
		}
	}
	for _, id := range f.RefusedIDs {
		if _, err := newV2Keys(un(f.SharedSecret), un(id), un(f.VoucherPayload)); err == nil {
			t.Errorf("a session id of %d bytes was accepted", len(id)/2)
		}
	}
	if _, err := newV2Keys(un(f.SharedSecret), un(f.SessionIDRaw), nil); err == nil {
		t.Error("keys without a voucher")
	}
}

// readKatStream reads a stream as the SDK must: each frame under its own
// index, then the end frame, then the terminator and nothing after it.
func readKatStream(a cipher.AEAD, s katV2Strm, in []byte, sid string) error {
	ended := false
	for i := uint64(0); ; i++ {
		if len(in) < 4 {
			return errors.New("the stream stops without a terminator")
		}
		n := binary.BigEndian.Uint32(in)
		in = in[4:]
		if n == 0 {
			if !ended || len(in) != 0 {
				return errors.New("the terminator is not after the end frame")
			}
			return nil
		}
		if ended || uint32(len(in)) < n {
			return errors.New("a frame after the end, or cut short")
		}
		env, err := decodeEnvelopeV2(in[:n])
		in = in[n:]
		if err != nil || env.Ctr != s.FirstCtr+i {
			return errors.New("envelope or counter")
		}
		if _, err := openV2(a, env, aadV2Frame(s.Path, sid, s.RequestCtr, i)); err == nil {
			if len(env.Ct) == a.Overhead() {
				return errors.New("an empty frame")
			}
			continue
		}
		if _, err := openV2(a, env, aadV2End(s.Path, sid, s.RequestCtr, i)); err != nil {
			return errors.New("a frame that does not open")
		}
		ended = true
	}
}

func TestWireV2HeaderByteLimit(t *testing.T) {
	// Exactly 64 KiB of encoded array passes and one byte more does not.
	fit := func(n int) []sealedHeader { return []sealedHeader{{"x-app", strings.Repeat("a", n)}} }
	n := maxSealedHeaderBytes - (len(mustEnc(t, fit(60000))) - 60000)
	if got := len(mustEnc(t, fit(n))); got != maxSealedHeaderBytes {
		t.Fatalf("encoded %d bytes", got)
	}
	if err := checkRequestHeaders(fit(n)); err != nil {
		t.Fatal(err)
	}
	var we *wireError
	if err := checkRequestHeaders(fit(n + 1)); !errors.As(err, &we) || we.status != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("got %v", err)
	}
}

func TestWireV2ResponseHeaders(t *testing.T) {
	got, err := sealableResponseHeaders(http.Header{
		"X-B": {"2", "1"}, "X-A": {"caf\xe9"}, "Content-Type": {"text/plain"},
		"Set-Cookie": {"a=b"}, "Content-Length": {"3"}, "Connection": {"close"},
		"Transfer-Encoding": {"chunked"}, "X-Privasys-Payer-Refused": {"true"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []sealedHeader{{"content-type", "text/plain"}, {"x-a", "café"}, {"x-b", "2"}, {"x-b", "1"}}
	if !bytes.Equal(mustEnc(t, got), mustEnc(t, want)) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
