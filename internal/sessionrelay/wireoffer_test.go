// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessionrelay

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type verdict struct{ err error }

func (v verdict) Verify(*EncAuthEnvelope, VerifyContext) (*EncAuthPayload, error) {
	if v.err != nil {
		return nil, v.err
	}
	return &EncAuthPayload{Sub: "user-1", SID: "sid"}, nil
}

// Version 2 is offered with an accepted voucher, and in no other case.
func TestBootstrapOffersV2WithAnAcceptedVoucherOnly(t *testing.T) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	for _, tc := range []struct {
		name, encauth string
		err           error
		offered       bool
	}{
		{"no voucher", "", nil, false},
		{"a refused voucher", `,"encauth":{"v":1,"payload":"YQ"}`, errors.New("refused"), false},
		{"an accepted voucher", `,"encauth":{"v":1,"payload":"YQ"}`, nil, true},
	} {
		m := NewManager()
		m.SetEncAuthVerifier(verdict{tc.err})
		w := httptest.NewRecorder()
		m.Middleware(http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest(http.MethodPost, initPath, strings.NewReader(`{"sdk_pub":"`+pub+`"`+tc.encauth+`}`)))
		var r map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil || w.Code != 200 {
			t.Fatalf("%s: %d %s", tc.name, w.Code, w.Body)
		}
		want := ""
		if tc.offered {
			want = "[1,2]"
		}
		if got := string(r["wire"]); got != want {
			t.Errorf("%s: wire = %q, want %q", tc.name, got, want)
		}
	}
}
