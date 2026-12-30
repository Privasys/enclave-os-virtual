package manager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/auth"
	"github.com/Privasys/enclave-os-virtual/internal/bootstrap"
	"github.com/Privasys/enclave-os-virtual/internal/launcher"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

func TestKeyCheckAnswers(t *testing.T) {
	s := &Server{log: zap.NewNop()}
	call := func(check func(context.Context) (vaultkey.KeyCheck, error)) (int, map[string]any) {
		w := httptest.NewRecorder()
		s.keyCheck(w, withRole(httptest.NewRequest(http.MethodPost, "/x", nil), "manager"), func(*auth.AuthResult) bool { return true }, check)
		var body map[string]any
		if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return w.Code, body
	}
	fails := func(err error) func(context.Context) (vaultkey.KeyCheck, error) {
		return func(context.Context) (vaultkey.KeyCheck, error) { return vaultkey.KeyCheck{}, err }
	}
	// One at a time: a second one inside the first is refused.
	code, body := call(func(context.Context) (vaultkey.KeyCheck, error) {
		if code, body := call(fails(nil)); code != http.StatusConflict || body["code"] != "key_check_running" {
			t.Errorf("a second check: %d %v", code, body)
		}
		return vaultkey.UnknownKeyCheck("k/v1", errors.New("why")), nil
	})
	if code != http.StatusOK || body["result"] != "unknown" || body["reason"] != "why" || body["handle"] != "k/v1" || body["opens_data"] != "not_tested" {
		t.Fatalf("%d %v", code, body)
	}
	for _, tc := range []struct {
		err  error
		code int
		name any
	}{
		{bootstrap.ErrDataKeyBusy, http.StatusConflict, "data_key_busy"},
		{launcher.ErrKeyMoving, http.StatusConflict, "key_moving"},
		{launcher.ErrNotLoaded, http.StatusNotFound, nil},
		{vaultkey.ErrNoVaultKey, http.StatusNotFound, nil},
		{errors.New("x"), http.StatusInternalServerError, nil},
	} {
		if code, body := call(fails(fmt.Errorf("y: %w", tc.err))); code != tc.code || body["code"] != tc.name || body["error"] == "" {
			t.Errorf("%v: %d %v", tc.err, code, body)
		}
	}
}
