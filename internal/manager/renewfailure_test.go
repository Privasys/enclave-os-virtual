package manager

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/bootstrap"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

// Only a generation this enclave gave up, and only the one asked for, is
// answered "given_up".
func TestRenewFailureOutcome(t *testing.T) {
	gone := fmt.Errorf("renew: %w", &bootstrap.GivenUpError{Handle: "k/v2", Err: errors.New("x")})
	for _, tc := range []struct {
		handle, want string
		err          error
	}{
		{"k/v2", "given_up", gone},
		{"k/v3", "retry", gone},
		{"k/v2", "retry", errors.New("a vault did not answer")},
	} {
		code, got := renewFailure(tc.handle, tc.err)
		if code != http.StatusBadGateway || got["generation_outcome"] != tc.want || got["generation"] != tc.handle || got["error"] == "" {
			t.Errorf("%s: %v", tc.handle, got)
		}
	}
	code, got := renewFailure("k/v2", fmt.Errorf("renew: %w", bootstrap.ErrDataKeyBusy))
	if _, has := got["generation_outcome"]; has || code != http.StatusConflict || got["code"] != "data_key_busy" {
		t.Errorf("busy: %d %v", code, got)
	}
	code, got = renewFailure("k/v2", fmt.Errorf("renew: %w", bootstrap.ErrLowMemory))
	if _, has := got["generation_outcome"]; has || code != http.StatusConflict || got["code"] != "low_memory" || got["error"] == "" {
		t.Errorf("low memory: %d %v", code, got)
	}
}

// 409 on the two /data key routes means that another operation runs or that
// memory is short: a machine with no data disk answers something else.
func TestNoDataDiskIsNotBusy(t *testing.T) {
	prev := dataDeviceCandidates
	t.Cleanup(func() { dataDeviceCandidates = prev })
	dataDeviceCandidates = nil
	s := &Server{log: zap.NewNop()}
	for name, h := range map[string]http.HandlerFunc{"renew": s.handleRenewDataKey, "rotate": s.handleRotateDataKey} {
		w := httptest.NewRecorder()
		h(w, withRole(httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{}")), "manager"))
		if w.Code != http.StatusInternalServerError {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

// A rotation between two keys of one value is a conflict the control plane
// reads by its code; any other failure is one it may try again.
func TestRotateFailureCode(t *testing.T) {
	if code, body := rotateFailure(fmt.Errorf("x: %w", vaultkey.ErrSameKeyValue)); code != http.StatusConflict || body["code"] != "same_key_value" || body["error"] == "" {
		t.Fatalf("%d %v", code, body)
	}
	if code, body := rotateFailure(fmt.Errorf("x: %w", bootstrap.ErrLowMemory)); code != http.StatusConflict || body["code"] != "low_memory" || body["error"] == "" {
		t.Fatalf("%d %v", code, body)
	}
	if code, body := rotateFailure(errors.New("x")); code != http.StatusBadGateway || body["code"] != "" || body["error"] != "x" {
		t.Fatalf("%d %v", code, body)
	}
}
