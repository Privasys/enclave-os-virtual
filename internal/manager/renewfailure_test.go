package manager

import (
	"errors"
	"fmt"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/bootstrap"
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
		got := renewFailure(tc.handle, tc.err)
		if got["generation_outcome"] != tc.want || got["generation"] != tc.handle || got["error"] == "" {
			t.Errorf("%s: %v", tc.handle, got)
		}
	}
}
