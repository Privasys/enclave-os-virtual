// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package manager

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// Every operator route (wrapped in requireAuth) checks the role itself: a
// mutating one refuses a monitoring token with 403 before it reads the body
// or touches the launcher, and a read refuses a token with neither role.
// A route added under requireAuth belongs in one of these lists.
func TestOperatorRoutesCheckTheirRole(t *testing.T) {
	s := &Server{log: zap.NewNop()}
	type route struct {
		name    string
		method  string
		handler http.HandlerFunc
	}
	mutating := []route{
		{"load", http.MethodPost, s.handleLoadContainer},
		{"unload", http.MethodDelete, s.handleUnloadContainer},
		{"acme-account delete", http.MethodDelete, s.handleForgetACMEAccount},
		{"freeze", http.MethodPost, s.handleFreezeContainer},
		{"rotate-key", http.MethodPost, s.handleRotateKey},
		{"data-key rotate", http.MethodPost, s.handleRotateDataKey},
		{"data-key renew", http.MethodPost, s.handleRenewDataKey},
		{"data-key check", http.MethodPost, s.handleDataKeyCheck},
		{"key-check", http.MethodPost, s.handleContainerKeyCheck},
		{"dependencies", http.MethodPut, s.handleSetDependencies},
		{"proxy-protocol", http.MethodPut, s.handleSetProxyProtocol},
		{"volume resize", http.MethodPost, s.handleResizeVolume},
		{"volume delete", http.MethodDelete, s.handleDeleteVolume},
		{"backup start", http.MethodPost, s.handleStartBackup},
		{"backup list", http.MethodPost, s.handleListBackups},
		{"backup policy", http.MethodPut, s.handleSetBackupPolicy},
		{"backup move", http.MethodPost, s.handleStartBackupMove},
		{"tls", http.MethodPut, s.handleUpdateTLS},
		{"attestation servers", http.MethodPut, s.handleSetAttestationServers},
		{"clock config", http.MethodPut, s.handleClockConfig},
		// Reads that still need the manager role (volume and backup state).
		{"volume list", http.MethodGet, s.handleListVolumes},
		{"backup status", http.MethodGet, s.handleBackupStatus},
	}
	reads := []route{
		{"readyz", http.MethodGet, s.handleReadyz},
		{"status", http.MethodGet, s.handleStatus},
		{"api-fees", http.MethodGet, s.handleAPIFees},
		{"eventlog", http.MethodGet, s.handleEventLog},
		{"metrics", http.MethodGet, s.handleMetrics},
		{"policies", http.MethodGet, s.handleListPolicies},
		{"direct status", http.MethodGet, s.handleDirectStatus},
	}
	call := func(rt route, role string) int {
		r := httptest.NewRequest(rt.method, "/api/v1/x", strings.NewReader(`{"size":"50G","frozen":true}`))
		r.SetPathValue("name", "app")
		w := httptest.NewRecorder()
		rt.handler(w, withRole(r, role))
		return w.Code
	}
	for _, rt := range mutating {
		for _, role := range []string{"monitoring", ""} {
			if got := call(rt, role); got != http.StatusForbidden {
				t.Errorf("%s with role %q: status %d, want 403", rt.name, role, got)
			}
		}
	}
	for _, rt := range reads {
		if got := call(rt, ""); got != http.StatusForbidden {
			t.Errorf("%s with no role: status %d, want 403", rt.name, got)
		}
	}
}

// A monitoring token cannot start a backup: the job would pull the volume's
// keys from the vaults and write the data to a bucket the request names.
func TestMonitoringCannotStartBackup(t *testing.T) {
	s := &Server{log: zap.NewNop()}
	body := `{"target":{"bucket":"b"},"vault":{"endpoints":["v:443"]}}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/volumes/app/backups", strings.NewReader(body))
	r.SetPathValue("name", "app")
	w := httptest.NewRecorder()
	s.handleStartBackup(w, withRole(r, "monitoring"))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "manager role required") {
		t.Fatalf("status %d (%s), want 403 manager role required", w.Code, w.Body.String())
	}
}
