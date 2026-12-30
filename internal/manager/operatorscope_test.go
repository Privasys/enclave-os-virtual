// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package manager

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/auth"
	"github.com/Privasys/enclave-os-virtual/internal/launcher"
)

const (
	scopeAppImage = "registry.example.com/app@sha256:aaa111"
	scopeOldImage = "registry.example.com/old@sha256:bbb222"
)

// scopeServer has "app" loading scopeAppImage in the launcher and "old" only
// in the persisted registry, with scopeOldImage.
func scopeServer(t *testing.T) *Server {
	t.Helper()
	l := launcher.New(launcher.Config{}, zap.NewNop())
	_, done := l.AnnounceLoad("app", scopeAppImage)
	t.Cleanup(done)
	reg := newRegistry(filepath.Join(t.TempDir(), "manager-apps.json"))
	if err := reg.Save(launcher.LoadRequest{Name: "old", Image: scopeOldImage}); err != nil {
		t.Fatal(err)
	}
	return &Server{log: zap.NewNop(), launcher: l, registry: reg}
}

func withClaim(r *http.Request, claim []auth.ContainerPermission) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), authResultKey,
		&auth.AuthResult{Role: "manager", Containers: claim}))
}

// What the claim permits on a named container: the images the name stands
// for, from the launcher, else the registry, else the name itself.
func TestPermitsContainer(t *testing.T) {
	s := scopeServer(t)
	byName := func(n string) []auth.ContainerPermission {
		return []auth.ContainerPermission{{Name: n, Digest: "sha256:zzz999"}}
	}
	byDigest := func(d string) []auth.ContainerPermission {
		return []auth.ContainerPermission{{Name: "something-else", Digest: d}}
	}
	for _, c := range []struct {
		name      string
		target    string
		claim     []auth.ContainerPermission
		container bool // permitsContainer
		replacing bool // permitsReplacing
	}{
		{"no claim", "app", nil, true, true},
		{"loading image in the claim", "app", byDigest("sha256:aaa111"), true, true},
		{"loading image not in the claim, name listed", "app", byName("app"), false, false},
		{"registry image in the claim", "old", byDigest("sha256:bbb222"), true, true},
		{"registry image not in the claim, name listed", "old", byName("old"), false, false},
		{"unknown name listed", "ghost", byName("ghost"), true, true},
		{"unknown name not listed", "ghost", byName("app"), false, true},
	} {
		w := httptest.NewRecorder()
		res := &auth.AuthResult{Role: "manager", Containers: c.claim}
		if got := s.permitsContainer(w, res, c.target); got != c.container {
			t.Errorf("%s: permitsContainer = %v, want %v", c.name, got, c.container)
		}
		if !c.container && w.Code != http.StatusForbidden {
			t.Errorf("%s: refusal status %d, want 403", c.name, w.Code)
		}
		if got := s.permitsReplacing(httptest.NewRecorder(), res, c.target); got != c.replacing {
			t.Errorf("%s: permitsReplacing = %v, want %v", c.name, got, c.replacing)
		}
	}
}

// Every operator route that names a container refuses a token whose claim
// does not permit the image that container stands for, before it acts.
func TestPerContainerRoutesEnforceTheClaim(t *testing.T) {
	s := scopeServer(t)
	// Lists "app" by name, but not the image "app" is loading.
	claim := []auth.ContainerPermission{{Name: "app", Digest: "sha256:zzz999"}}
	routes := []struct {
		name    string
		method  string
		path    string
		handler http.HandlerFunc
		body    string
	}{
		{"unload", http.MethodDelete, "/api/v1/containers/app", s.handleUnloadContainer, ""},
		{"acme-account delete", http.MethodDelete, "/api/v1/containers/app/acme-account", s.handleForgetACMEAccount, ""},
		{"freeze", http.MethodPost, "/api/v1/containers/app/freeze", s.handleFreezeContainer, `{"frozen":true}`},
		{"rotate-key", http.MethodPost, "/api/v1/containers/app/rotate-key", s.handleRotateKey, `{"phase":"add"}`},
		{"key-check", http.MethodPost, "/api/v1/containers/app/key-check", s.handleContainerKeyCheck, ""},
		{"dependencies", http.MethodPut, "/api/v1/containers/app/dependencies", s.handleSetDependencies, `{"dependencies":{"entries":[]}}`},
		{"direct status", http.MethodGet, "/api/v1/containers/app/direct", s.handleDirectStatus, ""},
		{"volume resize", http.MethodPost, "/api/v1/volumes/vol-app/resize", s.handleResizeVolume, `{"size":"50G"}`},
		{"volume delete", http.MethodDelete, "/api/v1/volumes/vol-app", s.handleDeleteVolume, ""},
		{"backup start", http.MethodPost, "/api/v1/volumes/app/backups", s.handleStartBackup, `{}`},
		{"backup status", http.MethodGet, "/api/v1/volumes/app/backups/status", s.handleBackupStatus, ""},
		{"backup list", http.MethodPost, "/api/v1/volumes/app/backups/list", s.handleListBackups, `{}`},
		{"backup policy", http.MethodPut, "/api/v1/volumes/app/backups/policy", s.handleSetBackupPolicy, `{"policy":null}`},
		{"backup move", http.MethodPost, "/api/v1/volumes/app/backups/move", s.handleStartBackupMove, `{}`},
	}
	for _, rt := range routes {
		r := httptest.NewRequest(rt.method, rt.path, strings.NewReader(rt.body))
		name := "app"
		if strings.Contains(rt.path, "vol-app") {
			name = "vol-app"
		}
		r.SetPathValue("name", name)
		w := httptest.NewRecorder()
		rt.handler(w, withClaim(r, claim))
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "not permitted by token policy") {
			t.Errorf("%s: status %d (%s), want 403 not permitted by token policy", rt.name, w.Code, w.Body.String())
		}
	}
	// The refused unload did not cancel the load on its way.
	if got := s.launcher.ImagesOf("app"); len(got) != 1 || got[0] != scopeAppImage {
		t.Fatalf("app now stands for %v, want its loading image", got)
	}
}

// A load whose own image the claim permits is still refused when it would
// replace a container running an image the claim does not.
func TestLoadCannotReplaceAContainerTheClaimDoesNotPermit(t *testing.T) {
	s := scopeServer(t)
	claim := []auth.ContainerPermission{{Name: "x", Digest: "sha256:zzz999"}}
	body := `{"name":"app","image":"registry.example.com/x@sha256:zzz999","port":10001}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/containers", strings.NewReader(body))
	w := httptest.NewRecorder()
	s.handleLoadContainer(w, withClaim(r, claim))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "not permitted by token policy") {
		t.Fatalf("status %d (%s), want 403 not permitted by token policy", w.Code, w.Body.String())
	}
}
