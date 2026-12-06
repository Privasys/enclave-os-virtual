package manager

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/auth"
	"github.com/Privasys/enclave-os-virtual/internal/launcher"
)

// A load request mounts no host path. A manager token scoped to one image
// and one name, enough to load tenant-a, cannot use the request to bind
// another app's volume, the host's /data or /, by any spelling or mode: the
// route answers 400 naming the volume, before the load starts.
func TestLoadRouteRefusesHostVolumes(t *testing.T) {
	l := launcher.New(launcher.Config{AppDomain: "apps.test.privasys.org"}, zap.NewNop())
	s := &Server{log: zap.NewNop(), launcher: l}
	digest := "sha256:" + strings.Repeat("0", 64)
	scoped := &auth.AuthResult{Role: "manager", Containers: []auth.ContainerPermission{{Name: "tenant-a", Digest: digest}}}
	for _, v := range []string{
		"/run/containers/victim:/x",
		"/run/containers/victim:/x:ro",
		"/data:/x",
		"/:/host",
		"/mnt/../run/containers/victim:/x",
		"../../run/containers/victim:/x",
		"/mnt/model-a/../../data:/x:ro",
		"/mnt/model-a:/models:rw",
		"/mnt/model-a:/models:ro,suid",
		"/mnt/model-a:/models:ro",
		"/tmp/link-to-victim:/x:ro",
	} {
		body := `{"name":"tenant-a","image":"example.invalid/x@` + digest + `","port":10001,"volumes":["` + v + `"]}`
		r := httptest.NewRequest(http.MethodPost, "/api/v1/containers", strings.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), authResultKey, scoped))
		w := httptest.NewRecorder()
		s.handleLoadContainer(w, r)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "mounts no host path") {
			t.Errorf("volume %q: %d %s; want 400 naming the volume", v, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "volume ") {
			t.Errorf("volume %q: the refusal does not name the volume: %s", v, w.Body.String())
		}
	}
}
