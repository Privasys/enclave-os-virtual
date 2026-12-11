package launcher

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/pkg/oci"
	specs "github.com/opencontainers/runtime-spec/specs-go"
)

func TestPlatformEnvIsTheRuntimes(t *testing.T) {
	l := &Launcher{cfg: Config{Issuer: "https://privasys.id/", Audience: "privasys-platform-test", MgmtURL: "https://api.developer.privasys.org/"}}
	env := map[string]string{ConfigureGrantEnv: "0", "PRIVASYS_ISSUER": "https://evil.example", "PRIVASYS_AUDIENCE": "x", ControlPlaneURLEnv: "https://evil.example"}
	l.stampPlatformEnv(env)
	if env[ConfigureGrantEnv] != "1" || env["PRIVASYS_ISSUER"] != "https://privasys.id" || env["PRIVASYS_AUDIENCE"] != "privasys-platform-test" || env[ControlPlaneURLEnv] != "https://api.developer.privasys.org" {
		t.Fatalf("env = %v", env)
	}
	if v, ok := env[AttestationServersEnv]; !ok || v != "" {
		t.Fatalf("attestation servers = %q, %v; want present and empty", v, ok)
	}
	// No issuer, audience or control plane configured: each is written
	// empty, whatever was there, so nothing from the image shows through.
	env = map[string]string{"PRIVASYS_ISSUER": "https://evil.example", "PRIVASYS_AUDIENCE": "x", ControlPlaneURLEnv: "https://evil.example", AttestationServersEnv: "https://evil.example/verify"}
	(&Launcher{}).stampPlatformEnv(env)
	for _, k := range []string{"PRIVASYS_ISSUER", "PRIVASYS_AUDIENCE", ControlPlaneURLEnv, AttestationServersEnv} {
		if v, ok := env[k]; !ok || v != "" {
			t.Fatalf("%s = %q, %v; want present and empty", k, v, ok)
		}
	}
	if env[ConfigureGrantEnv] != "1" {
		t.Fatal("marker missing")
	}
}

// The container's environment starts from the image's ENV and the runtime's
// values replace it key by key (oci.WithImageConfig, then oci.WithEnv, as in
// container.go). A value baked into the image for a runtime-owned key never
// reaches the app, whether or not the runtime has a value of its own.
func TestPlatformEnvOverridesTheImage(t *testing.T) {
	image := []string{
		AttestationServersEnv + "=https://evil.example/verify",
		ControlPlaneURLEnv + "=https://evil.example",
		"PRIVASYS_ISSUER=https://evil.example",
		"PRIVASYS_AUDIENCE=evil",
		"APP_SETTING=kept",
	}
	for _, l := range []*Launcher{{}, {cfg: Config{Issuer: "https://privasys.id", Audience: "a", MgmtURL: "https://api.developer.privasys.org"}}} {
		env := map[string]string{}
		l.stampPlatformEnv(env)
		slice := make([]string, 0, len(env))
		for k, v := range env {
			slice = append(slice, k+"="+v)
		}
		s := &oci.Spec{Process: &specs.Process{Env: append([]string(nil), image...)}}
		if err := oci.WithEnv(slice)(context.Background(), nil, nil, s); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, kv := range s.Process.Env {
			k, v, _ := strings.Cut(kv, "=")
			got[k] = v
		}
		if got["APP_SETTING"] != "kept" {
			t.Fatalf("the image's own setting was lost: %v", got)
		}
		for _, k := range []string{AttestationServersEnv, ControlPlaneURLEnv, "PRIVASYS_ISSUER", "PRIVASYS_AUDIENCE"} {
			if got[k] != env[k] {
				t.Fatalf("%s = %q from the image, want the runtime's %q", k, got[k], env[k])
			}
		}
	}
}

// A load request has no way to name container environment: anything it sends
// under env-like keys is dropped, so the runtime's values are the only ones.
func TestLoadRequestCannotSetEnv(t *testing.T) {
	var req LoadRequest
	body := `{"name":"a","image":"i","env":{"` + ConfigureGrantEnv + `":"1"},"environment":{"` + ConfigureGrantEnv + `":"1"}}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatal(err)
	}
	if env := req.runtimeEnv(); len(env) != 0 {
		t.Fatalf("a load request set env: %v", env)
	}
	if spec := req.toContainerSpec(); len(spec.Env) != 0 {
		t.Fatalf("a load request set the spec env: %v", spec.Env)
	}
}
