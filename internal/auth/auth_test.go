package auth

import (
	"slices"
	"testing"

	"go.uber.org/zap"
)

func TestNewVerifier_RequiresOIDC(t *testing.T) {
	_, err := NewVerifier(nil, zap.NewNop())
	if err == nil {
		t.Fatal("expected error when OIDC config is nil")
	}
}

func TestNewVerifier_RequiresIssuer(t *testing.T) {
	_, err := NewVerifier(&OIDCConfig{}, zap.NewNop())
	if err == nil {
		t.Fatal("expected error when issuer is empty")
	}
}

func TestNewVerifier_Defaults(t *testing.T) {
	cfg := &OIDCConfig{Issuer: "https://auth.example.com"}
	v, err := NewVerifier(cfg, zap.NewNop())
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if v.oidc.RoleClaim != "roles" {
		t.Fatalf("expected default role claim, got %s", v.oidc.RoleClaim)
	}
	if v.oidc.ManagerRole != "privasys-platform:manager" {
		t.Fatalf("expected default manager role, got %s", v.oidc.ManagerRole)
	}
	if v.oidc.MonitoringRole != "privasys-platform:monitoring" {
		t.Fatalf("expected default monitoring role, got %s", v.oidc.MonitoringRole)
	}
}

func TestHasManagerAccess(t *testing.T) {
	tests := []struct {
		name     string
		result   AuthResult
		expected bool
	}{
		{
			name:     "manager role has access",
			result:   AuthResult{Source: "oidc", Role: "manager"},
			expected: true,
		},
		{
			name:     "monitoring role denied",
			result:   AuthResult{Source: "oidc", Role: "monitoring"},
			expected: false,
		},
		{
			name:     "empty role denied",
			result:   AuthResult{Source: "oidc", Role: ""},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.result.HasManagerAccess()
			if got != tt.expected {
				t.Fatalf("HasManagerAccess() = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestIsContainerPermitted(t *testing.T) {
	r := &AuthResult{
		Source: "oidc",
		Role:   "manager",
		Containers: []ContainerPermission{
			{Name: "postgres", Digest: "sha256:abc123"},
			{Name: "myapp", Digest: "sha256:def456"},
		},
	}

	// Permitted image.
	if !r.IsContainerPermitted("registry.example.com/pg:latest@sha256:abc123") {
		t.Fatal("expected postgres to be permitted")
	}
	// Not permitted image.
	if r.IsContainerPermitted("registry.example.com/evil:latest@sha256:evil999") {
		t.Fatal("expected unknown image to be denied")
	}
	// The digest must match exactly: a longer digest that starts with the
	// claim's is another image.
	if r.IsContainerPermitted("registry.example.com/pg:latest@sha256:abc123ff") {
		t.Fatal("expected a digest that only starts with the claim's to be denied")
	}
	// Unload by name.
	if !r.IsUnloadPermitted("postgres") {
		t.Fatal("expected unload postgres to be permitted")
	}
	if r.IsUnloadPermitted("evil") {
		t.Fatal("expected unload evil to be denied")
	}
}

func TestAuthResult_NilContainers_PermitsAll(t *testing.T) {
	r := &AuthResult{Source: "oidc", Role: "manager"}
	if !r.IsContainerPermitted("anything@sha256:any") {
		t.Fatal("nil containers should permit all")
	}
	if !r.IsUnloadPermitted("anything") {
		t.Fatal("nil containers should permit all unloads")
	}
}

func TestHasMonitoringAccess(t *testing.T) {
	tests := []struct {
		name     string
		result   AuthResult
		expected bool
	}{
		{
			name:     "manager role has monitoring access",
			result:   AuthResult{Source: "oidc", Role: "manager"},
			expected: true,
		},
		{
			name:     "monitoring role has monitoring access",
			result:   AuthResult{Source: "oidc", Role: "monitoring"},
			expected: true,
		},
		{
			name:     "empty role denied",
			result:   AuthResult{Source: "oidc", Role: ""},
			expected: false,
		},
		{
			name:     "unknown role denied",
			result:   AuthResult{Source: "oidc", Role: "viewer"},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.result.HasMonitoringAccess()
			if got != tt.expected {
				t.Fatalf("HasMonitoringAccess() = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestCollectRoles_ConfiguredMap(t *testing.T) {
	claims := map[string]interface{}{
		"app_roles": map[string]interface{}{
			"privasys-platform:manager": map[string]interface{}{
				"orgId": "123",
			},
		},
	}
	if !slices.Contains(collectRoles(claims, "app_roles"), "privasys-platform:manager") {
		t.Fatal("expected configured map role to match")
	}
	if slices.Contains(collectRoles(claims, "app_roles"), "privasys-platform:monitoring") {
		t.Fatal("expected monitoring role not to match")
	}
}

func TestCollectRoles_StandardArray(t *testing.T) {
	claims := map[string]interface{}{
		"roles": []interface{}{"privasys-platform:monitoring", "user"},
	}
	if !slices.Contains(collectRoles(claims, "roles"), "privasys-platform:monitoring") {
		t.Fatal("expected standard roles array to match")
	}
	if slices.Contains(collectRoles(claims, "roles"), "privasys-platform:manager") {
		t.Fatal("expected manager role not in standard roles")
	}
}

func TestCollectRoles_KeycloakRealmAccess(t *testing.T) {
	claims := map[string]interface{}{
		"realm_access": map[string]interface{}{
			"roles": []interface{}{"privasys-platform:manager"},
		},
	}
	if !slices.Contains(collectRoles(claims, "roles"), "privasys-platform:manager") {
		t.Fatal("expected Keycloak realm_access role to match")
	}
}

func TestCollectRoles_AllClaimPaths(t *testing.T) {
	// The configure-authz gate reads the FULL role list (it looks for
	// <audience>:app:<hex>:owner|admin, not a fixed platform tier), so
	// collectRoles must surface roles from every claim path:
	// the configured claim (map or array), the standard "roles" array, and
	// Keycloak's realm_access.roles — de-duplicated.
	claims := map[string]interface{}{
		"custom": map[string]interface{}{
			"privasys-platform:app:f555f319bfa94fc0bcae2c8c714fb31a:admin": map[string]interface{}{},
		},
		"roles": []interface{}{
			"privasys-platform:monitoring",
			"privasys-platform:app:f555f319bfa94fc0bcae2c8c714fb31a:admin", // dup
			42, // non-string ignored
		},
		"realm_access": map[string]interface{}{
			"roles": []interface{}{"realm-role"},
		},
	}
	roles := collectRoles(claims, "custom")
	want := map[string]bool{
		"privasys-platform:app:f555f319bfa94fc0bcae2c8c714fb31a:admin": false,
		"privasys-platform:monitoring":                                 false,
		"realm-role":                                                   false,
	}
	for _, r := range roles {
		if _, ok := want[r]; !ok {
			t.Fatalf("unexpected role %q", r)
		}
		if want[r] {
			t.Fatalf("role %q duplicated", r)
		}
		want[r] = true
	}
	for r, seen := range want {
		if !seen {
			t.Fatalf("role %q missing from %v", r, roles)
		}
	}
}

func TestCollectRoles_Empty(t *testing.T) {
	if roles := collectRoles(map[string]interface{}{}, "roles"); len(roles) != 0 {
		t.Fatalf("expected no roles, got %v", roles)
	}
}

// A route naming a container is permitted when every image the name stands
// for is in the claim; a name with no image on the host falls back to the
// claim's names; no claim permits everything.
func TestIsTargetPermitted(t *testing.T) {
	r := &AuthResult{Role: "manager", Containers: []ContainerPermission{
		{Name: "postgres", Digest: "sha256:abc123"},
		{Name: "myapp", Digest: "sha256:def456"},
	}}
	pg := "registry.example.com/pg@sha256:abc123"
	app := "registry.example.com/app@sha256:def456"
	evil := "registry.example.com/evil@sha256:evil999"
	for _, c := range []struct {
		name   string
		target string
		images []string
		want   bool
	}{
		{"running a permitted image", "postgres", []string{pg}, true},
		{"permitted image under another name", "db", []string{pg}, true},
		{"running an image the claim lacks", "postgres", []string{evil}, false},
		{"listed name running another image", "myapp", []string{evil}, false},
		{"running permitted, loading another", "myapp", []string{app, evil}, false},
		{"running and loading permitted images", "myapp", []string{app, pg}, true},
		{"no image, listed name", "postgres", nil, true},
		{"no image, unlisted name", "evil", nil, false},
	} {
		if got := r.IsTargetPermitted(c.target, c.images); got != c.want {
			t.Errorf("%s: IsTargetPermitted(%q, %v) = %v, want %v", c.name, c.target, c.images, got, c.want)
		}
	}
	open := &AuthResult{Role: "manager"}
	if !open.IsTargetPermitted("anything", []string{evil}) || !open.IsTargetPermitted("anything", nil) {
		t.Error("nil Containers must permit every target")
	}
}
