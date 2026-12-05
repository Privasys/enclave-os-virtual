package auth

import (
	"testing"

	"go.uber.org/zap"
)

func claimsVerifier(t *testing.T) *Verifier {
	t.Helper()
	v, err := NewVerifier(&OIDCConfig{Issuer: "https://auth.example.com"}, zap.NewNop())
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

// A containers claim that is present but unreadable refuses the token: it
// must never read as an absent claim, which permits every container.
func TestContainersClaimUnreadableRefusesToken(t *testing.T) {
	v := claimsVerifier(t)
	bad := map[string]interface{}{
		"a string":            "not-an-image-list",
		"a number":            float64(7),
		"null":                nil,
		"an object":           map[string]interface{}{"name": "x"},
		"a list of strings":   []interface{}{"sha256:abc"},
		"a list with null":    []interface{}{nil},
		"a name not a string": []interface{}{map[string]interface{}{"name": float64(1)}},
		"a digest not a string": []interface{}{map[string]interface{}{
			"name": "x", "digest": []interface{}{"sha256:abc"}}},
	}
	for name, claim := range bad {
		raw := map[string]interface{}{"sub": "u", "containers": claim}
		if c, err := v.claimsOf(raw); err == nil {
			t.Errorf("%s: accepted, containers = %#v", name, c.Containers)
		}
	}
}

func TestContainersClaimReadable(t *testing.T) {
	v := claimsVerifier(t)

	c, err := v.claimsOf(map[string]interface{}{"sub": "u"})
	if err != nil || c.Containers != nil {
		t.Fatalf("absent claim: err %v, containers %#v; want nil (every container)", err, c.Containers)
	}

	c, err = v.claimsOf(map[string]interface{}{"sub": "u", "containers": []interface{}{}})
	if err != nil || c.Containers == nil || len(c.Containers) != 0 {
		t.Fatalf("empty list: err %v, containers %#v; want an empty limit", err, c.Containers)
	}
	r := &AuthResult{Containers: c.Containers}
	if r.IsContainerPermitted("img@sha256:abc") || r.IsUnloadPermitted("app") {
		t.Fatal("an empty list permits nothing")
	}

	c, err = v.claimsOf(map[string]interface{}{"sub": "u", "containers": []interface{}{
		map[string]interface{}{"name": "app", "digest": "sha256:abc"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	r = &AuthResult{Containers: c.Containers}
	if !r.IsContainerPermitted("img@sha256:abc") || !r.IsUnloadPermitted("app") {
		t.Fatal("the listed container is permitted")
	}
	if r.IsContainerPermitted("img@sha256:def") || r.IsUnloadPermitted("other") {
		t.Fatal("an unlisted container is refused")
	}
}
