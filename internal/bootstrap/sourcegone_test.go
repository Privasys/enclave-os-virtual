package bootstrap

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// source_gone is read from the bundle, and accepted on a renewal only: a
// rotation naming it is refused before anything else.
func TestSourceGoneIsForARenewalOnly(t *testing.T) {
	var b RotateBundle
	if err := json.Unmarshal([]byte(`{"handle":"h/v2","source_gone":["198.51.100.1:54304"]}`), &b); err != nil {
		t.Fatal(err)
	}
	if len(b.SourceGone) != 1 || b.SourceGone[0] != "198.51.100.1:54304" {
		t.Fatalf("SourceGone = %v", b.SourceGone)
	}
	err := RotateDataDEK(context.Background(), zap.NewNop(), Config{}, "/nonexistent", &b)
	if err == nil || !strings.Contains(err.Error(), "renewal only") {
		t.Fatalf("rotate with source_gone: %v", err)
	}
}
