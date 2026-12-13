package launcher

import (
	"errors"
	"strings"
	"testing"
)

func TestRefuseKeyOverData(t *testing.T) {
	err := refuseKeyOverData(func(string) (bool, error) { return true, nil }, "app", "apps.privasys.org/x/storage-kek/v19")
	if err == nil || !strings.Contains(err.Error(), "already holds data") || !strings.Contains(err.Error(), "stale key handle") {
		t.Fatalf("a volume with data: %v", err)
	}
	err = refuseKeyOverData(func(string) (bool, error) { return true, errors.New("device busy") }, "app", "h")
	if err == nil || !strings.Contains(err.Error(), "could not be checked") {
		t.Fatalf("a failed check: %v", err)
	}
	if err := refuseKeyOverData(func(string) (bool, error) { return false, nil }, "app", "h"); err != nil {
		t.Fatalf("no data: %v", err)
	}
}
