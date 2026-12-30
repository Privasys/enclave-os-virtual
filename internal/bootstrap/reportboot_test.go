package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func withDataKeyLock(t *testing.T) {
	t.Helper()
	prev := dataKeyLock
	t.Cleanup(func() { dataKeyLock = prev })
	dataKeyLock = filepath.Join(t.TempDir(), "lock")
}

// withReportPauses makes the waits instant and records them; each runs f first.
func withReportPauses(t *testing.T, f func(n int)) *[]time.Duration {
	t.Helper()
	prev := reportPause
	t.Cleanup(func() { reportPause = prev })
	var waits []time.Duration
	reportPause = func(_ context.Context, d time.Duration) {
		waits = append(waits, d)
		if f != nil {
			f(len(waits))
		}
	}
	return &waits
}

func clockReady(context.Context) error { return nil }

func soon(d time.Duration) bool  { return d >= reportSoon/2 && d < reportSoon*3/2 }
func later(d time.Duration) bool { return d >= reportLater/2 && d < reportLater*3/2 }

// Each report is sent until it is received, then never again; the clock is
// waited for first.
func TestReportsAreRepeatedUntilReceived(t *testing.T) {
	waits := withReportPauses(t, nil)
	var calls []string
	clocks := 0
	failing := func(name string, times int) *report {
		return &report{name: name, send: func(ctx context.Context) error {
			calls = append(calls, name)
			if _, limited := ctx.Deadline(); !limited {
				t.Errorf("%s: a try without a time limit", name)
			}
			if times--; times >= 0 {
				return errors.New("no answer")
			}
			return nil
		}}
	}
	sendReports(context.Background(), func(context.Context) error {
		if clocks++; clocks < 3 {
			if len(calls) != 0 {
				t.Error("sent before the clock was ready")
			}
			return errors.New("no trusted time")
		}
		return nil
	}, []*report{failing("a", 1), failing("b", 0)})
	if clocks != 3 || !slices.Equal(calls, []string{"a", "b", "a"}) {
		t.Fatalf("%d clock starts, calls %v", clocks, calls)
	}
	if len(*waits) != 3 || !soon((*waits)[0]) || !soon((*waits)[2]) {
		t.Fatalf("waits %v", *waits)
	}
}

func TestReportPace(t *testing.T) {
	for i := range 200 {
		if d := reportWait(1+i%(reportFastTries-1), errors.New("no answer")); !soon(d) {
			t.Fatalf("an early failure waits %s", d)
		}
		if d := reportWait(reportFastTries+i, errors.New("no answer")); !later(d) {
			t.Fatalf("a late failure waits %s", d)
		}
		for _, refused := range []error{errHTTPUnauthorized, errHTTPForbidden, errLocatorRefused} {
			if d := reportWait(1, fmt.Errorf("x: %w", refused)); !later(d) {
				t.Fatalf("%v waits %s", refused, d)
			}
		}
	}
	// An end of the context ends the repeats.
	ctx, cancel := context.WithCancel(context.Background())
	withReportPauses(t, func(int) { cancel() })
	tries := 0
	sendReports(ctx, clockReady, []*report{{name: "a", send: func(context.Context) error { tries++; return errors.New("x") }}})
	if tries != 1 {
		t.Fatalf("%d tries", tries)
	}
}

// The whole report of a boot against a control plane that first does not
// answer, then refuses, then accepts. A move of the /data key in between: the
// next try sends the new locator, never the one of the boot, and never what the
// disk says; none is sent while the move holds the lock.
func TestReportBoot(t *testing.T) {
	withProfile(t, "production")
	withDataKeyLock(t)
	prevStash, prevURL, prevQuote := bootLocatorStash, bootMgmtURL, getQuote
	t.Cleanup(func() { bootLocatorStash, bootMgmtURL, getQuote = prevStash, prevURL, prevQuote })
	bootLocatorStash = filepath.Join(t.TempDir(), "boot-locator.json")
	quotes := 0
	getQuote = func(rd [64]byte) ([]byte, error) { quotes++; return rd[:], nil }
	envPath := filepath.Join(t.TempDir(), "manager.env")
	if err := os.WriteFile(envPath, []byte("ENCLAVE_ID="+testEnclaveID+"\nENCLAVE_TOKEN=cred-1234567890abcdef\nMGMT_URL=https://api.developer.privasys.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	measured, status := 0, http.StatusBadGateway
	locStatus := http.StatusForbidden
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasSuffix(r.URL.Path, "/boot-challenge"):
			_, _ = w.Write([]byte(`{"nonce":"n"}`))
			return
		case r.Header.Get("Authorization") != "Bearer cred-1234567890abcdef":
			t.Errorf("%s without the credential", r.URL.Path)
		case strings.HasSuffix(r.URL.Path, "/measurements"):
			measured++
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"changed":true}`))
		default:
			var req struct {
				Locator issuedLocator `json:"locator"`
			}
			_ = json.Unmarshal(raw, &req)
			sent = append(sent, req.Locator.Handle)
			w.WriteHeader(locStatus)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "t", "locator": req.Locator})
		}
	}))
	t.Cleanup(srv.Close)
	bootMgmtURL = func(string) (string, error) { return srv.URL, nil }

	loc := headerLocator()
	loc.AttestationServer, loc.Threshold, loc.EnclaveID = "https://as.privasys.org/verify", 2, testEnclaveID
	if err := stashBootLocator(loc); err != nil {
		t.Fatal(err)
	}
	withHeader(t, locatorBlob(t, func(v *vaultLocator) { v.Handle = "written-by-the-host/v9" }))
	moved := *loc
	moved.Handle = loc.Handle + "-moved"
	var unlock func()
	waits := withReportPauses(t, func(n int) {
		switch n {
		case 1: // a move of the key starts
			var err error
			if unlock, err = lockDataKey(); err != nil {
				t.Fatal(err)
			}
			status = http.StatusOK
		case 20: // it wrote the header and ended
			keepMovedLocator(&moved)
			unlock()
		case 40:
			locStatus = http.StatusOK
		case 200:
			t.Fatal("still repeating")
		}
	})
	ReportBoot(context.Background(), Config{ManagerEnvPath: envPath}, clockReady)
	if measured != 2 {
		t.Errorf("measurements sent %d times", measured)
	}
	if n := len(sent); n < 3 || sent[0] != loc.Handle || slices.Contains(sent[1:], loc.Handle) || sent[n-1] != moved.Handle {
		t.Errorf("locators sent: %v", sent)
	}
	if quotes != measured+len(sent) {
		t.Errorf("%d quotes for %d calls", quotes, measured+len(sent))
	}
	if last := (*waits)[len(*waits)-1]; !later(last) {
		t.Errorf("a refused locator waits %s", last)
	}

	// Nothing to send with: one look, no repeat.
	if err := os.WriteFile(envPath, []byte("ENCLAVE_ID="+testEnclaveID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	*waits = nil
	ReportBoot(context.Background(), Config{ManagerEnvPath: envPath}, clockReady)
	if len(*waits) != 0 {
		t.Errorf("repeated %d times without a credential", len(*waits))
	}
}

func TestAMovedLocatorReplacesTheKeptOne(t *testing.T) {
	prev := bootLocatorStash
	t.Cleanup(func() { bootLocatorStash = prev })
	bootLocatorStash = filepath.Join(t.TempDir(), "boot-locator.json")
	loc := headerLocator()
	keepMovedLocator(loc)
	raw, err := os.ReadFile(bootLocatorStash)
	if err != nil || !strings.Contains(string(raw), loc.Handle) {
		t.Fatalf("%s, %v", raw, err)
	}
}
