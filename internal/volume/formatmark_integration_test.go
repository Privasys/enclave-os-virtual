//go:build integration

package volume

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// These tests run Create on a real volume group on a loop device. Root only:
//
//	go test -tags integration -run TestFormatGuard ./internal/volume
//
// They skip when a group named VGName exists: it is not theirs. On a kernel
// without dm-integrity the volumes are made without that layer.

const guardKey = "integration-test-key"

type guardEnv struct {
	t    *testing.T
	m    *Manager
	loop string
}

func sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = lvmEnv(os.Environ(), name)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newGuardEnv(t *testing.T) *guardEnv {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if exec.Command("vgs", VGName).Run() == nil {
		t.Skip("a volume group named " + VGName + " exists already")
	}
	t.Setenv("LVM_SYSTEM_DIR", "/etc/lvm")
	args := slices.Clone(luksFormatArgs)
	if i := slices.Index(args, "--iter-time"); i >= 0 {
		args = slices.Replace(args, i, i+2, "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000")
	}
	if out, _ := exec.Command("dmsetup", "targets").Output(); !bytes.Contains(out, []byte("integrity")) &&
		exec.Command("modprobe", "dm-integrity").Run() != nil {
		t.Log("no dm-integrity on this kernel: volumes made without it")
		i := slices.Index(args, "--integrity")
		args = slices.Delete(args, i, i+2)
	}
	old := luksFormatArgs
	luksFormatArgs = args
	t.Cleanup(func() { luksFormatArgs = old })

	img := filepath.Join(t.TempDir(), "pv.img")
	if err := os.WriteFile(img, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(img, 512<<20); err != nil {
		t.Fatal(err)
	}
	loop := sh(t, "losetup", "-f", "--show", img)
	t.Cleanup(func() { _ = exec.Command("losetup", "-d", loop).Run() })
	sh(t, "vgcreate", VGName, loop)
	t.Cleanup(func() { _ = exec.Command("vgremove", "-f", "-y", VGName).Run() })
	return &guardEnv{t: t, m: NewManager(zap.NewNop()), loop: loop}
}

func (e *guardEnv) lv(name string) string { return "/dev/" + VGName + "/vol-" + name }

func (e *guardEnv) detach(name string) {
	_ = exec.Command("umount", MountBase+"/"+name).Run()
	_ = exec.Command("cryptsetup", "close", "container-"+name).Run()
	_ = exec.Command("dmsetup", "remove", "--retry", "container-"+name+"_dif").Run()
}

func (e *guardEnv) mark(name string) mark {
	e.t.Helper()
	m, err := readMark("vol-" + name)
	if err != nil {
		e.t.Fatal(err)
	}
	return m
}

// made creates a complete volume holding one file, and detaches it.
func (e *guardEnv) made(name string) {
	e.t.Helper()
	vi, err := e.m.Create(name, "128M", guardKey, false, true)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { e.detach(name) })
	if vi.FormattedAt.IsZero() {
		e.t.Fatal("a new volume does not say it was formatted")
	}
	if err := os.WriteFile(vi.MountPath+"/kept", []byte("data"), 0o600); err != nil {
		e.t.Fatal(err)
	}
	e.detach(name)
	if e.mark(name) != markNone {
		e.t.Fatal("a complete volume still carries a mark")
	}
}

func (e *guardEnv) kept(name string) {
	e.t.Helper()
	vi, err := e.m.Create(name, "128M", guardKey, true, true)
	if err != nil {
		e.t.Fatal(err)
	}
	defer e.detach(name)
	if !vi.FormattedAt.IsZero() {
		e.t.Fatal("an attached volume says it was formatted")
	}
	if b, err := os.ReadFile(vi.MountPath + "/kept"); err != nil || string(b) != "data" {
		e.t.Fatalf("data not intact: %q, %v", b, err)
	}
}

func devSum(t *testing.T, dev string) string {
	t.Helper()
	sh(t, "sync")
	sh(t, "blockdev", "--flushbufs", dev)
	f, err := os.Open(dev)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// refused checks that Create refuses the volume, writes nothing to it and
// leaves the LV there, with and without a rebuilt key.
func (e *guardEnv) refused(name, why string) {
	e.t.Helper()
	before := devSum(e.t, e.lv(name))
	for _, expectExisting := range []bool{true, false} {
		_, err := e.m.Create(name, "128M", guardKey, expectExisting, true)
		e.detach(name)
		if err == nil || !strings.Contains(err.Error(), why) {
			e.t.Fatalf("expectExisting %v: %v", expectExisting, err)
		}
	}
	if !e.m.Exists(name) {
		e.t.Fatal("the refused volume was removed")
	}
	if after := devSum(e.t, e.lv(name)); after != before {
		e.t.Fatal("the refused volume was written to")
	}
}

func TestFormatGuardKeepsData(t *testing.T) {
	e := newGuardEnv(t)
	e.made("app")
	e.kept("app")

	t.Run("key rebuilt, volume gone", func(t *testing.T) {
		if _, err := e.m.Create("gone", "64M", guardKey, true, true); err == nil || e.m.Exists("gone") {
			t.Fatalf("a new volume was made over missing data: %v", err)
		}
	})
	t.Run("missing cryptsetup", func(t *testing.T) {
		old := luksProbe
		luksProbe = func(string) error { return run("/nonexistent/cryptsetup") }
		defer func() { luksProbe = old }()
		e.refused("app", "header check failed")
	})
	e.kept("app")
	t.Run("first block of the filesystem zeroed", func(t *testing.T) {
		e.made("head")
		sh(t, "sh", "-c", "printf %s "+guardKey+" | cryptsetup open --key-file=- "+e.lv("head")+" container-head")
		sh(t, "dd", "if=/dev/zero", "of=/dev/mapper/container-head", "bs=4096", "count=1", "conv=fsync")
		e.detach("head")
		e.refused("head", "nothing was written")
	})
	t.Run("zeroed header", func(t *testing.T) {
		sh(t, "dd", "if=/dev/zero", "of="+e.lv("app"), "bs=1M", "count=16", "conv=fsync")
		e.refused("app", "not marked as never formatted")
		if holds, err := e.m.HoldsData("app"); !holds || err == nil {
			t.Fatalf("a zeroed header counts as no data: %v, %v", holds, err)
		}
	})
	t.Run("an LV from before the marks", func(t *testing.T) {
		sh(t, "lvcreate", "-L", "64M", "-n", "vol-old", VGName, "-y")
		e.refused("old", "not marked as never formatted")
	})
}

// A read error on the header, and one at the start of the filesystem: the
// sectors fail under the LV, as on a bad disk.
func TestFormatGuardReadErrors(t *testing.T) {
	e := newGuardEnv(t)
	e.made("app")
	probe := luksProbe
	size := sh(t, "blockdev", "--getsz", e.lv("app"))

	// The whole LV unreadable.
	sh(t, "dmsetup", "create", "eovbad", "--table", "0 "+size+" error")
	t.Cleanup(func() { _ = exec.Command("dmsetup", "remove", "--retry", "eovbad").Run() })
	if _, err := probeHeader("/dev/mapper/eovbad"); err == nil {
		t.Fatal("an unreadable header reads as absent")
	}
	read := readStart
	luksProbe = func(string) error { return probe("/dev/mapper/eovbad") }
	readStart = func(string) error { return read("/dev/mapper/eovbad") }
	before := devSum(t, e.lv("app"))
	for _, expectExisting := range []bool{true, false} {
		if _, err := e.m.Create("app", "128M", guardKey, expectExisting, true); err == nil || !strings.Contains(err.Error(), "cannot be read") {
			t.Fatalf("an unreadable header: %v", err)
		}
	}
	luksProbe, readStart = probe, read
	if devSum(t, e.lv("app")) != before {
		t.Fatal("the volume was written to")
	}

	// The filesystem's first block unreadable: hasExt4 gives an error.
	if _, err := hasExt4("/dev/mapper/eovbad"); err == nil {
		t.Fatal("a read error reads as an answer")
	}
	e.kept("app")
}

// Every step a crash can stop at is finished by the next attempt.
// A volume with no data yet is not prepared under an unproven key, and stays as
// it was for the next attempt. Once it has a header, such a key may open it.
func TestFormatGuardNeedsAProvenKey(t *testing.T) {
	e := newGuardEnv(t)
	if _, err := e.m.Create("none", "64M", guardKey, false, false); !errors.Is(err, ErrKeyUnproven) || e.m.Exists("none") {
		t.Fatalf("no volume: %v", err)
	}
	if err := e.m.Reserve("app", "128M"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.detach("app") })
	if _, err := e.m.Create("app", "128M", guardKey, true, false); !errors.Is(err, ErrKeyUnproven) || e.mark("app") != markIsReserved {
		t.Fatalf("reserved volume: %v", err)
	}
	if h, err := probeHeader(e.lv("app")); err != nil || h != headerAbsent {
		t.Fatalf("a header was written: %v %v", h, err)
	}
	if _, err := e.m.Create("app", "128M", guardKey, true, true); err != nil {
		t.Fatalf("proven key: %v", err)
	}
	e.detach("app")
	if _, err := e.m.Create("app", "128M", guardKey, true, false); err != nil {
		t.Fatalf("an unproven key that opens the header: %v", err)
	}
}

func TestFormatGuardFinishesACreate(t *testing.T) {
	e := newGuardEnv(t)
	format := func(name string) {
		t.Helper()
		if err := runStdin(guardKey, "cryptsetup", append(append([]string{"luksFormat"}, luksFormatArgs...), e.lv(name))...); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name string
		stop func(name string)
		want mark
	}{
		{"reserved", func(string) {}, markIsReserved},
		{"header", format, markIsReserved},
		{"marked", func(n string) {
			format(n)
			if err := setNoFS("vol-" + n); err != nil {
				t.Fatal(err)
			}
		}, markIsNoFS},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := e.m.Reserve(c.name, "64M"); err != nil {
				t.Fatal(err)
			}
			c.stop(c.name)
			if got := e.mark(c.name); got != c.want {
				t.Fatalf("mark %v", got)
			}
			// The key was created before the crash, so it is rebuilt now.
			vi, err := e.m.Create(c.name, "64M", guardKey, true, true)
			if err != nil {
				t.Fatal(err)
			}
			e.detach(c.name)
			if vi.FormattedAt.IsZero() || e.mark(c.name) != markNone {
				t.Fatalf("formatted %v, mark %v", vi.FormattedAt, e.mark(c.name))
			}
		})
	}
	t.Run("filesystem done, mark left", func(t *testing.T) {
		e.made("late")
		sh(t, "lvchange", "--addtag", markNoFS, VGName+"/vol-late")
		e.kept("late")
		if e.mark("late") != markNone {
			t.Fatal("the mark is still there")
		}
	})
	t.Run("a failed format keeps a reserved volume", func(t *testing.T) {
		if err := e.m.Reserve("keep", "64M"); err != nil {
			t.Fatal(err)
		}
		old := luksFormatArgs
		luksFormatArgs = []string{"--no-such-option"}
		_, err := e.m.Create("keep", "64M", guardKey, true, true)
		_, err2 := e.m.Create("fresh", "64M", guardKey, false, true)
		luksFormatArgs = old
		if err == nil || !e.m.Exists("keep") || e.mark("keep") != markIsReserved {
			t.Fatalf("err %v, exists %v", err, e.m.Exists("keep"))
		}
		if err2 == nil || e.m.Exists("fresh") {
			t.Fatalf("a volume this call created stayed: %v", err2)
		}
	})
}

// The last step of a rotation may be sent twice: the second time says that no
// slot holds the old key, and the volume still opens with the new one.
func TestFormatGuardOldKeySlotRemovedTwice(t *testing.T) {
	e := newGuardEnv(t)
	e.made("app")
	const newKey = "the-new-key"
	if err := e.m.AddKey("app", guardKey, newKey); err != nil {
		t.Fatal(err)
	}
	if err := e.m.RemoveKey("app", guardKey); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(string, string) error{"remove": e.m.RemoveKey, "test": e.m.TestKey} {
		if err := f("app", guardKey); !errors.Is(err, ErrKeyOpensNothing) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := e.m.TestKey("app", newKey); err != nil {
		t.Fatal(err)
	}
	if err := e.m.TestKey("missing", newKey); err == nil || errors.Is(err, ErrKeyOpensNothing) {
		t.Fatalf("a missing volume says something about the key: %v", err)
	}
}

// Two slots of one value, then the last step of a rotation sent twice: the
// volume keeps its last slot and still opens.
func TestFormatGuardLastKeySlotStays(t *testing.T) {
	e := newGuardEnv(t)
	e.made("app")
	if err := e.m.AddKey("app", guardKey, guardKey); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := e.m.RemoveKey("app", guardKey); !errors.Is(err, ErrLastKeySlot) {
			t.Fatalf("%v", err)
		}
		if err := e.m.TestKey("app", guardKey); err != nil {
			t.Fatal(err)
		}
	}
}

// An add sent twice leaves the key in two slots: both go when it is retired.
func TestFormatGuardEverySlotOfTheOldKeyGoes(t *testing.T) {
	e := newGuardEnv(t)
	e.made("app")
	const newKey = "the-new-key"
	for _, k := range []string{guardKey, newKey} {
		if err := e.m.AddKey("app", guardKey, k); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.m.RemoveKey("app", guardKey); err != nil {
		t.Fatal(err)
	}
	if err := e.m.TestKey("app", guardKey); !errors.Is(err, ErrKeyOpensNothing) {
		t.Fatalf("the old key still opens the volume: %v", err)
	}
	if err := e.m.TestKey("app", newKey); err != nil {
		t.Fatal(err)
	}
}
