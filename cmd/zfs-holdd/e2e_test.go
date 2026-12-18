package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func findGoToolHoldd(t *testing.T) string {
	t.Helper()
	if gr := runtime.GOROOT(); gr != "" {
		cand := filepath.Join(gr, "bin", "go")
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	p, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("cannot locate go binary: %v", err)
	}
	return p
}

func TestHolddE2EOnceAndDaemonSignalShutdown(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "zfs-holdd")
	buildOut, err := exec.Command(findGoToolHoldd(t), "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go build zfs-holdd: %v\n%s", err, string(buildOut))
	}

	now := time.Now().UTC()
	freshTS := strconv.FormatInt(now.Add(-time.Hour).Unix(), 10)
	expiredTS := strconv.FormatInt(now.Add(-72*time.Hour).Unix(), 10)

	snapsFile := filepath.Join(dir, "snaps.txt")
	holdsFile := filepath.Join(dir, "holds.txt")
	_ = os.WriteFile(snapsFile, []byte("tank/backups/alice@fresh\t"+freshTS+"\ntank/backups/alice@old\t"+expiredTS+"\n"), 0o600)
	_ = os.WriteFile(holdsFile, []byte("tank/backups/alice@old\tzz_immutable\t"+expiredTS+"\n"), 0o600)

	fakeZFS := filepath.Join(dir, "fake-zfs")
	script := `#!/bin/sh
cmd="$1"
shift
case "$cmd" in
  list)
    cat "` + snapsFile + `"
    ;;
  holds)
    cat "` + holdsFile + `"
    ;;
  hold)
    [ "$1" = "--" ] && shift
    tag="$1"; snap="$2"
    printf '%s\t%s\t%s\n' "$snap" "$tag" "$(date +%s)" >> "` + holdsFile + `"
    ;;
  release)
    [ "$1" = "--" ] && shift
    tag="$1"; snap="$2"
    grep -v "^${snap}	${tag}	" "` + holdsFile + `" > "` + holdsFile + `.tmp" || true
    mv "` + holdsFile + `.tmp" "` + holdsFile + `"
    ;;
  *)
    exit 1
    ;;
esac
`
	if err := os.WriteFile(fakeZFS, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Run --once with 24h retention: locks @fresh, releases @old.
	out, err := exec.Command(bin,
		"--root-dataset=tank/backups",
		"--hold-tag=zz_immutable",
		"--retention=24h",
		"--zfs-bin="+fakeZFS,
		"--once",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("E2E --once failed: %v\n%s", err, string(out))
	}
	holdsAfter, _ := os.ReadFile(holdsFile)
	if !strings.Contains(string(holdsAfter), "tank/backups/alice@fresh\tzz_immutable") {
		t.Fatalf("expected fresh snapshot held, holds:\n%s", string(holdsAfter))
	}
	if strings.Contains(string(holdsAfter), "tank/backups/alice@old\tzz_immutable") {
		t.Fatalf("expected old snapshot released, holds:\n%s", string(holdsAfter))
	}

	// 2. Daemon mode picks up a newly arriving snapshot on ticker and exits 0 cleanly on SIGTERM.
	var dOut bytes.Buffer
	dCmd := exec.Command(bin,
		"--root-dataset=tank/backups",
		"--hold-tag=zz_immutable",
		"--interval=20ms",
		"--zfs-bin="+fakeZFS,
	)
	dCmd.Stdout = &dOut
	dCmd.Stderr = &dOut
	if err := dCmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}

	time.Sleep(40 * time.Millisecond)
	_ = os.WriteFile(snapsFile, []byte("tank/backups/alice@fresh\t"+freshTS+"\ntank/backups/alice@later\t"+freshTS+"\n"), 0o600)

	deadline := time.Now().Add(2 * time.Second)
	heldLater := false
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(holdsFile)
		if strings.Contains(string(b), "tank/backups/alice@later\tzz_immutable") {
			heldLater = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = dCmd.Process.Signal(syscall.SIGTERM)
	if err := dCmd.Wait(); err != nil {
		t.Fatalf("daemon wait after SIGTERM failed: %v\n%s", err, dOut.String())
	}
	if !heldLater {
		t.Fatalf("daemon did not hold @later before deadline; log:\n%s", dOut.String())
	}
}
