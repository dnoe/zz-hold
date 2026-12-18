package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func findGoTool(t *testing.T) string {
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

func TestGatekeeperE2ESubprocess(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "zz-gatekeeper")
	buildOut, err := exec.Command(findGoTool(t), "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go build zz-gatekeeper: %v\n%s", err, string(buildOut))
	}

	argsLog := filepath.Join(dir, "zfs_args.log")
	recvDump := filepath.Join(dir, "recv.bin")
	usedFile := filepath.Join(dir, "used.txt")
	_ = os.WriteFile(usedFile, []byte("100\n"), 0o600)

	fakeZFS := filepath.Join(dir, "fake-zfs")
	script := `#!/bin/sh
echo "$@" >> "` + argsLog + `"
if [ "$1" = "get" ]; then
  cat "` + usedFile + `"
  exit 0
fi
if [ "$1" = "receive" ]; then
  cat > "` + recvDump + `"
  exit 0
fi
if [ "$1" = "list" ]; then
  echo "tank/backups/alice@snap1"
  exit 0
fi
exit 9
`
	if err := os.WriteFile(fakeZFS, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	receiptDir := filepath.Join(dir, "receipts")
	commonArgs := []string{
		"--dataset-prefix=tank/backups/alice",
		"--quota-bytes=20000",
		"--zfs-bin=" + fakeZFS,
		"--receipt-dir=" + receiptDir,
	}

	// 1. Successful binary zfs receive forces -u, streams bytes intact, writes exact SHA-256 receipt.
	payload := bytes.Repeat([]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x7A}, 1500) // 9000 bytes
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	cmd := exec.Command(bin, commonArgs...)
	cmd.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND=zfs receive -F tank/backups/alice/nas1")
	cmd.Stdin = bytes.NewReader(payload)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("E2E receive failed: %v\n%s", err, string(out))
	}

	gotRecv, err := os.ReadFile(recvDump)
	if err != nil || !bytes.Equal(gotRecv, payload) {
		t.Fatalf("received stream mismatch: len=%d want=%d err=%v", len(gotRecv), len(payload), err)
	}
	loggedArgs, _ := os.ReadFile(argsLog)
	if !strings.Contains(string(loggedArgs), "receive -u -F -- tank/backups/alice/nas1") {
		t.Fatalf("expected forced -u and '--' in invoked zfs args, got:\n%s", string(loggedArgs))
	}

	entries, err := os.ReadDir(receiptDir)
	if err != nil {
		t.Fatalf("read receipt dir: %v", err)
	}
	var jsonlFiles []string
	var lockFiles []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".jsonl") {
			jsonlFiles = append(jsonlFiles, e.Name())
		} else if strings.HasSuffix(e.Name(), ".lock") {
			lockFiles = append(lockFiles, e.Name())
		}
	}
	if len(jsonlFiles) != 1 || len(lockFiles) != 1 {
		t.Fatalf("expected 1 receipt .jsonl and 1 .lock file, got jsonl=%v lock=%v", jsonlFiles, lockFiles)
	}
	rcptRaw, _ := os.ReadFile(filepath.Join(receiptDir, jsonlFiles[0]))
	var rcpt receipt
	if err := json.Unmarshal(bytes.TrimSpace(rcptRaw), &rcpt); err != nil {
		t.Fatalf("decode E2E receipt: %v (%q)", err, string(rcptRaw))
	}
	if rcpt.BytesIn != int64(len(payload)) || rcpt.StreamSHA256 != wantHex || rcpt.ExitCode != 0 {
		t.Fatalf("receipt mismatch: %+v want_bytes=%d want_sha=%s", rcpt, len(payload), wantHex)
	}

	// 2. Oversized stream (> remaining 19900 bytes) aborts mid-stream with non-zero exit.
	oversized := bytes.Repeat([]byte("X"), 20500)
	cmdOver := exec.Command(bin, commonArgs...)
	cmdOver.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND=zfs receive tank/backups/alice/nas1")
	cmdOver.Stdin = bytes.NewReader(oversized)
	if overOut, err := cmdOver.CombinedOutput(); err == nil || !strings.Contains(string(overOut), "mid-stream") {
		t.Fatalf("expected mid-stream abort, err=%v out=%s", err, string(overOut))
	}

	// 3. Dangerous command rejected cleanly without invoking fakeZFS.
	argsBefore, _ := os.ReadFile(argsLog)
	cmdDeny := exec.Command(bin, commonArgs...)
	cmdDeny.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND=zfs destroy -r tank/backups/alice")
	if denyOut, err := cmdDeny.CombinedOutput(); err == nil || !strings.Contains(string(denyOut), "command rejected") {
		t.Fatalf("expected rejection for zfs destroy, err=%v out=%s", err, string(denyOut))
	}
	argsAfter, _ := os.ReadFile(argsLog)
	if !bytes.Equal(argsBefore, argsAfter) {
		t.Fatalf("fakeZFS was invoked for denied command:\n%s", string(argsAfter))
	}

	// 4. Propagates zfs exit code 9 on failing subcommand.
	cmdFail := exec.Command(bin, commonArgs...)
	cmdFail.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND=zfs holds -H tank/backups/alice@snap1")
	err = cmdFail.Run()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 9 {
		t.Fatalf("expected exit code 9 propagation, got %v", err)
	}

	// 5. command -v zstd exits 1 (empty), command -v zfs exits 0, echo -n exits 0, and zfs recv -A (over quota) succeeds.
	cmdProbe := exec.Command(bin, commonArgs...)
	cmdProbe.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND=command -v zstd")
	pOut, err := cmdProbe.Output()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 || len(pOut) != 0 {
		t.Fatalf("expected exit 1 and empty stdout for command -v zstd: out=%q err=%v", string(pOut), err)
	}

	cmdProbeZFS := exec.Command(bin, commonArgs...)
	cmdProbeZFS.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND=command -v zfs")
	if zOut, err := cmdProbeZFS.Output(); err != nil || strings.TrimSpace(string(zOut)) != fakeZFS {
		t.Fatalf("command -v zfs failed: out=%q err=%v", string(zOut), err)
	}

	cmdEcho := exec.Command(bin, commonArgs...)
	cmdEcho.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND=echo -n")
	if eOut, err := cmdEcho.Output(); err != nil || len(eOut) != 0 {
		t.Fatalf("echo -n failed: out=%q err=%v", string(eOut), err)
	}

	_ = os.WriteFile(usedFile, []byte("999999\n"), 0o600)
	cmdAbort := exec.Command(bin, commonArgs...)
	cmdAbort.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND=zfs recv -A 'tank/backups/alice/nas1'")
	if aOut, err := cmdAbort.CombinedOutput(); err != nil {
		t.Fatalf("zfs recv -A over quota failed: err=%v out=%s", err, string(aOut))
	}
}
