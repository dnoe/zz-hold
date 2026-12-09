package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type fakeRunner struct {
	usedOut    string
	usedErr    error
	runCalls   [][]string
	runStdin   string
	runErr     error
	consumeErr error
}

func (f *fakeRunner) Output(name string, args ...string) ([]byte, error) {
	if f.usedErr != nil {
		return nil, f.usedErr
	}
	return []byte(f.usedOut), nil
}

func (f *fakeRunner) Run(name string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	call := append([]string{name}, args...)
	f.runCalls = append(f.runCalls, call)
	if stdin != nil {
		b, err := io.ReadAll(stdin)
		f.runStdin = string(b)
		if err != nil {
			f.consumeErr = err
			if f.runErr == nil {
				return err
			}
		}
	}
	return f.runErr
}

func TestParseAllowedCommand(t *testing.T) {
	prefix := "tank/backups/alice"

	cases := []struct {
		name      string
		cmd       string
		allowSend bool
		wantOK    bool
		wantKind  string
	}{
		{"recv_subdataset", "zfs receive -s -u -o mountpoint=none -x compression tank/backups/alice/nas1", true, true, "zfs_receive"},
		{"recv_safe_props", "zfs recv -F -o canmount=off -o readonly=on -o compression=zstd -x mountpoint tank/backups/alice", true, true, "zfs_receive"},
		{"sbin_zfs_prefix", "/sbin/zfs list -H -s creation -S name tank/backups/alice", true, true, "zfs_list"},
		{"usrsbin_zfs_prefix", "/usr/sbin/zfs list -r -d 2 tank/backups/alice", true, true, "zfs_list"},
		{"list_snaps", "zfs list -H -t snapshot -o name tank/backups/alice/nas1", true, true, "zfs_list"},
		{"get_receive_token", "zfs get -H -o value receive_resume_token tank/backups/alice/nas1", true, true, "zfs_get"},
		{"get_with_flags", "zfs get -H -p -r -s local,received -t filesystem -d 1 used,avail tank/backups/alice", true, true, "zfs_get"},
		{"holds_valid", "zfs holds -H -r tank/backups/alice/nas1@day1", true, true, "zfs_holds"},
		{"send_encrypted_raw", "zfs send -w -c -I tank/backups/alice@day1 tank/backups/alice@day2", true, true, "zfs_send"},
		{"send_single_snap", "zfs send -w -L -e -p -R -n -P tank/backups/alice@day1", true, true, "zfs_send"},
		{"command_probe", "command -v zstd", true, true, "command_v"},
		{"uname_plain", "uname", true, true, "uname"},
		{"uname_s", "uname -s", true, true, "uname"},
		{"reject_empty", "   ", true, false, ""},
		{"reject_control_char", "zfs list tank/backups/alice\x00", true, false, ""},
		{"reject_short", "zfs", true, false, ""},
		{"reject_non_zfs_bin", "zpool status", true, false, ""},
		{"reject_unknown_subcmd", "zfs snapshot tank/backups/alice@s1", true, false, ""},
		{"reject_bad_probe", "command -v bash", true, false, ""},
		{"reject_destroy", "zfs destroy tank/backups/alice@day1", true, false, ""},
		{"reject_rollback", "zfs rollback tank/backups/alice@day1", true, false, ""},
		{"reject_other_tenant", "zfs receive -s tank/backups/bob/nas1", true, false, ""},
		{"reject_prefix_traversal", "zfs receive -s tank/backups/alice_other/nas1", true, false, ""},
		{"reject_dotdot", "zfs list tank/backups/alice/../bob", true, false, ""},
		{"reject_shell_meta", "zfs list tank/backups/alice; rm -rf /", true, false, ""},
		{"reject_send_when_disabled", "zfs send -w tank/backups/alice@day1", false, false, ""},
		{"reject_recv_bad_flag", "zfs receive -P tank/backups/alice", true, false, ""},
		{"reject_recv_disallowed_prop_exec", "zfs receive -o exec=on tank/backups/alice", true, false, ""},
		{"reject_recv_disallowed_mountpoint", "zfs receive -o mountpoint=/etc tank/backups/alice", true, false, ""},
		{"reject_recv_disallowed_canmount", "zfs receive -o canmount=on tank/backups/alice", true, false, ""},
		{"reject_recv_disallowed_readonly", "zfs receive -o readonly=off tank/backups/alice", true, false, ""},
		{"reject_recv_disallowed_strip", "zfs receive -x exec tank/backups/alice", true, false, ""},
		{"reject_recv_dangling_opt", "zfs receive -o", true, false, ""},
		{"reject_recv_multi_target", "zfs receive tank/backups/alice/a tank/backups/alice/b", true, false, ""},
		{"reject_list_bad_flag", "zfs list -Z tank/backups/alice", true, false, ""},
		{"reject_list_bad_val", "zfs list -o name$ tank/backups/alice", true, false, ""},
		{"reject_list_dangling_s", "zfs list -s", true, false, ""},
		{"reject_list_multi_target", "zfs list tank/backups/alice/a tank/backups/alice/b", true, false, ""},
		{"reject_get_short", "zfs get used", true, false, ""},
		{"reject_get_bad_flag", "zfs get -Z used tank/backups/alice", true, false, ""},
		{"reject_get_bad_opt_val", "zfs get -o val! used tank/backups/alice", true, false, ""},
		{"reject_get_dangling", "zfs get -o used", true, false, ""},
		{"reject_get_bad_prop", "zfs get bad!prop tank/backups/alice", true, false, ""},
		{"reject_get_outside_prefix", "zfs get used tank/backups/bob", true, false, ""},
		{"reject_holds_bad_flag", "zfs holds -p tank/backups/alice@s1", true, false, ""},
		{"reject_holds_multi_target", "zfs holds tank/backups/alice@s1 tank/backups/alice@s2", true, false, ""},
		{"reject_holds_outside", "zfs holds -H tank/backups/bob@s1", true, false, ""},
		{"reject_send_bad_flag", "zfs send -D tank/backups/alice@s1", true, false, ""},
		{"reject_send_non_snap", "zfs send tank/backups/alice", true, false, ""},
		{"reject_send_bad_incr_base", "zfs send -i tank/backups/bob@s1 tank/backups/alice@s2", true, false, ""},
		{"reject_send_multi_target", "zfs send tank/backups/alice@s1 tank/backups/alice@s2", true, false, ""},
		{"reject_send_dangling_i", "zfs send -i", true, false, ""},
		{"reject_bad_snap_chars", "zfs holds tank/backups/alice@s1/bad", true, false, ""},
		{"reject_trailing_slash", "zfs list tank/backups/alice/", true, false, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := parseAllowedCommand(tc.cmd, prefix, tc.allowSend)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if spec.Kind != tc.wantKind {
					t.Fatalf("got kind %q, want %q", spec.Kind, tc.wantKind)
				}
			} else if err == nil {
				t.Fatalf("expected rejection for %q, got spec=%+v", tc.cmd, spec)
			}
		})
	}

	// Ensure `-u` is automatically injected into zfs receive if omitted by sender.
	spec, err := parseAllowedCommand("zfs recv -F tank/backups/alice", prefix, true)
	if err != nil || len(spec.Args) < 2 || spec.Args[1] != "-u" {
		t.Fatalf("expected forced -u on recv args, got %+v err=%v", spec, err)
	}
	if datasetInPrefix("tank/backups/alice@s1", prefix, false) {
		t.Fatal("expected snapshot rejection when allowSnap=false")
	}
	if datasetInPrefix("", prefix, true) {
		t.Fatal("expected empty target rejection")
	}
	if isSafePropertyOrValue("") || isSafePropertyOrValue("bad!") {
		t.Fatal("expected invalid property rejection")
	}
	if isSafeReceiveOption("noequals") {
		t.Fatal("expected missing '=' rejection")
	}
}

func TestRunQuotaEnforcementMidStreamAndReceipts(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run(config{DatasetPrefix: "", OriginalCmd: "zfs list tank"}, strings.NewReader(""), &stdout, &stderr, &fakeRunner{}); err == nil {
		t.Fatal("expected invalid prefix error")
	}

	// command -v and uname fast paths
	stdout.Reset()
	if err := run(config{DatasetPrefix: "tank/backups/alice", OriginalCmd: "command -v zstd"}, strings.NewReader(""), &stdout, &stderr, &fakeRunner{}); err != nil || strings.TrimSpace(stdout.String()) != "zstd" {
		t.Fatalf("command -v failed: out=%q err=%v", stdout.String(), err)
	}
	stdout.Reset()
	if err := run(config{DatasetPrefix: "tank/backups/alice", OriginalCmd: "uname -s"}, strings.NewReader(""), &stdout, &stderr, &fakeRunner{}); err != nil || strings.TrimSpace(stdout.String()) != "Linux" {
		t.Fatalf("uname failed: out=%q err=%v", stdout.String(), err)
	}

	// Fail closed if dataset used query fails while --quota-bytes > 0
	frQueryFail := &fakeRunner{usedErr: errors.New("zfs get failed")}
	err := run(config{
		DatasetPrefix: "tank/backups/alice",
		QuotaBytes:    1024,
		OriginalCmd:   "zfs receive -s tank/backups/alice/host1",
	}, strings.NewReader("stream"), &stdout, &stderr, frQueryFail)
	if err == nil || !strings.Contains(err.Error(), "quota check failed") {
		t.Fatalf("expected fail-closed quota error, got %v", err)
	}

	// Pre-flight quota exceeded
	fr := &fakeRunner{usedOut: "2048\n"}
	err = run(config{
		DatasetPrefix: "tank/backups/alice",
		QuotaBytes:    1024,
		OriginalCmd:   "zfs receive -s tank/backups/alice/host1",
	}, strings.NewReader("stream"), &stdout, &stderr, fr)
	if err == nil || !strings.Contains(err.Error(), "quota exceeded") {
		t.Fatalf("expected quota exceeded error, got %v", err)
	}
	if len(fr.runCalls) != 0 {
		t.Fatalf("expected no zfs execution when quota exceeded, got %v", fr.runCalls)
	}

	// Mid-stream quota exceeded aborts receive even if pre-flight used < QuotaBytes
	frMid := &fakeRunner{usedOut: "900\n"}
	stderr.Reset()
	err = run(config{
		DatasetPrefix: "tank/backups/alice",
		QuotaBytes:    905, // only 5 bytes remaining
		ReceiptDir:    "",
		OriginalCmd:   "zfs receive -s tank/backups/alice/host1",
	}, strings.NewReader("0123456789"), &stdout, &stderr, frMid)
	if err == nil || !strings.Contains(err.Error(), "mid-stream") {
		t.Fatalf("expected mid-stream quota error, got %v", err)
	}
	if !strings.Contains(stderr.String(), `"exit_code":1`) {
		t.Fatalf("expected receipt with exit_code 1, got %q", stderr.String())
	}

	// Success right at remaining quota (5 bytes used + 5 bytes stream = 10 == QuotaBytes)
	frExact := &fakeRunner{usedOut: "5\n"}
	receiptDir := t.TempDir()
	err = run(config{
		DatasetPrefix: "tank/backups/alice",
		QuotaBytes:    10,
		ReceiptDir:    receiptDir,
		OriginalCmd:   "zfs receive -s tank/backups/alice/host1",
	}, strings.NewReader("12345"), &stdout, &stderr, frExact)
	if err != nil {
		t.Fatalf("expected exact quota match to succeed, got %v", err)
	}

	// Receipt dir error logs warning to stderr instead of failing silently
	stderr.Reset()
	fileInsteadOfDir := filepath.Join(t.TempDir(), "not-a-dir")
	_ = os.WriteFile(fileInsteadOfDir, []byte("x"), 0o600)
	writeReceipt(fileInsteadOfDir, receipt{Command: "zfs_receive"}, &stderr)
	if !strings.Contains(stderr.String(), "warning:") {
		t.Fatalf("expected mkdir receipt warning, got %q", stderr.String())
	}
	// Make directory read-only to test OpenFile failure warning
	roDir := t.TempDir()
	_ = os.Chmod(roDir, 0o500)
	defer os.Chmod(roDir, 0o700)
	stderr.Reset()
	writeReceipt(roDir, receipt{Command: "zfs_receive"}, &stderr)
	if !strings.Contains(stderr.String(), "warning:") && os.Geteuid() != 0 {
		t.Fatalf("expected open receipt warning on ro dir, got %q", stderr.String())
	}

	// limitedCountingReader zero-length read & error Message check
	var cnt atomic.Int64
	lcr := &limitedCountingReader{r: strings.NewReader("abc"), count: &cnt, limit: 2}
	if n, err := lcr.Read(nil); n != 0 || err != nil {
		t.Fatalf("zero-len Read got n=%d err=%v", n, err)
	}
	if msg := (quotaExceededError{limit: 42}).Error(); !strings.Contains(msg, "42") {
		t.Fatalf("unexpected Error(): %q", msg)
	}
}

func TestRunCLIAndExecRunner(t *testing.T) {
	// Test real execRunner Output & Run via tiny temp shell script.
	script := filepath.Join(t.TempDir(), "fake-zfs")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nif [ \"$1\" = \"get\" ]; then echo 100; exit 0; fi\nif [ \"$1\" = \"list\" ]; then echo tank/backups/alice@s1; exit 0; fi\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	er := execRunner{}
	out, err := er.Output(script, "get")
	if err != nil || strings.TrimSpace(string(out)) != "100" {
		t.Fatalf("execRunner.Output got %q err=%v", string(out), err)
	}
	var runOut, runErr bytes.Buffer
	if err := er.Run(script, []string{"list"}, strings.NewReader(""), &runOut, &runErr); err != nil {
		t.Fatalf("execRunner.Run list failed: %v", err)
	}

	// runCLI flag parse error -> 2
	var cliOut, cliErr bytes.Buffer
	if code := runCLI([]string{"--unknown-flag"}, "", strings.NewReader(""), &cliOut, &cliErr, &fakeRunner{}); code != 2 {
		t.Fatalf("bad flag code=%d, want 2", code)
	}

	// runCLI propagates *exec.ExitError exit code
	if code := runCLI([]string{"--dataset-prefix=tank/backups/alice", "--zfs-bin=" + script, "--original-cmd=zfs holds tank/backups/alice@s1"},
		"", strings.NewReader(""), &cliOut, &cliErr, er); code != 7 {
		t.Fatalf("exit error propagation got %d, want 7", code)
	}

	// runCLI non-ExitError -> 1
	if code := runCLI([]string{"--dataset-prefix="}, "", strings.NewReader(""), &cliOut, &cliErr, &fakeRunner{}); code != 1 {
		t.Fatalf("invalid config code=%d, want 1", code)
	}

	// runCLI success -> 0
	cliOut.Reset()
	if code := runCLI([]string{"--dataset-prefix=tank/backups/alice", "--zfs-bin=" + script},
		"zfs list -H tank/backups/alice", strings.NewReader(""), &cliOut, &cliErr, er); code != 0 {
		t.Fatalf("success runCLI code=%d err=%s", code, cliErr.String())
	}

	// Non-zero exit recorded in receipt via *exec.ExitError from real process
	var errOut, errErr bytes.Buffer
	if err := er.Run("/bin/sh", []string{"-c", "cat >/dev/null; exit 9"}, strings.NewReader("hi"), &errOut, &errErr); err == nil {
		t.Fatal("expected exit error from /bin/sh")
	} else {
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 9 {
			t.Fatalf("unexpected error %v", err)
		}
	}
	cliErr.Reset()
	if code := runCLI([]string{
		"--dataset-prefix=tank/backups/alice",
		"--receipt-dir=",
		"--zfs-bin=/bin/sh",
	}, "zfs receive -u tank/backups/alice", strings.NewReader("data"), &cliOut, &cliErr,
		&fakeRunner{runErr: func() error { return exec.Command("/bin/sh", "-c", "exit 5").Run() }()}); code != 5 {
		t.Fatalf("expected propagated exit code 5, got %d", code)
	}
}
