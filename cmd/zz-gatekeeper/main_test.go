package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

type fakeRunner struct {
	usedOut  string
	usedErr  error
	runCalls [][]string
	runStdin string
	runErr   error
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
		b, _ := io.ReadAll(stdin)
		f.runStdin = string(b)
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
		{"recv_exact_prefix", "zfs recv -F tank/backups/alice", true, true, "zfs_receive"},
		{"sbin_zfs_prefix", "/sbin/zfs list -H tank/backups/alice", true, true, "zfs_list"},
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
		{"reject_recv_bad_opt_val", "zfs receive -o mountpoint=/bad! tank/backups/alice", true, false, ""},
		{"reject_recv_dangling_opt", "zfs receive -o", true, false, ""},
		{"reject_recv_multi_target", "zfs receive tank/backups/alice/a tank/backups/alice/b", true, false, ""},
		{"reject_list_bad_flag", "zfs list -Z tank/backups/alice", true, false, ""},
		{"reject_list_bad_val", "zfs list -o name$ tank/backups/alice", true, false, ""},
		{"reject_list_dangling", "zfs list -t", true, false, ""},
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
}

func TestRunQuotaEnforcementAndReceipt(t *testing.T) {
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

	fr := &fakeRunner{usedOut: "2048\n"}
	err := run(config{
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

	fr2 := &fakeRunner{usedOut: "512\n"}
	stderr.Reset()
	err = run(config{
		DatasetPrefix: "tank/backups/alice",
		QuotaBytes:    4096,
		ReceiptDir:    t.TempDir(),
		OriginalCmd:   "zfs receive -s tank/backups/alice/host1",
	}, strings.NewReader("zfs-stream-bytes"), &stdout, &stderr, fr2)
	if err != nil {
		t.Fatalf("expected success under quota, got %v", err)
	}
	if len(fr2.runCalls) != 1 {
		t.Fatalf("expected 1 run call, got %d", len(fr2.runCalls))
	}
	if fr2.runStdin != "zfs-stream-bytes" {
		t.Fatalf("expected stdin stream passthrough, got %q", fr2.runStdin)
	}

	// ReceiptDir == "" logs receipt JSON to stderr, including ExitCode=1 on run error
	stderr.Reset()
	frErrRecv := &fakeRunner{runErr: errors.New("recv broke")}
	err = run(config{
		DatasetPrefix: "tank/backups/alice",
		ReceiptDir:    "",
		OriginalCmd:   "zfs receive -s tank/backups/alice/host1",
	}, strings.NewReader("abc"), &stdout, &stderr, frErrRecv)
	if err == nil || !strings.Contains(stderr.String(), `"exit_code":1`) {
		t.Fatalf("expected stderr receipt with exit_code 1, got err=%v stderr=%q", err, stderr.String())
	}

	fr3 := &fakeRunner{usedErr: errors.New("zfs failed"), runErr: errors.New("bad stream")}
	err = run(config{
		DatasetPrefix: "tank/backups/alice",
		OriginalCmd:   "zfs list -H tank/backups/alice",
	}, strings.NewReader(""), &stdout, &stderr, fr3)
	if err == nil {
		t.Fatal("expected propagated command error")
	}
}
