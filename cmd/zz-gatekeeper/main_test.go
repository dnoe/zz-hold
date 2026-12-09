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
		{"recv_subdataset", "zfs receive -s -u tank/backups/alice/nas1", true, true, "zfs_receive"},
		{"recv_exact_prefix", "zfs recv -F tank/backups/alice", true, true, "zfs_receive"},
		{"list_snaps", "zfs list -H -t snapshot -o name tank/backups/alice/nas1", true, true, "zfs_list"},
		{"get_receive_token", "zfs get -H -o value receive_resume_token tank/backups/alice/nas1", true, true, "zfs_get"},
		{"send_encrypted_raw", "zfs send -w -i tank/backups/alice@day1 tank/backups/alice@day2", true, true, "zfs_send"},
		{"command_probe", "command -v zstd", true, true, "command_v"},
		{"reject_destroy", "zfs destroy tank/backups/alice@day1", true, false, ""},
		{"reject_rollback", "zfs rollback tank/backups/alice@day1", true, false, ""},
		{"reject_other_tenant", "zfs receive -s tank/backups/bob/nas1", true, false, ""},
		{"reject_prefix_traversal", "zfs receive -s tank/backups/alice_other/nas1", true, false, ""},
		{"reject_dotdot", "zfs list tank/backups/alice/../bob", true, false, ""},
		{"reject_shell_meta", "zfs list tank/backups/alice; rm -rf /", true, false, ""},
		{"reject_send_when_disabled", "zfs send -w tank/backups/alice@day1", false, false, ""},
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
	fr := &fakeRunner{usedOut: "2048\n"}
	var stdout, stderr bytes.Buffer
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

	fr3 := &fakeRunner{usedErr: errors.New("zfs failed"), runErr: errors.New("bad stream")}
	err = run(config{
		DatasetPrefix: "tank/backups/alice",
		OriginalCmd:   "zfs list -H tank/backups/alice",
	}, strings.NewReader(""), &stdout, &stderr, fr3)
	if err == nil {
		t.Fatal("expected propagated command error")
	}
}
