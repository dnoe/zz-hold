package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeRunner struct {
	usedOut     string
	usedErr     error
	outputCalls [][]string
	runCalls    [][]string
	runStdin    string
	runErr      error
	consumeErr  error
	onOutput    func(name string, args ...string) ([]byte, error)
	onRun       func(name string, args []string, stdin io.Reader, stdout, stderr io.Writer) error
}

func (f *fakeRunner) Output(name string, args ...string) ([]byte, error) {
	f.outputCalls = append(f.outputCalls, append([]string{name}, args...))
	if f.onOutput != nil {
		return f.onOutput(name, args...)
	}
	if f.usedErr != nil {
		return nil, f.usedErr
	}
	return []byte(f.usedOut), nil
}

func (f *fakeRunner) Run(name string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	call := append([]string{name}, args...)
	f.runCalls = append(f.runCalls, call)
	if f.onRun != nil {
		return f.onRun(name, args, stdin, stdout, stderr)
	}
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
		{"recv_safe_props", "zfs recv -F -o canmount=off -o readonly=on -o compression=zstd -o recordsize=128K -o xattr=sa -o acltype=posix -o dnodesize=auto -o atime=off -o relatime=on -x mountpoint tank/backups/alice", true, true, "zfs_receive"},
		{"recv_bundled_flags_quoted", "zfs recv -Fu -s 'tank/backups/alice/nas1'", true, true, "zfs_receive"},
		{"recv_su_bundled", "zfs recv -su tank/backups/alice/nas1", true, true, "zfs_receive"},
		{"recv_abort", "zfs recv -A tank/backups/alice/nas1", true, true, "zfs_receive_abort"},
		{"recv_abort_verbose_quoted", "zfs receive -Av 'tank/backups/alice/nas1'", true, true, "zfs_receive_abort"},
		{"sbin_zfs_prefix", "/sbin/zfs list -H -s creation -S name tank/backups/alice", true, true, "zfs_list"},
		{"usrsbin_zfs_prefix", "/usr/sbin/zfs list -r -d 2 tank/backups/alice", true, true, "zfs_list"},
		{"recv_P_flag", "zfs receive -P tank/backups/alice", true, true, "zfs_receive"},
		{"recv_strip_extended", "zfs receive -x relatime -x xattr -x acltype -x dnodesize tank/backups/alice", true, true, "zfs_receive"},
		{"recv_trailing_2to1", "zfs receive -s -u tank/backups/alice 2>&1", true, true, "zfs_receive"},
		{"list_snaps", "zfs list -H -t snapshot -o name tank/backups/alice/nas1", true, true, "zfs_list"},
		{"list_hp_bundled_quoted", "zfs list -Hp -t snapshot -o name 'tank/backups/alice/nas1'", true, true, "zfs_list"},
		{"list_zero_target_defaults_prefix", "zfs list -H -t snapshot -o name", true, true, "zfs_list"},
		{"list_multi_target", "zfs list -H -o name,used tank/backups/alice/a tank/backups/alice/b", true, true, "zfs_list"},
		{"get_receive_token", "zfs get -H -o value receive_resume_token tank/backups/alice/nas1", true, true, "zfs_get"},
		{"get_with_flags", "zfs get -H -p -r -s local,received -t filesystem -d 1 used,avail tank/backups/alice", true, true, "zfs_get"},
		{"get_zero_target_defaults_prefix", "zfs get -H -o value used", true, true, "zfs_get"},
		{"get_multi_target", "zfs get -H -o value used tank/backups/alice/a tank/backups/alice/b", true, true, "zfs_get"},
		{"get_bundled_hpd_quoted", "zfs get -Hpd 1 -o value used 'tank/backups/alice'", true, true, "zfs_get"},
		{"holds_valid", "zfs holds -H -r tank/backups/alice/nas1@day1", true, true, "zfs_holds"},
		{"holds_p_flag", "zfs holds -p tank/backups/alice@s1", true, true, "zfs_holds"},
		{"holds_bundled_hp", "zfs holds -Hp tank/backups/alice@s1", true, true, "zfs_holds"},
		{"holds_bundled_hr_quoted", "zfs holds -Hr 'tank/backups/alice/nas1@day1'", true, true, "zfs_holds"},
		{"holds_plus_utc_snap", "zfs holds -H tank/backups/alice@autosnap_2026-12-18+00:00", true, true, "zfs_holds"},
		{"send_encrypted_raw", "zfs send -w -c -I tank/backups/alice@day1 tank/backups/alice@day2", true, true, "zfs_send"},
		{"send_bare_snap_base", "zfs send -w -I @day1 tank/backups/alice@day2", true, true, "zfs_send"},
		{"send_bare_bookmark_base", "zfs send -w -i #bm1 tank/backups/alice@day2", true, true, "zfs_send"},
		{"send_single_snap", "zfs send -w -L -e -p -R -n -P tank/backups/alice@day1", true, true, "zfs_send"},
		{"send_bundled_wr_bookmark", "zfs send -wR -i 'tank/backups/alice#bm1' 'tank/backups/alice@day2'", true, true, "zfs_send"},
		{"command_probe_zfs", "command -v zfs", true, true, "command_v"},
		{"command_probe", "command -v zstd", true, true, "command_v"},
		{"uname_plain", "uname", true, true, "uname"},
		{"uname_s", "uname -s", true, true, "uname"},
		{"echo_n", "echo -n", true, true, "echo_n"},
		{"bare_exit", "exit", true, true, "exit"},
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
		{"reject_trailing_2to1_plus_shell", "zfs list tank/backups/alice; id 2>&1", true, false, ""},
		{"reject_send_when_disabled", "zfs send -w tank/backups/alice@day1", false, false, ""},
		{"reject_recv_bad_flag", "zfs receive -Z tank/backups/alice", true, false, ""},
		{"reject_recv_disallowed_prop_exec", "zfs receive -o exec=on tank/backups/alice", true, false, ""},
		{"reject_recv_disallowed_mountpoint", "zfs receive -o mountpoint=/etc tank/backups/alice", true, false, ""},
		{"reject_recv_disallowed_canmount", "zfs receive -o canmount=on tank/backups/alice", true, false, ""},
		{"reject_recv_disallowed_readonly", "zfs receive -o readonly=off tank/backups/alice", true, false, ""},
		{"reject_recv_removed_copies", "zfs receive -o copies=2 tank/backups/alice", true, false, ""},
		{"reject_recv_removed_dedup", "zfs receive -o dedup=on tank/backups/alice", true, false, ""},
		{"reject_recv_removed_sync", "zfs receive -o sync=always tank/backups/alice", true, false, ""},
		{"reject_recv_removed_logbias", "zfs receive -o logbias=throughput tank/backups/alice", true, false, ""},
		{"reject_recv_removed_primarycache", "zfs receive -o primarycache=none tank/backups/alice", true, false, ""},
		{"reject_recv_removed_secondarycache", "zfs receive -o secondarycache=none tank/backups/alice", true, false, ""},
		{"reject_recv_bad_compression", "zfs receive -o compression=zstd-99 tank/backups/alice", true, false, ""},
		{"reject_recv_bad_recordsize", "zfs receive -o recordsize=1234 tank/backups/alice", true, false, ""},
		{"reject_recv_bad_xattr", "zfs receive -o xattr=bogus tank/backups/alice", true, false, ""},
		{"reject_recv_bad_acltype", "zfs receive -o acltype=bogus tank/backups/alice", true, false, ""},
		{"reject_recv_bad_dnodesize", "zfs receive -o dnodesize=32k tank/backups/alice", true, false, ""},
		{"reject_recv_bad_atime", "zfs receive -o atime=maybe tank/backups/alice", true, false, ""},
		{"reject_recv_abort_with_u", "zfs receive -A -u tank/backups/alice", true, false, ""},
		{"reject_recv_abort_with_opt", "zfs receive -A -o compression=zstd tank/backups/alice", true, false, ""},
		{"reject_recv_disallowed_strip", "zfs receive -x exec tank/backups/alice", true, false, ""},
		{"reject_recv_dangling_opt", "zfs receive -o", true, false, ""},
		{"reject_recv_multi_target", "zfs receive tank/backups/alice/a tank/backups/alice/b", true, false, ""},
		{"reject_list_bad_flag", "zfs list -Z tank/backups/alice", true, false, ""},
		{"reject_list_bad_val", "zfs list -o name$ tank/backups/alice", true, false, ""},
		{"reject_list_keylocation", "zfs list -H -o keylocation tank/backups/alice", true, false, ""},
		{"reject_list_all_prop", "zfs list -H -o all tank/backups/alice", true, false, ""},
		{"reject_list_user_prop", "zfs list -H -o custom:secret tank/backups/alice", true, false, ""},
		{"reject_list_sort_keylocation", "zfs list -s keylocation tank/backups/alice", true, false, ""},
		{"reject_list_rsort_keylocation", "zfs list -S keylocation tank/backups/alice", true, false, ""},
		{"reject_list_bad_t_type", "zfs list -t bogus tank/backups/alice", true, false, ""},
		{"reject_list_bad_d_neg", "zfs list -d -1 tank/backups/alice", true, false, ""},
		{"reject_list_bad_d_over", "zfs list -d 999 tank/backups/alice", true, false, ""},
		{"reject_list_dangling_s", "zfs list -s", true, false, ""},
		{"reject_list_multi_outside", "zfs list tank/backups/alice/a tank/backups/bob/b", true, false, ""},
		{"reject_get_empty", "zfs get", true, false, ""},
		{"reject_get_bad_flag", "zfs get -Z used tank/backups/alice", true, false, ""},
		{"reject_get_bad_opt_val", "zfs get -o val! used tank/backups/alice", true, false, ""},
		{"reject_get_dangling", "zfs get -o used", true, false, ""},
		{"reject_get_bad_prop", "zfs get bad!prop tank/backups/alice", true, false, ""},
		{"reject_get_keylocation", "zfs get keylocation tank/backups/alice", true, false, ""},
		{"reject_get_all", "zfs get all tank/backups/alice", true, false, ""},
		{"reject_get_mixed_keylocation", "zfs get used,keylocation tank/backups/alice", true, false, ""},
		{"reject_get_bad_o_field", "zfs get -o bogus used tank/backups/alice", true, false, ""},
		{"reject_get_bad_s_source", "zfs get -s bogus used tank/backups/alice", true, false, ""},
		{"reject_get_bad_t_type", "zfs get -t bogus used tank/backups/alice", true, false, ""},
		{"reject_get_bad_d_depth", "zfs get -d -1 used tank/backups/alice", true, false, ""},
		{"reject_get_outside_prefix", "zfs get used tank/backups/bob", true, false, ""},
		{"reject_holds_bad_flag", "zfs holds -Z tank/backups/alice@s1", true, false, ""},
		{"reject_holds_bundled_hz", "zfs holds -Hz tank/backups/alice@s1", true, false, ""},
		{"reject_holds_multi_target", "zfs holds tank/backups/alice@s1 tank/backups/alice@s2", true, false, ""},
		{"reject_holds_outside", "zfs holds -H tank/backups/bob@s1", true, false, ""},
		{"reject_send_bad_flag", "zfs send -D tank/backups/alice@s1", true, false, ""},
		{"reject_send_non_snap", "zfs send tank/backups/alice", true, false, ""},
		{"reject_send_bookmark_target", "zfs send tank/backups/alice#bm1", true, false, ""},
		{"reject_send_bookmark_with_I", "zfs send -I tank/backups/alice#bm1 tank/backups/alice@s2", true, false, ""},
		{"reject_send_bookmark_outside", "zfs send -i tank/backups/bob#bm1 tank/backups/alice@s2", true, false, ""},
		{"reject_send_bad_incr_base", "zfs send -i tank/backups/bob@s1 tank/backups/alice@s2", true, false, ""},
		{"reject_send_multi_target", "zfs send tank/backups/alice@s1 tank/backups/alice@s2", true, false, ""},
		{"reject_send_dangling_i", "zfs send -i", true, false, ""},
		{"reject_bad_snap_chars", "zfs holds tank/backups/alice@s1/bad", true, false, ""},
		{"reject_trailing_slash", "zfs list tank/backups/alice/", true, false, ""},
		{"reject_unterminated_quote", "zfs list 'tank/backups/alice", true, false, ""},
		{"reject_empty_quote", "zfs list ''", true, false, ""},
		{"reject_echo_with_arg", "echo -n hello", true, false, ""},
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

	// Ensure `-u` is automatically injected into zfs receive and `--` precedes positional targets across all subcommands.
	spec, err := parseAllowedCommand("zfs recv -F tank/backups/alice", prefix, true)
	if err != nil || len(spec.Args) < 4 || spec.Args[1] != "-u" || !slices.Equal(spec.Args[len(spec.Args)-2:], []string{"--", "tank/backups/alice"}) {
		t.Fatalf("expected forced -u and '--' on recv args, got %+v err=%v", spec, err)
	}
	for _, cmd := range []string{
		"zfs list -Hp tank/backups/alice",
		"zfs get -H -o value used tank/backups/alice",
		"zfs holds -Hr tank/backups/alice@s1",
		"zfs send -w -i tank/backups/alice#bm1 tank/backups/alice@s2",
	} {
		sp, err := parseAllowedCommand(cmd, prefix, true)
		if err != nil || !slices.Contains(sp.Args, "--") {
			t.Fatalf("expected '--' in %q args, got %+v err=%v", cmd, sp, err)
		}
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
	for _, goodOpt := range []string{
		"compression=zstd-fast-1000", "compression=gzip-9", "recordsize=16M",
		"xattr=dir", "acltype=nfsv4", "dnodesize=16k", "atime=on", "relatime=off",
	} {
		if !isSafeReceiveOption(goodOpt) {
			t.Fatalf("expected %q to be allowed", goodOpt)
		}
	}
}

func TestRunQuotaEnforcementMidStreamAndReceipts(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run(config{DatasetPrefix: "", OriginalCmd: "zfs list tank"}, strings.NewReader(""), &stdout, &stderr, &fakeRunner{}); err == nil {
		t.Fatal("expected invalid prefix error")
	}

	// command -v, uname, exit, and echo -n fast paths
	stdout.Reset()
	if err := run(config{DatasetPrefix: "tank/backups/alice", OriginalCmd: "command -v zfs"}, strings.NewReader(""), &stdout, &stderr, &fakeRunner{}); err != nil || strings.TrimSpace(stdout.String()) == "" {
		t.Fatalf("command -v zfs failed: out=%q err=%v", stdout.String(), err)
	}
	stdout.Reset()
	if err := run(config{DatasetPrefix: "tank/backups/alice", OriginalCmd: "command -v zstd"}, strings.NewReader(""), &stdout, &stderr, &fakeRunner{}); !errors.Is(err, probeNotFoundError{}) || stdout.Len() != 0 {
		t.Fatalf("expected exit-1 probeNotFoundError with empty stdout for zstd, got out=%q err=%v", stdout.String(), err)
	}
	stdout.Reset()
	if err := run(config{DatasetPrefix: "tank/backups/alice", OriginalCmd: "uname -s"}, strings.NewReader(""), &stdout, &stderr, &fakeRunner{}); err != nil || strings.TrimSpace(stdout.String()) != hostKernelName() {
		t.Fatalf("uname failed: out=%q want=%q err=%v", stdout.String(), hostKernelName(), err)
	}
	stdout.Reset()
	if err := run(config{DatasetPrefix: "tank/backups/alice", OriginalCmd: "echo -n"}, strings.NewReader(""), &stdout, &stderr, &fakeRunner{}); err != nil || stdout.Len() != 0 {
		t.Fatalf("echo -n failed: out=%q err=%v", stdout.String(), err)
	}
	stdout.Reset()
	if err := run(config{DatasetPrefix: "tank/backups/alice", OriginalCmd: "exit"}, strings.NewReader(""), &stdout, &stderr, &fakeRunner{}); err != nil || stdout.Len() != 0 {
		t.Fatalf("exit failed: out=%q err=%v", stdout.String(), err)
	}

	// zfs recv -A skips quota check even when over quota or query fails
	frAbort := &fakeRunner{usedOut: "999999\n", usedErr: errors.New("should not be queried")}
	if err := run(config{
		DatasetPrefix: "tank/backups/alice",
		QuotaBytes:    100,
		OriginalCmd:   "zfs recv -A tank/backups/alice/host1",
	}, strings.NewReader(""), &stdout, &stderr, frAbort); err != nil {
		t.Fatalf("zfs recv -A should skip quota check, got %v", err)
	}
	if len(frAbort.outputCalls) != 0 || len(frAbort.runCalls) != 1 || !slices.Equal(frAbort.runCalls[0], []string{"zfs", "receive", "-A", "--", "tank/backups/alice/host1"}) {
		t.Fatalf("unexpected calls for zfs recv -A: output=%v run=%v", frAbort.outputCalls, frAbort.runCalls)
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
	if len(frExact.outputCalls) != 1 || !slices.Equal(frExact.outputCalls[0], []string{"zfs", "get", "-Hp", "-o", "value", "--", "used", "tank/backups/alice"}) {
		t.Fatalf("expected '--' in queryDatasetUsed args, got %v", frExact.outputCalls)
	}

	// Concurrent --quota-bytes receives serialize via flock so the second sees updated usage
	var usedBytes atomic.Uint64
	var activeCount atomic.Int32
	var maxActive atomic.Int32
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	var firstOnce sync.Once

	concurrentRunner := func() *fakeRunner {
		return &fakeRunner{
			onOutput: func(name string, args ...string) ([]byte, error) {
				return []byte(strconv.FormatUint(usedBytes.Load(), 10) + "\n"), nil
			},
			onRun: func(name string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
				cur := activeCount.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				defer activeCount.Add(-1)

				firstOnce.Do(func() {
					close(firstStarted)
					<-releaseFirst
				})
				b, err := io.ReadAll(stdin)
				if err != nil {
					return err
				}
				usedBytes.Add(uint64(len(b)))
				return nil
			},
		}
	}

	lockReceiptDir := t.TempDir()
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(1)
	go func() {
		defer wg.Done()
		var o, e bytes.Buffer
		errs <- run(config{
			DatasetPrefix: "tank/backups/alice",
			QuotaBytes:    100,
			ReceiptDir:    lockReceiptDir,
			OriginalCmd:   "zfs receive -s tank/backups/alice/host1",
		}, bytes.NewReader(bytes.Repeat([]byte("A"), 80)), &o, &e, concurrentRunner())
	}()

	<-firstStarted
	wg.Add(1)
	go func() {
		defer wg.Done()
		var o, e bytes.Buffer
		errs <- run(config{
			DatasetPrefix: "tank/backups/alice",
			QuotaBytes:    100,
			ReceiptDir:    lockReceiptDir,
			OriginalCmd:   "zfs receive -s tank/backups/alice/host2",
		}, bytes.NewReader(bytes.Repeat([]byte("B"), 50)), &o, &e, concurrentRunner())
	}()

	time.Sleep(40 * time.Millisecond)
	close(releaseFirst)
	wg.Wait()
	close(errs)

	var okCount, errCount int
	for rErr := range errs {
		if rErr == nil {
			okCount++
		} else {
			errCount++
		}
	}
	if maxActive.Load() != 1 || okCount != 1 || errCount != 1 {
		t.Fatalf("expected serialized quota receives (maxActive=1, ok=1, err=1), got maxActive=%d ok=%d err=%d",
			maxActive.Load(), okCount, errCount)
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

func TestNIT1136DefaultReceiptDirFallbackAndPerTenantIsolation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	var stdout, stderr bytes.Buffer
	fr := &fakeRunner{usedOut: "100\n"}
	// Omitting --receipt-dir works as unprivileged user (falls back to ~/.zz-gatekeeper when /var/lib/zz-hold/receipts is absent/unwritable).
	code := runCLI([]string{
		"--dataset-prefix=tank/backups/alice",
		"--quota-bytes=2000",
	}, "zfs receive -s tank/backups/alice/nas1", strings.NewReader("payload-bytes"), &stdout, &stderr, fr)
	if code != 0 {
		t.Fatalf("expected default --receipt-dir fallback to succeed, code=%d stderr=%s", code, stderr.String())
	}
	aliceDir := resolveDefaultReceiptDir()
	if !strings.HasPrefix(aliceDir, home) {
		t.Fatalf("expected fallback under HOME %q, got %q", home, aliceDir)
	}

	// Shared receipt dir isolates files by dataset prefix (and UID) with mode 0600.
	sharedDir := t.TempDir()
	for _, pref := range []string{"tank/backups/alice", "tank/backups/bob"} {
		var o, e bytes.Buffer
		if c := runCLI([]string{
			"--dataset-prefix=" + pref,
			"--quota-bytes=2000",
			"--receipt-dir=" + sharedDir,
		}, "zfs receive -s "+pref+"/nas1", strings.NewReader("stream-"+pref), &o, &e, &fakeRunner{usedOut: "0\n"}); c != 0 {
			t.Fatalf("receive for %s failed: %d %s", pref, c, e.String())
		}
	}
	entries, err := os.ReadDir(sharedDir)
	if err != nil {
		t.Fatal(err)
	}
	var jsonlCount int
	for _, ent := range entries {
		if strings.HasSuffix(ent.Name(), ".jsonl") {
			jsonlCount++
			info, _ := ent.Info()
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("expected 0600 receipt permissions on %s, got %v", ent.Name(), info.Mode().Perm())
			}
		}
	}
	if jsonlCount != 2 {
		t.Fatalf("expected 2 isolated receipt .jsonl files, got %d", jsonlCount)
	}
}
