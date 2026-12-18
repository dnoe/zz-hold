// Command zz-gatekeeper is an SSH forced-command wrapper for unprivileged
// backup push accounts replicating ZFS snapshots into an isolated dataset.
//
// Configure it in authorized_keys:
//
//	command="/usr/local/bin/zz-gatekeeper --dataset-prefix=tank/backups/alice --quota-bytes=1099511627776",restrict ssh-ed25519 AAAA...
//
// It strictly validates $SSH_ORIGINAL_COMMAND against an allowlist of safe
// ZFS replication subcommands confined to the configured dataset prefix, rejects
// shell metacharacters and control bytes, forces unmounted receives (-u),
// allowlists safe receive properties (-o/-x), enforces --quota-bytes fail-closed
// both pre-flight and mid-stream, and records SHA-256 JSONL transfer receipts.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	version = "dev"
	commit  = "none"
)

const defaultLogDir = "/var/lib/zz-hold/receipts"

type probeNotFoundError struct{}

func (probeNotFoundError) Error() string { return "" }

type config struct {
	DatasetPrefix string
	QuotaBytes    uint64
	ZFSBin        string
	ReceiptDir    string
	AllowSend     bool
	OriginalCmd   string
}

type commandSpec struct {
	Kind      string
	Args      []string
	Target    string
	IsReceive bool
}

type receipt struct {
	Timestamp     string `json:"ts"`
	DatasetPrefix string `json:"dataset_prefix"`
	Command       string `json:"command"`
	Target        string `json:"target"`
	BytesIn       int64  `json:"bytes_in"`
	StreamSHA256  string `json:"stream_sha256,omitempty"`
	ExitCode      int    `json:"exit_code"`
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Getenv("SSH_ORIGINAL_COMMAND"), os.Stdin, os.Stdout, os.Stderr, execRunner{}))
}

func runCLI(args []string, envOrigCmd string, stdin io.Reader, stdout, stderr io.Writer, r runner) int {
	var cfg config
	fs := flag.NewFlagSet("zz-gatekeeper", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.DatasetPrefix, "dataset-prefix", "", "Required ZFS dataset prefix for tenant confinement (e.g. tank/backups/alice)")
	fs.Uint64Var(&cfg.QuotaBytes, "quota-bytes", 0, "Optional maximum ZFS used bytes allowed before/during zfs receive (0 = unlimited)")
	fs.StringVar(&cfg.ZFSBin, "zfs-bin", "zfs", "Path or name of the zfs binary")
	fs.StringVar(&cfg.ReceiptDir, "receipt-dir", defaultLogDir, "Optional directory to append JSON transfer receipts (empty to log on stderr)")
	fs.BoolVar(&cfg.AllowSend, "allow-send", true, "Allow read-only zfs send for restores/verifications")
	fs.StringVar(&cfg.OriginalCmd, "original-cmd", envOrigCmd, "Override SSH_ORIGINAL_COMMAND (useful for dry testing)")
	showVersion := fs.Bool("version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "zz-gatekeeper %s (%s)\n", version, commit)
		return 0
	}

	receiptDirSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "receipt-dir" {
			receiptDirSet = true
		}
	})
	if !receiptDirSet {
		cfg.ReceiptDir = resolveDefaultReceiptDir()
	}

	if err := run(cfg, stdin, stdout, stderr, r); err != nil {
		var pnf probeNotFoundError
		if errors.As(err, &pnf) {
			return 1
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() > 0 {
			return exitErr.ExitCode()
		}
		_, _ = fmt.Fprintf(stderr, "zz-gatekeeper: %v\n", err)
		return 1
	}
	return 0
}

func resolveDefaultReceiptDir() string {
	if isDirWritable(defaultLogDir) {
		return defaultLogDir
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".zz-gatekeeper")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("zz-gatekeeper-%d", os.Getuid()))
}

func isDirWritable(dir string) bool {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	f, err := os.CreateTemp(dir, ".zz-probe-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

func resolveZFSBin(configured string) string {
	if configured != "" && configured != "zfs" {
		return configured
	}
	if p, err := exec.LookPath("zfs"); err == nil && p != "" {
		return p
	}
	for _, cand := range []string{"/usr/sbin/zfs", "/sbin/zfs"} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return "zfs"
}

func hostKernelName() string {
	if out, err := exec.Command("uname", "-s").Output(); err == nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			return s
		}
	}
	switch runtime.GOOS {
	case "linux":
		return "Linux"
	case "darwin":
		return "Darwin"
	case "freebsd":
		return "FreeBSD"
	case "openbsd":
		return "OpenBSD"
	case "netbsd":
		return "NetBSD"
	case "illumos", "solaris":
		return "SunOS"
	default:
		return runtime.GOOS
	}
}

type runner interface {
	Output(name string, args ...string) ([]byte, error)
	Run(name string, args []string, stdin io.Reader, stdout, stderr io.Writer) error
}

type execRunner struct{}

func (execRunner) Output(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).Output()
}

func (execRunner) Run(name string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}

type quotaExceededError struct {
	limit uint64
}

func (e quotaExceededError) Error() string {
	return fmt.Sprintf("stream exceeded remaining quota budget (%d bytes)", e.limit)
}

func run(cfg config, stdin io.Reader, stdout, stderr io.Writer, r runner) error {
	prefix := strings.Trim(strings.TrimSpace(cfg.DatasetPrefix), "/")
	if !isSafeDatasetPath(prefix) {
		return errors.New("valid --dataset-prefix is required")
	}
	if cfg.ZFSBin == "" {
		cfg.ZFSBin = "zfs"
	}
	if _, isExec := r.(execRunner); isExec {
		cfg.ZFSBin = resolveZFSBin(cfg.ZFSBin)
	}

	spec, err := parseAllowedCommand(cfg.OriginalCmd, prefix, cfg.AllowSend)
	if err != nil {
		return fmt.Errorf("command rejected: %w", err)
	}

	var streamLimit uint64
	if spec.IsReceive && cfg.QuotaBytes > 0 {
		unlockQuota, lockErr := acquireQuotaLock(cfg.ReceiptDir, prefix)
		if lockErr != nil {
			// Fail closed so lock failures cannot permit concurrent quota bypass.
			return fmt.Errorf("quota lock failed on %s: %w; snapshot receive refused", prefix, lockErr)
		}
		defer unlockQuota()

		used, qErr := queryDatasetUsed(r, cfg.ZFSBin, prefix)
		if qErr != nil {
			// Fail closed so a quota query error cannot bypass --quota-bytes enforcement.
			return fmt.Errorf("quota check failed on %s: %w; snapshot receive refused", prefix, qErr)
		}
		if used >= cfg.QuotaBytes {
			return fmt.Errorf("quota exceeded on %s (%d >= %d bytes); snapshot receive refused", prefix, used, cfg.QuotaBytes)
		}
		streamLimit = cfg.QuotaBytes - used
	}

	if spec.Kind == "command_v" {
		if spec.Target == "zfs" {
			_, _ = fmt.Fprintln(stdout, resolveZFSBin(cfg.ZFSBin))
			return nil
		}
		// Exit 1 (empty stdout) for optional compressor/mbuffer probes so syncoid omits remote pipes.
		return probeNotFoundError{}
	}
	if spec.Kind == "uname" {
		_, _ = fmt.Fprintln(stdout, hostKernelName())
		return nil
	}
	if spec.Kind == "echo_n" || spec.Kind == "exit" {
		return nil
	}

	hasher := sha256.New()
	var bytesIn atomic.Int64
	var lcr *limitedCountingReader
	cmdStdin := stdin
	if spec.IsReceive {
		lcr = &limitedCountingReader{
			r:     stdin,
			count: &bytesIn,
			hash:  hasher,
			limit: streamLimit,
		}
		cmdStdin = lcr
	}

	runErr := r.Run(cfg.ZFSBin, spec.Args, cmdStdin, stdout, stderr)
	if spec.IsReceive {
		rcpt := receipt{
			Timestamp:     time.Now().UTC().Format(time.RFC3339),
			DatasetPrefix: prefix,
			Command:       spec.Kind,
			Target:        spec.Target,
			BytesIn:       bytesIn.Load(),
			StreamSHA256:  hex.EncodeToString(hasher.Sum(nil)),
		}
		if lcr != nil && lcr.exceeded.Load() {
			rcpt.ExitCode = 1
			writeReceipt(cfg.ReceiptDir, rcpt, stderr)
			return fmt.Errorf("quota exceeded mid-stream on %s (%d byte cap); snapshot receive aborted", prefix, cfg.QuotaBytes)
		}
		if runErr != nil {
			var exitErr *exec.ExitError
			if errors.As(runErr, &exitErr) && exitErr.ExitCode() > 0 {
				rcpt.ExitCode = exitErr.ExitCode()
			} else {
				rcpt.ExitCode = 1
			}
		}
		writeReceipt(cfg.ReceiptDir, rcpt, stderr)
	}
	return runErr
}

type limitedCountingReader struct {
	r        io.Reader
	count    *atomic.Int64
	hash     io.Writer
	limit    uint64 // 0 = unlimited
	exceeded atomic.Bool
}

func (c *limitedCountingReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	buf := p
	if c.limit > 0 {
		used := uint64(c.count.Load())
		if used >= c.limit {
			// Probe 1 byte to distinguish exact-limit EOF from over-limit stream.
			buf = p[:1]
		} else if rem := c.limit - used; uint64(len(buf)) > rem+1 {
			buf = p[:rem+1]
		}
	}

	n, err := c.r.Read(buf)
	if n > 0 {
		used := uint64(c.count.Load())
		if c.limit > 0 && used+uint64(n) > c.limit {
			allowed := int(c.limit - used)
			if allowed > 0 {
				c.count.Add(int64(allowed))
				if c.hash != nil {
					_, _ = c.hash.Write(buf[:allowed])
				}
			}
			c.exceeded.Store(true)
			return allowed, quotaExceededError{limit: c.limit}
		}
		c.count.Add(int64(n))
		if c.hash != nil {
			_, _ = c.hash.Write(buf[:n])
		}
	}
	return n, err
}

func receiptNamespace(prefix string) string {
	sum := sha256.Sum256([]byte(prefix))
	return fmt.Sprintf("uid-%d-%s", os.Getuid(), hex.EncodeToString(sum[:8]))
}

func writeReceipt(dir string, rcpt receipt, stderr io.Writer) {
	b, err := json.Marshal(rcpt)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "zz-gatekeeper warning: marshal receipt failed: %v\n", err)
		return
	}
	if dir == "" {
		_, _ = fmt.Fprintf(stderr, "zz-gatekeeper receipt: %s\n", b)
		return
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		_, _ = fmt.Fprintf(stderr, "zz-gatekeeper warning: mkdir receipt dir %s: %v\n", dir, err)
		return
	}
	ns := receiptNamespace(rcpt.DatasetPrefix)
	p := filepath.Join(dir, ns+"-"+time.Now().UTC().Format("2006-01-02")+".jsonl")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "zz-gatekeeper warning: open receipt %s: %v\n", p, err)
		return
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		_, _ = fmt.Fprintf(stderr, "zz-gatekeeper warning: write receipt %s: %v\n", p, err)
	}
}

func acquireQuotaLock(receiptDir, prefix string) (func(), error) {
	lockDir := receiptDir
	dirMode := os.FileMode(0o750)
	if lockDir == "" {
		lockDir = filepath.Join(os.TempDir(), fmt.Sprintf("zz-gatekeeper-%d", os.Getuid()))
		dirMode = 0o700
	}
	if err := os.MkdirAll(lockDir, dirMode); err != nil {
		return nil, fmt.Errorf("mkdir lock dir %s: %w", lockDir, err)
	}
	lockPath := filepath.Join(lockDir, receiptNamespace(prefix)+".lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("flock %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func queryDatasetUsed(r runner, zfsBin, dataset string) (uint64, error) {
	out, err := r.Output(zfsBin, "get", "-Hp", "-o", "value", "--", "used", dataset)
	if err != nil {
		return 0, err
	}
	val := strings.TrimSpace(string(bytes.TrimSpace(out)))
	return strconv.ParseUint(val, 10, 64)
}

type cmdToken struct {
	val    string
	quoted bool
}

func splitCommandTokens(raw string) ([]cmdToken, error) {
	var tokens []cmdToken
	i := 0
	for i < len(raw) {
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= len(raw) {
			break
		}
		if raw[i] == '\'' {
			start := i + 1
			end := strings.IndexByte(raw[start:], '\'')
			if end < 0 {
				return nil, errors.New("unterminated single-quoted argument")
			}
			end += start
			if end+1 < len(raw) && raw[end+1] != ' ' && raw[end+1] != '\t' {
				return nil, errors.New("unexpected character after closing single quote")
			}
			inner := raw[start:end]
			if inner == "" {
				return nil, errors.New("empty single-quoted argument")
			}
			tokens = append(tokens, cmdToken{val: inner, quoted: true})
			i = end + 1
			continue
		}
		start := i
		for i < len(raw) && raw[i] != ' ' && raw[i] != '\t' {
			if raw[i] == '\'' {
				return nil, errors.New("unexpected single quote inside unquoted argument")
			}
			i++
		}
		tokens = append(tokens, cmdToken{val: raw[start:i], quoted: false})
	}
	return tokens, nil
}

func unbundleShortFlags(args []cmdToken, valueFlags string) ([]cmdToken, error) {
	out := make([]cmdToken, 0, len(args))
	endOfFlags := false
	expectValue := false
	for _, tok := range args {
		if endOfFlags {
			out = append(out, tok)
			continue
		}
		if expectValue {
			out = append(out, tok)
			expectValue = false
			continue
		}
		if tok.quoted {
			if strings.HasPrefix(tok.val, "-") {
				return nil, fmt.Errorf("quoted flag %q not permitted", tok.val)
			}
			out = append(out, tok)
			continue
		}
		if tok.val == "--" {
			endOfFlags = true
			out = append(out, tok)
			continue
		}
		if strings.HasPrefix(tok.val, "--") {
			return nil, fmt.Errorf("long flag %q not permitted", tok.val)
		}
		if strings.HasPrefix(tok.val, "-") && len(tok.val) > 2 {
			chars := tok.val[1:]
			for idx := 0; idx < len(chars); idx++ {
				ch := chars[idx]
				flagTok := cmdToken{val: "-" + string(ch)}
				out = append(out, flagTok)
				if strings.ContainsRune(valueFlags, rune(ch)) {
					if idx+1 < len(chars) {
						out = append(out, cmdToken{val: chars[idx+1:]})
					} else {
						expectValue = true
					}
					break
				}
			}
			continue
		}
		if strings.HasPrefix(tok.val, "-") && len(tok.val) == 2 && strings.ContainsRune(valueFlags, rune(tok.val[1])) {
			expectValue = true
		}
		out = append(out, tok)
	}
	return out, nil
}

// parseAllowedCommand parses SSH_ORIGINAL_COMMAND without invoking a shell and
// ensures every ZFS dataset argument stays strictly inside datasetPrefix.
func parseAllowedCommand(raw, datasetPrefix string, allowSend bool) (*commandSpec, error) {
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return nil, errors.New("forbidden control character in command")
		}
	}
	raw = strings.TrimSpace(raw)
	raw = strings.TrimSuffix(raw, " 2>&1")
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty SSH_ORIGINAL_COMMAND")
	}
	if strings.ContainsAny(raw, ";&|`$><\\\"") {
		return nil, errors.New("forbidden shell metacharacters in command")
	}

	tokens, err := splitCommandTokens(raw)
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return nil, errors.New("empty SSH_ORIGINAL_COMMAND")
	}

	// Support syncoid-style capability and connectivity probes.
	if len(tokens) == 3 && !tokens[0].quoted && tokens[0].val == "command" && !tokens[1].quoted && tokens[1].val == "-v" {
		tool := tokens[2].val
		switch tool {
		case "zfs", "lzop", "zstd", "gzip", "pigz", "xz", "mbuffer":
			return &commandSpec{Kind: "command_v", Target: tool}, nil
		default:
			return nil, fmt.Errorf("disallowed capability probe %q", tool)
		}
	}
	if !tokens[0].quoted && tokens[0].val == "uname" &&
		(len(tokens) == 1 || (len(tokens) == 2 && !tokens[1].quoted && tokens[1].val == "-s")) {
		return &commandSpec{Kind: "uname"}, nil
	}
	if len(tokens) == 2 && !tokens[0].quoted && tokens[0].val == "echo" && !tokens[1].quoted && tokens[1].val == "-n" {
		return &commandSpec{Kind: "echo_n"}, nil
	}
	if len(tokens) == 1 && !tokens[0].quoted && tokens[0].val == "exit" {
		return &commandSpec{Kind: "exit"}, nil
	}

	if len(tokens) < 2 {
		return nil, errors.New("command too short")
	}

	if !tokens[0].quoted && (tokens[0].val == "zfs" || tokens[0].val == "/sbin/zfs" || tokens[0].val == "/usr/sbin/zfs") {
		tokens = tokens[1:]
	} else {
		return nil, fmt.Errorf("executable %q not allowed; expected zfs", tokens[0].val)
	}

	if tokens[0].quoted {
		return nil, fmt.Errorf("zfs subcommand %q cannot be quoted", tokens[0].val)
	}
	subcmd := tokens[0].val
	rest := tokens[1:]

	switch subcmd {
	case "receive", "recv":
		return validateReceive(rest, datasetPrefix)
	case "list":
		return validateList(rest, datasetPrefix)
	case "get":
		return validateGet(rest, datasetPrefix)
	case "holds":
		return validateHolds(rest, datasetPrefix)
	case "send":
		if !allowSend {
			return nil, errors.New("zfs send disabled by policy")
		}
		return validateSend(rest, datasetPrefix)
	case "destroy":
		return nil, errors.New("zfs destroy is strictly forbidden; root holdd manages expiration")
	case "rollback":
		return nil, errors.New("zfs rollback is forbidden on backup targets")
	default:
		return nil, fmt.Errorf("zfs subcommand %q is not permitted", subcmd)
	}
}

func validateReceive(rawArgs []cmdToken, prefix string) (*commandSpec, error) {
	args, err := unbundleShortFlags(rawArgs, "ox")
	if err != nil {
		return nil, err
	}
	var target string
	var flagArgs []string
	expectOpt := ""
	hasUnmounted := false
	isAbort := false
	hasNonAbortFlag := false
	endOfFlags := false

	for _, tok := range args {
		if expectOpt != "" {
			switch expectOpt {
			case "-o":
				if !isSafeReceiveOption(tok.val) {
					return nil, fmt.Errorf("disallowed receive property override %q", tok.val)
				}
			case "-x":
				if !isSafeStripProp(tok.val) {
					return nil, fmt.Errorf("disallowed receive strip property %q", tok.val)
				}
			}
			flagArgs = append(flagArgs, tok.val)
			expectOpt = ""
			continue
		}
		if !endOfFlags && !tok.quoted && tok.val == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && !tok.quoted && strings.HasPrefix(tok.val, "-") {
			// -F is allowed for initial incremental sync, while root holds prevent destroying held snapshots.
			switch tok.val {
			case "-A":
				isAbort = true
				flagArgs = append(flagArgs, tok.val)
			case "-u":
				hasUnmounted = true
				hasNonAbortFlag = true
				flagArgs = append(flagArgs, tok.val)
			case "-v", "-n", "-P":
				flagArgs = append(flagArgs, tok.val)
			case "-s", "-d", "-e", "-F", "-h":
				hasNonAbortFlag = true
				flagArgs = append(flagArgs, tok.val)
			case "-o", "-x":
				hasNonAbortFlag = true
				flagArgs = append(flagArgs, tok.val)
				expectOpt = tok.val
			default:
				return nil, fmt.Errorf("receive flag %q not permitted", tok.val)
			}
			continue
		}
		if target != "" {
			return nil, errors.New("multiple receive targets provided")
		}
		target = tok.val
	}
	if expectOpt != "" {
		return nil, errors.New("dangling option flag in zfs receive")
	}
	if isAbort && hasNonAbortFlag {
		return nil, errors.New("zfs receive -A cannot be combined with stream or mount flags")
	}
	if !datasetInPrefix(target, prefix, true) {
		return nil, fmt.Errorf("receive target %q outside prefix %q", target, prefix)
	}
	if isAbort {
		outArgs := []string{"receive"}
		outArgs = append(outArgs, flagArgs...)
		outArgs = append(outArgs, "--", target)
		return &commandSpec{
			Kind:      "zfs_receive_abort",
			Args:      outArgs,
			Target:    target,
			IsReceive: false,
		}, nil
	}
	outArgs := []string{"receive"}
	if !hasUnmounted {
		// Always force unmounted receives so incoming datasets never mount over host paths.
		outArgs = append(outArgs, "-u")
	}
	outArgs = append(outArgs, flagArgs...)
	outArgs = append(outArgs, "--", target)
	return &commandSpec{
		Kind:      "zfs_receive",
		Args:      outArgs,
		Target:    target,
		IsReceive: true,
	}, nil
}

func validateList(rawArgs []cmdToken, prefix string) (*commandSpec, error) {
	args, err := unbundleShortFlags(rawArgs, "todSs")
	if err != nil {
		return nil, err
	}
	var flagArgs []string
	var targets []string
	expectFlag := ""
	endOfFlags := false
	for _, tok := range args {
		if expectFlag != "" {
			if err := validateListFlagValue(expectFlag, tok.val); err != nil {
				return nil, err
			}
			flagArgs = append(flagArgs, tok.val)
			expectFlag = ""
			continue
		}
		if !endOfFlags && !tok.quoted && tok.val == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && !tok.quoted && strings.HasPrefix(tok.val, "-") {
			switch tok.val {
			case "-H", "-p", "-r":
				flagArgs = append(flagArgs, tok.val)
			case "-t", "-o", "-d", "-s", "-S":
				flagArgs = append(flagArgs, tok.val)
				expectFlag = tok.val
			default:
				return nil, fmt.Errorf("list flag %q not permitted", tok.val)
			}
			continue
		}
		targets = append(targets, tok.val)
	}
	if expectFlag != "" {
		return nil, errors.New("dangling flag in zfs list")
	}
	if len(targets) == 0 {
		targets = []string{prefix}
	}
	for _, tgt := range targets {
		if !datasetInPrefix(tgt, prefix, true) {
			return nil, fmt.Errorf("list target %q outside prefix %q", tgt, prefix)
		}
	}
	outArgs := make([]string, 0, 2+len(flagArgs)+len(targets))
	outArgs = append(outArgs, "list")
	outArgs = append(outArgs, flagArgs...)
	outArgs = append(outArgs, "--")
	outArgs = append(outArgs, targets...)
	return &commandSpec{Kind: "zfs_list", Args: outArgs, Target: targets[0]}, nil
}

func validateGet(rawArgs []cmdToken, prefix string) (*commandSpec, error) {
	args, err := unbundleShortFlags(rawArgs, "ostd")
	if err != nil {
		return nil, err
	}
	if len(args) < 1 {
		return nil, errors.New("zfs get requires property")
	}
	var flagArgs []string
	var positional []string
	expectFlag := ""
	endOfFlags := false
	for _, tok := range args {
		if expectFlag != "" {
			if err := validateGetFlagValue(expectFlag, tok.val); err != nil {
				return nil, err
			}
			flagArgs = append(flagArgs, tok.val)
			expectFlag = ""
			continue
		}
		if !endOfFlags && !tok.quoted && tok.val == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && !tok.quoted && strings.HasPrefix(tok.val, "-") {
			switch tok.val {
			case "-H", "-p", "-r":
				flagArgs = append(flagArgs, tok.val)
			case "-o", "-s", "-t", "-d":
				flagArgs = append(flagArgs, tok.val)
				expectFlag = tok.val
			default:
				return nil, fmt.Errorf("get flag %q not permitted", tok.val)
			}
			continue
		}
		positional = append(positional, tok.val)
	}
	if expectFlag != "" || len(positional) < 1 {
		return nil, errors.New("zfs get must specify property list")
	}
	if !isSafeGetProperties(positional[0]) {
		return nil, fmt.Errorf("invalid or disallowed zfs get property %q", positional[0])
	}
	targets := positional[1:]
	if len(targets) == 0 {
		targets = []string{prefix}
	}
	for _, tgt := range targets {
		if !datasetInPrefix(tgt, prefix, true) {
			return nil, fmt.Errorf("get target %q outside prefix %q", tgt, prefix)
		}
	}
	outArgs := make([]string, 0, 3+len(flagArgs)+len(targets))
	outArgs = append(outArgs, "get")
	outArgs = append(outArgs, flagArgs...)
	outArgs = append(outArgs, "--", positional[0])
	outArgs = append(outArgs, targets...)
	return &commandSpec{Kind: "zfs_get", Args: outArgs, Target: targets[0]}, nil
}

func validateHolds(rawArgs []cmdToken, prefix string) (*commandSpec, error) {
	args, err := unbundleShortFlags(rawArgs, "")
	if err != nil {
		return nil, err
	}
	var flagArgs []string
	var target string
	endOfFlags := false
	for _, tok := range args {
		if !endOfFlags && !tok.quoted && tok.val == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && !tok.quoted && strings.HasPrefix(tok.val, "-") {
			if tok.val != "-H" && tok.val != "-p" && tok.val != "-r" {
				return nil, fmt.Errorf("holds flag %q not permitted", tok.val)
			}
			flagArgs = append(flagArgs, tok.val)
			continue
		}
		if target != "" {
			return nil, errors.New("multiple targets in zfs holds")
		}
		target = tok.val
	}
	if !datasetInPrefix(target, prefix, true) {
		return nil, fmt.Errorf("holds target %q outside prefix %q", target, prefix)
	}
	outArgs := make([]string, 0, 3+len(flagArgs))
	outArgs = append(outArgs, "holds")
	outArgs = append(outArgs, flagArgs...)
	outArgs = append(outArgs, "--", target)
	return &commandSpec{Kind: "zfs_holds", Args: outArgs, Target: target}, nil
}

func validateSend(rawArgs []cmdToken, prefix string) (*commandSpec, error) {
	args, err := unbundleShortFlags(rawArgs, "iI")
	if err != nil {
		return nil, err
	}
	var flagArgs []string
	var targetSnap string
	expectIncremental := ""
	hasIncremental := false
	endOfFlags := false
	for _, tok := range args {
		if expectIncremental != "" {
			validSnap := (datasetInPrefix(tok.val, prefix, true) && strings.Contains(tok.val, "@")) ||
				(strings.HasPrefix(tok.val, "@") && isSafeSnapName(tok.val[1:]))
			validBookmark := expectIncremental == "-i" &&
				(bookmarkInPrefix(tok.val, prefix) || (strings.HasPrefix(tok.val, "#") && isSafeSnapName(tok.val[1:])))
			if !validSnap && !validBookmark {
				return nil, fmt.Errorf("incremental base %q invalid or outside prefix", tok.val)
			}
			flagArgs = append(flagArgs, tok.val)
			expectIncremental = ""
			continue
		}
		if !endOfFlags && !tok.quoted && tok.val == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && !tok.quoted && strings.HasPrefix(tok.val, "-") {
			switch tok.val {
			case "-w", "-c", "-L", "-e", "-v", "-p", "-R", "-n", "-P":
				flagArgs = append(flagArgs, tok.val)
			case "-i", "-I":
				if hasIncremental {
					return nil, errors.New("multiple incremental base flags in zfs send")
				}
				hasIncremental = true
				flagArgs = append(flagArgs, tok.val)
				expectIncremental = tok.val
			default:
				return nil, fmt.Errorf("send flag %q not permitted", tok.val)
			}
			continue
		}
		if targetSnap != "" {
			return nil, errors.New("multiple target snapshots in zfs send")
		}
		if !datasetInPrefix(tok.val, prefix, true) || !strings.Contains(tok.val, "@") {
			return nil, fmt.Errorf("send snapshot %q invalid or outside prefix %q", tok.val, prefix)
		}
		targetSnap = tok.val
	}
	if expectIncremental != "" || targetSnap == "" {
		return nil, errors.New("zfs send requires at least one snapshot within prefix")
	}
	outArgs := make([]string, 0, 3+len(flagArgs))
	outArgs = append(outArgs, "send")
	outArgs = append(outArgs, flagArgs...)
	outArgs = append(outArgs, "--", targetSnap)
	return &commandSpec{Kind: "zfs_send", Args: outArgs, Target: targetSnap}, nil
}

func bookmarkInPrefix(target, prefix string) bool {
	if target == "" || strings.Contains(target, "@") {
		return false
	}
	ds, bm, ok := strings.Cut(target, "#")
	if !ok || !isSafeSnapName(bm) || !isSafeDatasetPath(ds) {
		return false
	}
	return ds == prefix || strings.HasPrefix(ds, prefix+"/")
}

func datasetInPrefix(target, prefix string, allowSnap bool) bool {
	if target == "" {
		return false
	}
	ds := target
	if idx := strings.IndexByte(target, '@'); idx >= 0 {
		if !allowSnap {
			return false
		}
		snap := target[idx+1:]
		if !isSafeSnapName(snap) {
			return false
		}
		ds = target[:idx]
	}
	if !isSafeDatasetPath(ds) {
		return false
	}
	return ds == prefix || strings.HasPrefix(ds, prefix+"/")
}

func isSafeDatasetPath(ds string) bool {
	if ds == "" || strings.HasPrefix(ds, "-") || strings.HasPrefix(ds, "/") || strings.HasSuffix(ds, "/") || strings.Contains(ds, "..") {
		return false
	}
	parts := strings.Split(ds, "/")
	for _, p := range parts {
		if !isSafeNameSegment(p) {
			return false
		}
	}
	return true
}

func isSafeNameSegment(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

// isSafeSnapName allows '+' in addition to dataset segment characters for UTC+ timezone offsets.
func isSafeSnapName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':' || c == '+') {
			return false
		}
	}
	return true
}

func isSafePropertyOrValue(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':' || c == ',' || c == '=') {
			return false
		}
	}
	return true
}

func validateListFlagValue(flag, val string) error {
	switch flag {
	case "-o":
		if !isAllowedCommaList(val, safeListProperties) {
			return fmt.Errorf("invalid or disallowed list -o property %q", val)
		}
	case "-s", "-S":
		if !safeListProperties[val] {
			return fmt.Errorf("invalid or disallowed list %s sort property %q", flag, val)
		}
	case "-t":
		if !isAllowedCommaList(val, safeGetDatasetTypes) {
			return fmt.Errorf("invalid list -t types %q", val)
		}
	case "-d":
		if val == "" {
			return errors.New("empty list -d depth")
		}
		for i := 0; i < len(val); i++ {
			if val[i] < '0' || val[i] > '9' {
				return fmt.Errorf("invalid list -d depth %q", val)
			}
		}
		d, err := strconv.Atoi(val)
		if err != nil || d < 0 || d > 64 {
			return fmt.Errorf("invalid list -d depth %q (must be 0..64)", val)
		}
	default:
		return fmt.Errorf("unexpected list flag %q", flag)
	}
	return nil
}

var safeListProperties = safeGetProperties

func validateGetFlagValue(flag, val string) error {
	switch flag {
	case "-o":
		if !isAllowedCommaList(val, safeGetOutputFields) {
			return fmt.Errorf("invalid get -o fields %q", val)
		}
	case "-s":
		if !isAllowedCommaList(val, safeGetSources) {
			return fmt.Errorf("invalid get -s sources %q", val)
		}
	case "-t":
		if !isAllowedCommaList(val, safeGetDatasetTypes) {
			return fmt.Errorf("invalid get -t types %q", val)
		}
	case "-d":
		if val == "" {
			return errors.New("empty get -d depth")
		}
		for i := 0; i < len(val); i++ {
			if val[i] < '0' || val[i] > '9' {
				return fmt.Errorf("invalid get -d depth %q", val)
			}
		}
		if _, err := strconv.ParseUint(val, 10, 16); err != nil {
			return fmt.Errorf("invalid get -d depth %q", val)
		}
	default:
		return fmt.Errorf("unexpected get flag %q", flag)
	}
	return nil
}

func isAllowedCommaList(val string, allow map[string]bool) bool {
	if val == "" {
		return false
	}
	for _, part := range strings.Split(val, ",") {
		if !allow[part] {
			return false
		}
	}
	return true
}

func isSafeGetProperties(propList string) bool {
	return isAllowedCommaList(propList, safeGetProperties)
}

var safeGetOutputFields = map[string]bool{
	"name":     true,
	"property": true,
	"value":    true,
	"source":   true,
}

var safeGetSources = map[string]bool{
	"local":     true,
	"default":   true,
	"inherited": true,
	"temporary": true,
	"received":  true,
	"none":      true,
}

var safeGetDatasetTypes = map[string]bool{
	"filesystem": true,
	"snapshot":   true,
	"volume":     true,
	"bookmark":   true,
	"all":        true,
}

var safeGetProperties = map[string]bool{
	"name":                 true,
	"type":                 true,
	"creation":             true,
	"used":                 true,
	"available":            true,
	"avail":                true,
	"referenced":           true,
	"refer":                true,
	"logicalused":          true,
	"logicalreferenced":    true,
	"written":              true,
	"compressratio":        true,
	"refcompressratio":     true,
	"receive_resume_token": true,
	"guid":                 true,
	"createtxg":            true,
	"origin":               true,
	"clones":               true,
	"defer_destroy":        true,
	"userrefs":             true,
	"mounted":              true,
	"mountpoint":           true,
	"canmount":             true,
	"readonly":             true,
	"compression":          true,
	"recordsize":           true,
	"volsize":              true,
	"volblocksize":         true,
	"atime":                true,
	"relatime":             true,
	"xattr":                true,
	"acltype":              true,
	"dnodesize":            true,
	"encryption":           true,
	"encryptionroot":       true,
	"keystatus":            true,
	"keyformat":            true,
	"pbkdf2iters":          true,
	"quota":                true,
	"refquota":             true,
	"reservation":          true,
	"refreservation":       true,
	"usedbychildren":       true,
	"usedbydataset":        true,
	"usedbyrefreservation": true,
	"usedbysnapshots":      true,
	"snapshot_count":       true,
	"filesystem_count":     true,
	"snapshots_changed":    true,
}

func isSafeReceiveOption(s string) bool {
	prop, val, ok := strings.Cut(s, "=")
	if !ok || prop == "" || val == "" || !isSafePropertyOrValue(s) {
		return false
	}
	switch prop {
	case "mountpoint":
		return val == "none"
	case "canmount":
		return val == "off"
	case "readonly":
		return val == "on"
	case "atime", "relatime":
		return val == "on" || val == "off"
	case "xattr":
		return val == "on" || val == "off" || val == "sa" || val == "dir"
	case "acltype":
		return val == "off" || val == "noacl" || val == "nfsv4" || val == "posix" || val == "posixacl"
	case "dnodesize":
		return val == "legacy" || val == "auto" || val == "1k" || val == "2k" || val == "4k" || val == "8k" || val == "16k"
	case "recordsize":
		return safeRecordSizeValues[val]
	case "compression":
		return isValidCompression(val)
	default:
		return false
	}
}

var safeRecordSizeValues = map[string]bool{
	"512":      true,
	"1024":     true,
	"2048":     true,
	"4096":     true,
	"8192":     true,
	"16384":    true,
	"32768":    true,
	"65536":    true,
	"131072":   true,
	"262144":   true,
	"524288":   true,
	"1048576":  true,
	"2097152":  true,
	"4194304":  true,
	"8388608":  true,
	"16777216": true,
	"1k":       true, "1K": true,
	"2k": true, "2K": true,
	"4k": true, "4K": true,
	"8k": true, "8K": true,
	"16k": true, "16K": true,
	"32k": true, "32K": true,
	"64k": true, "64K": true,
	"128k": true, "128K": true,
	"256k": true, "256K": true,
	"512k": true, "512K": true,
	"1m": true, "1M": true,
	"2m": true, "2M": true,
	"4m": true, "4M": true,
	"8m": true, "8M": true,
	"16m": true, "16M": true,
}

func isValidCompression(val string) bool {
	switch val {
	case "on", "off", "lzjb", "lz4", "zle", "gzip", "zstd", "zstd-fast":
		return true
	}
	if lvlStr, ok := strings.CutPrefix(val, "gzip-"); ok {
		lvl, err := strconv.Atoi(lvlStr)
		return err == nil && len(lvlStr) == 1 && lvl >= 1 && lvl <= 9
	}
	if lvlStr, ok := strings.CutPrefix(val, "zstd-fast-"); ok {
		if lvlStr == "" {
			return false
		}
		for i := 0; i < len(lvlStr); i++ {
			if lvlStr[i] < '0' || lvlStr[i] > '9' {
				return false
			}
		}
		lvl, err := strconv.Atoi(lvlStr)
		if err != nil {
			return false
		}
		if lvl >= 1 && lvl <= 10 {
			return true
		}
		if lvl >= 20 && lvl <= 100 && lvl%10 == 0 {
			return true
		}
		return lvl == 500 || lvl == 1000
	}
	if lvlStr, ok := strings.CutPrefix(val, "zstd-"); ok {
		if lvlStr == "" || (len(lvlStr) > 1 && lvlStr[0] == '0') {
			return false
		}
		lvl, err := strconv.Atoi(lvlStr)
		return err == nil && lvl >= 1 && lvl <= 19
	}
	return false
}

func isSafeStripProp(prop string) bool {
	switch prop {
	case "mountpoint", "canmount", "sharenfs", "sharesmb", "quota", "refquota",
		"reservation", "refreservation", "compression", "atime", "relatime",
		"recordsize", "volblocksize", "readonly", "xattr", "acltype", "dnodesize":
		return true
	default:
		return false
	}
}
