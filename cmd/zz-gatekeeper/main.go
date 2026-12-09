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
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const defaultLogDir = "/var/lib/zz-hold/receipts"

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

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if err := run(cfg, stdin, stdout, stderr, r); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() > 0 {
			return exitErr.ExitCode()
		}
		_, _ = fmt.Fprintf(stderr, "zz-gatekeeper: %v\n", err)
		return 1
	}
	return 0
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

	spec, err := parseAllowedCommand(cfg.OriginalCmd, prefix, cfg.AllowSend)
	if err != nil {
		return fmt.Errorf("command rejected: %w", err)
	}

	var streamLimit uint64
	if spec.IsReceive && cfg.QuotaBytes > 0 {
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
		// Minimal probe support for `syncoid` / `sanoid` tooling checking available compressors.
		_, _ = fmt.Fprintln(stdout, spec.Target)
		return nil
	}
	if spec.Kind == "uname" {
		_, _ = fmt.Fprintln(stdout, "Linux")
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
	p := filepath.Join(dir, time.Now().UTC().Format("2006-01-02")+".jsonl")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "zz-gatekeeper warning: open receipt %s: %v\n", p, err)
		return
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		_, _ = fmt.Fprintf(stderr, "zz-gatekeeper warning: write receipt %s: %v\n", p, err)
	}
}

func queryDatasetUsed(r runner, zfsBin, dataset string) (uint64, error) {
	out, err := r.Output(zfsBin, "get", "-Hp", "-o", "value", "used", dataset)
	if err != nil {
		return 0, err
	}
	val := strings.TrimSpace(string(bytes.TrimSpace(out)))
	return strconv.ParseUint(val, 10, 64)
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
	if raw == "" {
		return nil, errors.New("empty SSH_ORIGINAL_COMMAND")
	}
	if strings.ContainsAny(raw, ";&|`$><\\'\"") {
		return nil, errors.New("forbidden shell metacharacters in command")
	}

	// Support syncoid-style capability probes (`command -v lzop` / `command -v zstd` / `command -v mbuffer`).
	if strings.HasPrefix(raw, "command -v ") {
		tool := strings.TrimSpace(strings.TrimPrefix(raw, "command -v "))
		switch tool {
		case "lzop", "zstd", "gzip", "pigz", "xz", "mbuffer":
			return &commandSpec{Kind: "command_v", Target: tool}, nil
		default:
			return nil, fmt.Errorf("disallowed capability probe %q", tool)
		}
	}
	if raw == "uname" || raw == "uname -s" {
		return &commandSpec{Kind: "uname"}, nil
	}

	tokens := strings.Fields(raw)
	if len(tokens) < 2 {
		return nil, errors.New("command too short")
	}

	if tokens[0] == "zfs" || tokens[0] == "/sbin/zfs" || tokens[0] == "/usr/sbin/zfs" {
		tokens = tokens[1:]
	} else {
		return nil, fmt.Errorf("executable %q not allowed; expected zfs", tokens[0])
	}

	subcmd := tokens[0]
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

func validateReceive(args []string, prefix string) (*commandSpec, error) {
	var target string
	var flagArgs []string
	expectOpt := ""
	hasUnmounted := false
	for _, tok := range args {
		if expectOpt != "" {
			switch expectOpt {
			case "-o":
				if !isSafeReceiveOption(tok) {
					return nil, fmt.Errorf("disallowed receive property override %q", tok)
				}
			case "-x":
				if !isSafeStripProp(tok) {
					return nil, fmt.Errorf("disallowed receive strip property %q", tok)
				}
			}
			flagArgs = append(flagArgs, tok)
			expectOpt = ""
			continue
		}
		if strings.HasPrefix(tok, "-") {
			// -F is allowed for initial incremental sync, while root holds prevent destroying held snapshots.
			switch tok {
			case "-u":
				hasUnmounted = true
				flagArgs = append(flagArgs, tok)
			case "-s", "-v", "-d", "-e", "-F", "-n", "-h":
				flagArgs = append(flagArgs, tok)
			case "-o", "-x":
				flagArgs = append(flagArgs, tok)
				expectOpt = tok
			default:
				return nil, fmt.Errorf("receive flag %q not permitted", tok)
			}
			continue
		}
		if target != "" {
			return nil, errors.New("multiple receive targets provided")
		}
		target = tok
	}
	if expectOpt != "" {
		return nil, errors.New("dangling option flag in zfs receive")
	}
	if !datasetInPrefix(target, prefix, true) {
		return nil, fmt.Errorf("receive target %q outside prefix %q", target, prefix)
	}
	outArgs := []string{"receive"}
	if !hasUnmounted {
		// Always force unmounted receives so incoming datasets never mount over host paths.
		outArgs = append(outArgs, "-u")
	}
	outArgs = append(outArgs, flagArgs...)
	outArgs = append(outArgs, target)
	return &commandSpec{
		Kind:      "zfs_receive",
		Args:      outArgs,
		Target:    target,
		IsReceive: true,
	}, nil
}

func validateList(args []string, prefix string) (*commandSpec, error) {
	outArgs := []string{"list"}
	var target string
	expectVal := false
	for _, tok := range args {
		if expectVal {
			if !isSafePropertyOrValue(tok) {
				return nil, fmt.Errorf("invalid list option value %q", tok)
			}
			outArgs = append(outArgs, tok)
			expectVal = false
			continue
		}
		if strings.HasPrefix(tok, "-") {
			switch tok {
			case "-H", "-p", "-r":
				outArgs = append(outArgs, tok)
			case "-t", "-o", "-d", "-s", "-S":
				outArgs = append(outArgs, tok)
				expectVal = true
			default:
				return nil, fmt.Errorf("list flag %q not permitted", tok)
			}
			continue
		}
		if target != "" {
			return nil, errors.New("multiple dataset targets in zfs list")
		}
		target = tok
		outArgs = append(outArgs, tok)
	}
	if expectVal {
		return nil, errors.New("dangling flag in zfs list")
	}
	if !datasetInPrefix(target, prefix, true) {
		return nil, fmt.Errorf("list target %q outside prefix %q", target, prefix)
	}
	return &commandSpec{Kind: "zfs_list", Args: outArgs, Target: target}, nil
}

func validateGet(args []string, prefix string) (*commandSpec, error) {
	if len(args) < 2 {
		return nil, errors.New("zfs get requires property and dataset")
	}
	outArgs := []string{"get"}
	var positional []string
	expectVal := false
	for _, tok := range args {
		if expectVal {
			if !isSafePropertyOrValue(tok) {
				return nil, fmt.Errorf("invalid get option %q", tok)
			}
			outArgs = append(outArgs, tok)
			expectVal = false
			continue
		}
		if strings.HasPrefix(tok, "-") {
			switch tok {
			case "-H", "-p", "-r":
				outArgs = append(outArgs, tok)
			case "-o", "-s", "-t", "-d":
				outArgs = append(outArgs, tok)
				expectVal = true
			default:
				return nil, fmt.Errorf("get flag %q not permitted", tok)
			}
			continue
		}
		positional = append(positional, tok)
		outArgs = append(outArgs, tok)
	}
	if expectVal || len(positional) != 2 {
		return nil, errors.New("zfs get must specify property list and one target dataset")
	}
	if !isSafePropertyOrValue(positional[0]) {
		return nil, fmt.Errorf("invalid zfs property %q", positional[0])
	}
	if !datasetInPrefix(positional[1], prefix, true) {
		return nil, fmt.Errorf("get target %q outside prefix %q", positional[1], prefix)
	}
	return &commandSpec{Kind: "zfs_get", Args: outArgs, Target: positional[1]}, nil
}

func validateHolds(args []string, prefix string) (*commandSpec, error) {
	outArgs := []string{"holds"}
	var target string
	for _, tok := range args {
		if strings.HasPrefix(tok, "-") {
			if tok != "-H" && tok != "-r" {
				return nil, fmt.Errorf("holds flag %q not permitted", tok)
			}
			outArgs = append(outArgs, tok)
			continue
		}
		if target != "" {
			return nil, errors.New("multiple targets in zfs holds")
		}
		target = tok
		outArgs = append(outArgs, tok)
	}
	if !datasetInPrefix(target, prefix, true) {
		return nil, fmt.Errorf("holds target %q outside prefix %q", target, prefix)
	}
	return &commandSpec{Kind: "zfs_holds", Args: outArgs, Target: target}, nil
}

func validateSend(args []string, prefix string) (*commandSpec, error) {
	outArgs := []string{"send"}
	var targetSnap string
	expectIncremental := false
	for _, tok := range args {
		if expectIncremental {
			if !datasetInPrefix(tok, prefix, true) || !strings.Contains(tok, "@") {
				return nil, fmt.Errorf("incremental base %q outside prefix or not a snapshot", tok)
			}
			outArgs = append(outArgs, tok)
			expectIncremental = false
			continue
		}
		if strings.HasPrefix(tok, "-") {
			switch tok {
			case "-w", "-c", "-L", "-e", "-v", "-p", "-R", "-n", "-P":
				outArgs = append(outArgs, tok)
			case "-i", "-I":
				outArgs = append(outArgs, tok)
				expectIncremental = true
			default:
				return nil, fmt.Errorf("send flag %q not permitted", tok)
			}
			continue
		}
		if targetSnap != "" {
			return nil, errors.New("multiple target snapshots in zfs send")
		}
		if !datasetInPrefix(tok, prefix, true) || !strings.Contains(tok, "@") {
			return nil, fmt.Errorf("send snapshot %q invalid or outside prefix %q", tok, prefix)
		}
		targetSnap = tok
		outArgs = append(outArgs, tok)
	}
	if expectIncremental || targetSnap == "" {
		return nil, errors.New("zfs send requires at least one snapshot within prefix")
	}
	return &commandSpec{Kind: "zfs_send", Args: outArgs, Target: targetSnap}, nil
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
		if !isSafeNameSegment(snap) {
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
	case "compression", "atime", "relatime", "recordsize", "xattr", "acltype",
		"copies", "logbias", "primarycache", "secondarycache", "sync", "dedup":
		return true
	default:
		return false
	}
}

func isSafeStripProp(prop string) bool {
	switch prop {
	case "mountpoint", "canmount", "sharenfs", "sharesmb", "quota", "refquota",
		"reservation", "refreservation", "compression", "atime", "recordsize",
		"volblocksize", "readonly":
		return true
	default:
		return false
	}
}
