// Command zz-gatekeeper is an SSH forced-command wrapper for unprivileged
// backup push accounts replicating ZFS snapshots into an isolated dataset.
//
// Configure it in authorized_keys:
//
//	command="/usr/local/bin/zz-gatekeeper --dataset-prefix=tank/backups/alice --quota-bytes=1099511627776",restrict ssh-ed25519 AAAA...
//
// It strictly validates $SSH_ORIGINAL_COMMAND against an allowlist of safe
// ZFS/syncoid/mbuffer/lzop/zstd replication subcommands confined to the
// configured dataset prefix, rejects shell metacharacters, enforces optional
// dataset-used quota caps before allowing `zfs receive`, and prints a compact
// JSON receipt after successful `zfs receive` streams.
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
	var cfg config
	flag.StringVar(&cfg.DatasetPrefix, "dataset-prefix", "", "Required ZFS dataset prefix for tenant confinement (e.g. tank/backups/alice)")
	flag.Uint64Var(&cfg.QuotaBytes, "quota-bytes", 0, "Optional maximum ZFS used+referenced bytes allowed before rejecting zfs receive (0 = unlimited)")
	flag.StringVar(&cfg.ZFSBin, "zfs-bin", "zfs", "Path or name of the zfs binary")
	flag.StringVar(&cfg.ReceiptDir, "receipt-dir", defaultLogDir, "Optional directory to append JSON transfer receipts (empty to disable)")
	flag.BoolVar(&cfg.AllowSend, "allow-send", true, "Allow read-only zfs send for restores/verifications")
	flag.StringVar(&cfg.OriginalCmd, "original-cmd", os.Getenv("SSH_ORIGINAL_COMMAND"), "Override SSH_ORIGINAL_COMMAND (useful for dry testing)")
	flag.Parse()

	if err := run(cfg, os.Stdin, os.Stdout, os.Stderr, execRunner{}); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "zz-gatekeeper: %v\n", err)
		os.Exit(1)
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

	if spec.IsReceive && cfg.QuotaBytes > 0 {
		used, err := queryDatasetUsed(r, cfg.ZFSBin, prefix)
		if err == nil && used >= cfg.QuotaBytes {
			return fmt.Errorf("quota exceeded on %s (%d >= %d bytes); snapshot receive refused", prefix, used, cfg.QuotaBytes)
		}
	}

	bin := cfg.ZFSBin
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
	cmdStdin := stdin
	if spec.IsReceive {
		cmdStdin = &countingReader{
			r:     stdin,
			count: &bytesIn,
			hash:  hasher,
		}
	}

	runErr := r.Run(bin, spec.Args, cmdStdin, stdout, stderr)
	if spec.IsReceive {
		rcpt := receipt{
			Timestamp:     time.Now().UTC().Format(time.RFC3339),
			DatasetPrefix: prefix,
			Command:       spec.Kind,
			Target:        spec.Target,
			BytesIn:       bytesIn.Load(),
			StreamSHA256:  hex.EncodeToString(hasher.Sum(nil)),
		}
		if runErr != nil {
			rcpt.ExitCode = 1
		}
		writeReceipt(cfg.ReceiptDir, rcpt, stderr)
	}
	return runErr
}

type countingReader struct {
	r     io.Reader
	count *atomic.Int64
	hash  io.Writer
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.count.Add(int64(n))
		if c.hash != nil {
			_, _ = c.hash.Write(p[:n])
		}
	}
	return n, err
}

func writeReceipt(dir string, rcpt receipt, stderr io.Writer) {
	if dir == "" {
		b, err := json.Marshal(rcpt)
		if err == nil {
			_, _ = fmt.Fprintf(stderr, "zz-gatekeeper receipt: %s\n", b)
		}
		return
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return
	}
	b, err := json.Marshal(rcpt)
	if err != nil {
		return
	}
	p := filepath.Join(dir, time.Now().UTC().Format("2006-01-02")+".jsonl")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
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
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty SSH_ORIGINAL_COMMAND")
	}
	if strings.ContainsAny(raw, ";&|`$><\n\r\\'\"") {
		return nil, errors.New("forbidden shell metacharacters in command")
	}

	// Support syncoid-style capability probes (`command -v lzop` / `command -v zstd` / `command -v mbuffer`)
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

	// Unwrap optional `sudo zfs ...` only if the user already has NOPASSWD zfs recv;
	// recommend native `zfs allow` delegations instead of sudo.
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
	outArgs := []string{"receive"}
	expectOptVal := false
	for _, tok := range args {
		if expectOptVal {
			if !isSafePropertyOrValue(tok) {
				return nil, fmt.Errorf("invalid receive option value %q", tok)
			}
			outArgs = append(outArgs, tok)
			expectOptVal = false
			continue
		}
		if strings.HasPrefix(tok, "-") {
			// -F is allowed for initial incremental sync, but holds prevent destroying held snapshots.
			switch tok {
			case "-s", "-u", "-v", "-d", "-e", "-F", "-n", "-h":
				outArgs = append(outArgs, tok)
			case "-o", "-x":
				outArgs = append(outArgs, tok)
				expectOptVal = true
			default:
				return nil, fmt.Errorf("receive flag %q not permitted", tok)
			}
			continue
		}
		if target != "" {
			return nil, errors.New("multiple receive targets provided")
		}
		target = tok
		outArgs = append(outArgs, tok)
	}
	if expectOptVal {
		return nil, errors.New("dangling option flag in zfs receive")
	}
	if !datasetInPrefix(target, prefix, true) {
		return nil, fmt.Errorf("receive target %q outside prefix %q", target, prefix)
	}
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
			case "-H", "-p", "-r", "-s", "-S":
				outArgs = append(outArgs, tok)
			case "-t", "-o", "-d":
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
	var snaps []string
	expectIncremental := false
	for _, tok := range args {
		if expectIncremental {
			if !datasetInPrefix(tok, prefix, true) || !strings.Contains(tok, "@") {
				return nil, fmt.Errorf("incremental base %q outside prefix or not a snapshot", tok)
			}
			snaps = append(snaps, tok)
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
		if !datasetInPrefix(tok, prefix, true) || !strings.Contains(tok, "@") {
			return nil, fmt.Errorf("send snapshot %q invalid or outside prefix %q", tok, prefix)
		}
		snaps = append(snaps, tok)
		outArgs = append(outArgs, tok)
	}
	if expectIncremental || len(snaps) == 0 {
		return nil, errors.New("zfs send requires at least one snapshot within prefix")
	}
	return &commandSpec{Kind: "zfs_send", Args: outArgs, Target: snaps[len(snaps)-1]}, nil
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
	if ds == "" || strings.HasPrefix(ds, "/") || strings.HasSuffix(ds, "/") || strings.Contains(ds, "..") {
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
