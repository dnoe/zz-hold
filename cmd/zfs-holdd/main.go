// Command zfs-holdd is a minimal root-owned daemon that locks newly replicated
// ZFS snapshots under a target dataset root with `zfs hold`, so an unprivileged
// SSH push key (confined by zz-gatekeeper + `zfs allow`) can create backups
// but can never destroy or roll back locked snapshots even if compromised.
//
// When a non-zero --retention duration is configured, zfs-holdd only calls
// `zfs release` on snapshots whose hold placement timestamp (`zfs holds -Hp`)
// is older than the retention window, allowing scheduled pruning without
// weakening immutability during the lock period (even for backdated snapshots).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	version = "dev"
	commit  = "none"
)

const (
	holdsBatchSize        = 100
	defaultZFSCmdTimeout  = 30 * time.Second
)

type holdConfig struct {
	RootDataset string
	HoldTag     string
	Interval    time.Duration
	Retention   time.Duration
	ZFSBin      string
	Once        bool
	DryRun      bool
}

type zfsRunner interface {
	Output(ctx context.Context, name string, args ...string) ([]byte, error)
}

type osZFSRunner struct{}

var zfsCmdTimeout = defaultZFSCmdTimeout

func (osZFSRunner) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, zfsCmdTimeout)
	defer cancel()
	return exec.CommandContext(cctx, name, args...).CombinedOutput()
}

type snapshotInfo struct {
	Name      string
	CreatedAt time.Time
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	os.Exit(runCLI(ctx, os.Args[1:], os.Stdout, os.Stderr, osZFSRunner{}, time.Now))
}

func runCLI(ctx context.Context, args []string, stdout, stderr io.Writer, r zfsRunner, nowFn func() time.Time) int {
	var cfg holdConfig
	fs := flag.NewFlagSet("zfs-holdd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.RootDataset, "root-dataset", "", "Required ZFS root dataset to monitor recursively (e.g. tank/backups)")
	fs.StringVar(&cfg.HoldTag, "hold-tag", "zz_immutable", "ZFS hold tag applied to snapshots")
	fs.DurationVar(&cfg.Interval, "interval", 30*time.Second, "Polling interval between ZFS snapshot hold sweeps")
	fs.DurationVar(&cfg.Retention, "retention", 0, "Optional lock retention duration before releasing hold tag (0 = never release automatically)")
	fs.StringVar(&cfg.ZFSBin, "zfs-bin", "zfs", "Path or name of the zfs binary")
	fs.BoolVar(&cfg.Once, "once", false, "Run a single reconciliation pass and exit")
	fs.BoolVar(&cfg.DryRun, "dry-run", false, "Log zfs hold/release actions without modifying ZFS state")
	showVersion := fs.Bool("version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "zfs-holdd %s (%s)\n", version, commit)
		return 0
	}

	logger := slog.New(slog.NewTextHandler(stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := validateConfig(cfg); err != nil {
		logger.Error("invalid configuration", "err", err)
		return 2
	}

	return runDaemon(ctx, cfg, r, nowFn, logger)
}

func runDaemon(ctx context.Context, cfg holdConfig, r zfsRunner, nowFn func() time.Time, logger *slog.Logger) int {
	stats, err := reconcileOnce(ctx, cfg, r, nowFn().UTC(), logger)
	if err != nil {
		logger.Error("reconcile pass failed", "err", err)
		if cfg.Once {
			return 1
		}
	} else {
		logger.Info("reconcile pass complete", "scanned", stats.Scanned, "held", stats.Held, "released", stats.Released)
	}

	if cfg.Once {
		return 0
	}

	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			logger.Info("shutting down zfs-holdd")
			return 0
		case <-ticker.C:
			stats, err := reconcileOnce(ctx, cfg, r, nowFn().UTC(), logger)
			if err != nil {
				logger.Error("reconcile pass failed", "err", err)
				continue
			}
			if stats.Held > 0 || stats.Released > 0 {
				logger.Info("reconcile pass updated holds", "scanned", stats.Scanned, "held", stats.Held, "released", stats.Released)
			}
		}
	}
}

func validateConfig(cfg holdConfig) error {
	root := strings.TrimSpace(cfg.RootDataset)
	if !isSafeDatasetPath(root) {
		return errors.New("valid --root-dataset is required")
	}
	tag := strings.TrimSpace(cfg.HoldTag)
	if tag == "" || strings.HasPrefix(tag, "-") || !isSafeTagSegment(tag) {
		return errors.New("valid --hold-tag is required")
	}
	if cfg.Interval <= 0 && !cfg.Once {
		return errors.New("--interval must be positive")
	}
	if cfg.Retention < 0 {
		return errors.New("--retention cannot be negative")
	}
	return nil
}

func isSafeDatasetPath(ds string) bool {
	if ds == "" || strings.HasPrefix(ds, "-") || strings.HasPrefix(ds, "/") || strings.HasSuffix(ds, "/") || strings.Contains(ds, "..") {
		return false
	}
	for _, part := range strings.Split(ds, "/") {
		if !isSafeTagSegment(part) {
			return false
		}
	}
	return true
}

func isSafeTagSegment(s string) bool {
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

type reconcileStats struct {
	Scanned  int
	Held     int
	Released int
}

func reconcileOnce(ctx context.Context, cfg holdConfig, r zfsRunner, now time.Time, logger *slog.Logger) (reconcileStats, error) {
	var stats reconcileStats
	if cfg.ZFSBin == "" {
		cfg.ZFSBin = "zfs"
	}

	snapsOut, err := r.Output(ctx, cfg.ZFSBin, "list", "-Hp", "-t", "snapshot", "-r", "-o", "name,creation", "--", cfg.RootDataset)
	if err != nil {
		return stats, fmt.Errorf("zfs list snapshots: %w (%s)", err, strings.TrimSpace(string(snapsOut)))
	}
	snaps := parseSnapshotList(string(snapsOut))
	stats.Scanned = len(snaps)
	if len(snaps) == 0 {
		return stats, nil
	}

	heldAtMap, vanished, err := queryHeldSnapshotsWithVanished(ctx, r, cfg.ZFSBin, cfg.HoldTag, snaps)
	if err != nil {
		return stats, err
	}

	for _, snap := range snaps {
		if vanished[snap.Name] {
			continue
		}
		heldAt, isHeld := heldAtMap[snap.Name]
		if !isHeld {
			if cfg.DryRun {
				logger.Info("dry-run: would place hold", "snapshot", snap.Name, "tag", cfg.HoldTag)
				stats.Held++
				continue
			}
			out, err := r.Output(ctx, cfg.ZFSBin, "hold", "--", cfg.HoldTag, snap.Name)
			if err != nil {
				// Treat already-held race conditions idempotently.
				if strings.Contains(string(out), "tag already exists") {
					continue
				}
				logger.Warn("zfs hold failed", "snapshot", snap.Name, "err", err, "out", strings.TrimSpace(string(out)))
				continue
			}
			stats.Held++
			continue
		}

		if cfg.Retention > 0 && !heldAt.IsZero() {
			age := now.Sub(heldAt)
			if age >= cfg.Retention {
				if cfg.DryRun {
					logger.Info("dry-run: would release expired hold", "snapshot", snap.Name, "tag", cfg.HoldTag, "age", age.Round(time.Second))
					stats.Released++
					continue
				}
				if out, err := r.Output(ctx, cfg.ZFSBin, "release", "--", cfg.HoldTag, snap.Name); err != nil {
					lowerOut := strings.ToLower(string(out))
					if strings.Contains(lowerOut, "no such tag") || strings.Contains(lowerOut, "does not exist") {
						continue
					}
					logger.Warn("zfs release failed", "snapshot", snap.Name, "err", err, "out", strings.TrimSpace(string(out)))
					continue
				}
				stats.Released++
			}
		}
	}

	return stats, nil
}

func parseHoldsOutput(raw, holdTag string, heldAtMap map[string]time.Time) {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) >= 2 && strings.TrimSpace(fields[1]) == holdTag {
			var heldAt time.Time
			if len(fields) >= 3 {
				if ts, err := strconv.ParseInt(strings.TrimSpace(fields[2]), 10, 64); err == nil && ts > 0 {
					heldAt = time.Unix(ts, 0).UTC()
				}
			}
			heldAtMap[fields[0]] = heldAt
		}
	}
}

// queryHeldSnapshots queries `zfs holds -Hp --` in explicit snapshot batches because
// OpenZFS requires snapshot names containing '@' rather than a filesystem root,
// and `-p` outputs the exact Unix epoch timestamp when this server placed the hold.
func queryHeldSnapshots(ctx context.Context, r zfsRunner, zfsBin, holdTag string, snaps []snapshotInfo) (map[string]time.Time, error) {
	heldAtMap, _, err := queryHeldSnapshotsWithVanished(ctx, r, zfsBin, holdTag, snaps)
	return heldAtMap, err
}

func queryHeldSnapshotsWithVanished(ctx context.Context, r zfsRunner, zfsBin, holdTag string, snaps []snapshotInfo) (map[string]time.Time, map[string]bool, error) {
	heldAtMap := make(map[string]time.Time)
	vanished := make(map[string]bool)
	for i := 0; i < len(snaps); i += holdsBatchSize {
		end := min(i+holdsBatchSize, len(snaps))
		args := make([]string, 0, 3+end-i)
		args = append(args, "holds", "-Hp", "--")
		for _, sn := range snaps[i:end] {
			args = append(args, sn.Name)
		}
		holdsOut, err := r.Output(ctx, zfsBin, args...)
		if err == nil {
			parseHoldsOutput(string(holdsOut), holdTag, heldAtMap)
			continue
		}

		// Batch failure (e.g., 1 snapshot concurrently destroyed between `list` and `holds`):
		// fall back to per-snapshot queries so unaffected snapshots still receive holds.
		for _, sn := range snaps[i:end] {
			singleOut, singleErr := r.Output(ctx, zfsBin, "holds", "-Hp", "--", sn.Name)
			if singleErr != nil {
				if strings.Contains(strings.ToLower(string(singleOut)), "does not exist") {
					vanished[sn.Name] = true
					continue
				}
				return nil, nil, fmt.Errorf("zfs holds: %w (%s)", singleErr, strings.TrimSpace(string(singleOut)))
			}
			parseHoldsOutput(string(singleOut), holdTag, heldAtMap)
		}
	}
	return heldAtMap, vanished, nil
}

func parseSnapshotList(raw string) []snapshotInfo {
	var snaps []snapshotInfo
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 2 || !strings.Contains(fields[0], "@") {
			continue
		}
		var createdAt time.Time
		if ts, err := strconv.ParseInt(strings.TrimSpace(fields[1]), 10, 64); err == nil && ts > 0 {
			createdAt = time.Unix(ts, 0).UTC()
		}
		snaps = append(snaps, snapshotInfo{
			Name:      fields[0],
			CreatedAt: createdAt,
		})
	}
	return snaps
}
