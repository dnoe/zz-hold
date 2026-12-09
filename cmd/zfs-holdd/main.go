// Command zfs-holdd is a minimal root-owned daemon that locks newly replicated
// ZFS snapshots under a target dataset root with `zfs hold`, so an unprivileged
// SSH push key (confined by zz-gatekeeper + `zfs allow`) can create backups
// but can never destroy or roll back locked snapshots even if compromised.
//
// When a non-zero --retention duration is configured, zfs-holdd only calls
// `zfs release` on snapshots whose ZFS creation timestamp is older than the
// retention window, allowing scheduled pruning without weakening immutability
// during the lock period.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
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

func (osZFSRunner) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

type snapshotInfo struct {
	Name      string
	CreatedAt time.Time
}

func main() {
	var cfg holdConfig
	flag.StringVar(&cfg.RootDataset, "root-dataset", "", "Required ZFS root dataset to monitor recursively (e.g. tank/backups)")
	flag.StringVar(&cfg.HoldTag, "hold-tag", "zz_immutable", "ZFS hold tag applied to snapshots")
	flag.DurationVar(&cfg.Interval, "interval", 30*time.Second, "Polling interval between ZFS snapshot hold sweeps")
	flag.DurationVar(&cfg.Retention, "retention", 0, "Optional lock retention duration before releasing hold tag (0 = never release automatically)")
	flag.StringVar(&cfg.ZFSBin, "zfs-bin", "zfs", "Path or name of the zfs binary")
	flag.BoolVar(&cfg.Once, "once", false, "Run a single reconciliation pass and exit")
	flag.BoolVar(&cfg.DryRun, "dry-run", false, "Log zfs hold/release actions without modifying ZFS state")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := validateConfig(cfg); err != nil {
		logger.Error("invalid configuration", "err", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	runner := osZFSRunner{}
	stats, err := reconcileOnce(ctx, cfg, runner, time.Now().UTC(), logger)
	if err != nil {
		logger.Error("reconcile pass failed", "err", err)
		if cfg.Once {
			os.Exit(1)
		}
	} else {
		logger.Info("reconcile pass complete", "scanned", stats.Scanned, "held", stats.Held, "released", stats.Released)
	}

	if cfg.Once {
		return
	}

	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			logger.Info("shutting down zfs-holdd")
			return
		case <-ticker.C:
			stats, err := reconcileOnce(ctx, cfg, runner, time.Now().UTC(), logger)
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
	if strings.TrimSpace(cfg.RootDataset) == "" {
		return errors.New("--root-dataset is required")
	}
	if strings.TrimSpace(cfg.HoldTag) == "" || strings.ContainsAny(cfg.HoldTag, " \t\n/\\@") {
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

	snapsOut, err := r.Output(ctx, cfg.ZFSBin, "list", "-Hp", "-t", "snapshot", "-r", "-o", "name,creation", cfg.RootDataset)
	if err != nil {
		return stats, fmt.Errorf("zfs list snapshots: %w (%s)", err, strings.TrimSpace(string(snapsOut)))
	}
	snaps := parseSnapshotList(string(snapsOut))
	stats.Scanned = len(snaps)
	if len(snaps) == 0 {
		return stats, nil
	}

	heldSet := make(map[string]bool)
	holdsOut, err := r.Output(ctx, cfg.ZFSBin, "holds", "-H", "-r", cfg.RootDataset)
	if err != nil {
		// Some ZFS versions exit non-zero when no snapshots exist, handled above;
		// propagate real errors here so we don't spam duplicate `zfs hold`.
		return stats, fmt.Errorf("zfs holds: %w (%s)", err, strings.TrimSpace(string(holdsOut)))
	}
	for _, line := range strings.Split(string(holdsOut), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == cfg.HoldTag {
			heldSet[fields[0]] = true
		}
	}

	for _, snap := range snaps {
		age := now.Sub(snap.CreatedAt)
		expired := cfg.Retention > 0 && !snap.CreatedAt.IsZero() && age >= cfg.Retention
		isHeld := heldSet[snap.Name]

		if expired {
			if isHeld {
				if cfg.DryRun {
					logger.Info("dry-run: would release expired hold", "snapshot", snap.Name, "tag", cfg.HoldTag, "age", age.Round(time.Second))
					stats.Released++
					continue
				}
				if out, err := r.Output(ctx, cfg.ZFSBin, "release", cfg.HoldTag, snap.Name); err != nil {
					logger.Warn("zfs release failed", "snapshot", snap.Name, "err", err, "out", strings.TrimSpace(string(out)))
					continue
				}
				stats.Released++
			}
			continue
		}

		if !isHeld {
			if cfg.DryRun {
				logger.Info("dry-run: would place hold", "snapshot", snap.Name, "tag", cfg.HoldTag)
				stats.Held++
				continue
			}
			out, err := r.Output(ctx, cfg.ZFSBin, "hold", cfg.HoldTag, snap.Name)
			if err != nil {
				// Treat already-held race conditions idempotently.
				if strings.Contains(string(out), "tag already exists") {
					continue
				}
				logger.Warn("zfs hold failed", "snapshot", snap.Name, "err", err, "out", strings.TrimSpace(string(out)))
				continue
			}
			stats.Held++
		}
	}

	return stats, nil
}

func parseSnapshotList(raw string) []snapshotInfo {
	var snaps []snapshotInfo
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.Contains(fields[0], "@") {
			continue
		}
		var createdAt time.Time
		if ts, err := strconv.ParseInt(fields[1], 10, 64); err == nil && ts > 0 {
			createdAt = time.Unix(ts, 0).UTC()
		}
		snaps = append(snaps, snapshotInfo{
			Name:      fields[0],
			CreatedAt: createdAt,
		})
	}
	return snaps
}
