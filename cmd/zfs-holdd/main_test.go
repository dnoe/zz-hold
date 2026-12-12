package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeZFS struct {
	listOut    string
	listErr    error
	holdsOut   string
	holdsErr   error
	holdOut    string
	holdErr    error
	releaseErr error
	calls      [][]string
	holdsCalls atomic.Int32
}

func (f *fakeZFS) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if len(args) > 0 {
		switch args[0] {
		case "list":
			return []byte(f.listOut), f.listErr
		case "holds":
			f.holdsCalls.Add(1)
			return []byte(f.holdsOut), f.holdsErr
		case "hold":
			return []byte(f.holdOut), f.holdErr
		case "release":
			return []byte("release error"), f.releaseErr
		}
	}
	return nil, nil
}

func TestReconcileHoldAndReleaseRetention(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	oldTS := now.Add(-48 * time.Hour).Unix()
	freshTS := now.Add(-2 * time.Hour).Unix()

	fz := &fakeZFS{
		listOut: strings.Join([]string{
			"tank/backups/alice@old\t" + strconv.FormatInt(oldTS, 10),
			"tank/backups/alice@already\t" + strconv.FormatInt(freshTS, 10),
			"tank/backups/alice@new\t" + strconv.FormatInt(freshTS, 10),
		}, "\n") + "\n",
		holdsOut: strings.Join([]string{
			"tank/backups/alice@old\tzz_immutable\t" + strconv.FormatInt(oldTS, 10),
			"tank/backups/alice@already\tzz_immutable\t" + strconv.FormatInt(freshTS, 10),
		}, "\n") + "\n",
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stats, err := reconcileOnce(context.Background(), holdConfig{
		RootDataset: "tank/backups",
		HoldTag:     "zz_immutable",
		Retention:   24 * time.Hour,
		ZFSBin:      "zfs",
	}, fz, now, logger)
	if err != nil {
		t.Fatalf("reconcileOnce failed: %v", err)
	}
	if stats.Scanned != 3 || stats.Held != 1 || stats.Released != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	var sawHold, sawRelease, sawBatchHolds bool
	for _, call := range fz.calls {
		line := strings.Join(call, " ")
		if line == "zfs hold zz_immutable tank/backups/alice@new" {
			sawHold = true
		}
		if line == "zfs release zz_immutable tank/backups/alice@old" {
			sawRelease = true
		}
		if strings.HasPrefix(line, "zfs holds -Hp -- tank/backups/alice@old ") {
			sawBatchHolds = true
		}
	}
	if !sawHold || !sawRelease || !sawBatchHolds {
		t.Fatalf("expected hold, release, and snapshot-batch holds calls, got %v", fz.calls)
	}
}

func TestReconcileBatchingAndEdgeCases(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Unix(1700000000, 0).UTC()
	oldTS := now.Add(-72 * time.Hour).Unix()
	freshTS := now.Add(-1 * time.Hour).Unix()

	t.Run("historical_creation_date_receives_full_hold_retention", func(t *testing.T) {
		year2020TS := time.Date(2020, 6, 15, 0, 0, 0, 0, time.UTC).Unix()
		heldRecentlyTS := now.Add(-1 * time.Hour).Unix()
		heldExpiredTS := now.Add(-25 * time.Hour).Unix()

		// Snapshot created in 2020 that is NOT yet held must still be held immediately,
		// and a snapshot created in 2020 held 1h ago must NOT be released early.
		fz := &fakeZFS{
			listOut: strings.Join([]string{
				"tank/backups/alice@backdated_unheld\t" + strconv.FormatInt(year2020TS, 10),
				"tank/backups/alice@backdated_fresh_hold\t" + strconv.FormatInt(year2020TS, 10),
				"tank/backups/alice@backdated_expired_hold\t" + strconv.FormatInt(year2020TS, 10),
			}, "\n") + "\n",
			holdsOut: strings.Join([]string{
				"tank/backups/alice@backdated_fresh_hold\tzz_immutable\t" + strconv.FormatInt(heldRecentlyTS, 10),
				"tank/backups/alice@backdated_expired_hold\tzz_immutable\t" + strconv.FormatInt(heldExpiredTS, 10),
			}, "\n") + "\n",
		}
		stats, err := reconcileOnce(context.Background(), holdConfig{
			RootDataset: "tank/backups",
			HoldTag:     "zz_immutable",
			Retention:   24 * time.Hour,
			ZFSBin:      "zfs",
		}, fz, now, logger)
		if err != nil {
			t.Fatalf("reconcileOnce failed: %v", err)
		}
		if stats.Scanned != 3 || stats.Held != 1 || stats.Released != 1 {
			t.Fatalf("expected Scanned=3 Held=1 Released=1 for historical snapshots, got %+v", stats)
		}

		var calls []string
		for _, c := range fz.calls {
			calls = append(calls, strings.Join(c, " "))
		}
		joined := strings.Join(calls, "\n")
		if !strings.Contains(joined, "zfs hold zz_immutable tank/backups/alice@backdated_unheld") {
			t.Fatalf("expected backdated unheld snapshot to be held; calls:\n%s", joined)
		}
		if strings.Contains(joined, "release zz_immutable tank/backups/alice@backdated_fresh_hold") {
			t.Fatalf("released backdated snapshot before server-receipt retention elapsed; calls:\n%s", joined)
		}
		if !strings.Contains(joined, "zfs release zz_immutable tank/backups/alice@backdated_expired_hold") {
			t.Fatalf("expected release once server-receipt retention elapsed; calls:\n%s", joined)
		}
	})

	t.Run("multi_batch_holds_over_100_snaps", func(t *testing.T) {
		var listLines []string
		for i := 0; i < 105; i++ {
			listLines = append(listLines, fmt.Sprintf("tank/backups@s%03d\t%d", i, freshTS))
		}
		fz := &fakeZFS{listOut: strings.Join(listLines, "\n")}
		stats, err := reconcileOnce(context.Background(), holdConfig{
			RootDataset: "tank/backups",
			HoldTag:     "zz_immutable",
		}, fz, now, logger)
		if err != nil || stats.Scanned != 105 || stats.Held != 105 {
			t.Fatalf("unexpected batch stats: %+v err=%v", stats, err)
		}
		if fz.holdsCalls.Load() != 2 {
			t.Fatalf("expected 2 holds batches for 105 snaps, got %d", fz.holdsCalls.Load())
		}
	})

	t.Run("empty_list", func(t *testing.T) {
		fz := &fakeZFS{listOut: "\nnot-a-snapshot\t123\n"}
		stats, err := reconcileOnce(context.Background(), holdConfig{
			RootDataset: "tank/backups",
			HoldTag:     "zz_immutable",
		}, fz, now, logger)
		if err != nil || stats.Scanned != 0 {
			t.Fatalf("expected 0 scanned nil err, got stats=%+v err=%v", stats, err)
		}
		if len(fz.calls) != 1 {
			t.Fatalf("expected only zfs list call, got %v", fz.calls)
		}
	})

	t.Run("dry_run_hold_and_release", func(t *testing.T) {
		fz := &fakeZFS{
			listOut:  "tank/backups@old\t" + strconv.FormatInt(oldTS, 10) + "\ntank/backups@new\t" + strconv.FormatInt(freshTS, 10) + "\n",
			holdsOut: "tank/backups@old\tzz_immutable\t" + strconv.FormatInt(oldTS, 10) + "\n",
		}
		stats, err := reconcileOnce(context.Background(), holdConfig{
			RootDataset: "tank/backups",
			HoldTag:     "zz_immutable",
			Retention:   24 * time.Hour,
			DryRun:      true,
		}, fz, now, logger)
		if err != nil || stats.Held != 1 || stats.Released != 1 {
			t.Fatalf("dry-run failed: stats=%+v err=%v", stats, err)
		}
		if len(fz.calls) != 2 {
			t.Fatalf("dry-run must not invoke hold/release, calls=%v", fz.calls)
		}
	})

	t.Run("zero_retention_never_releases", func(t *testing.T) {
		fz := &fakeZFS{
			listOut:  "tank/backups@ancient\t" + strconv.FormatInt(oldTS, 10) + "\n",
			holdsOut: "tank/backups@ancient\tzz_immutable\t" + strconv.FormatInt(oldTS, 10) + "\n",
		}
		stats, err := reconcileOnce(context.Background(), holdConfig{
			RootDataset: "tank/backups",
			HoldTag:     "zz_immutable",
			Retention:   0,
		}, fz, now, logger)
		if err != nil || stats.Released != 0 || stats.Held != 0 {
			t.Fatalf("unexpected stats with retention=0: %+v err=%v", stats, err)
		}
	})

	t.Run("list_and_holds_errors", func(t *testing.T) {
		fzListErr := &fakeZFS{listErr: errors.New("pool fault")}
		if _, err := reconcileOnce(context.Background(), holdConfig{RootDataset: "tank/backups", HoldTag: "zz"}, fzListErr, now, logger); err == nil {
			t.Fatal("expected list error")
		}
		fzHoldsErr := &fakeZFS{
			listOut:  "tank/backups@s1\t" + strconv.FormatInt(freshTS, 10) + "\n",
			holdsErr: errors.New("holds failed"),
		}
		if _, err := reconcileOnce(context.Background(), holdConfig{RootDataset: "tank/backups", HoldTag: "zz"}, fzHoldsErr, now, logger); err == nil {
			t.Fatal("expected holds error")
		}
	})

	t.Run("hold_already_exists_and_failures", func(t *testing.T) {
		fzRace := &fakeZFS{
			listOut: "tank/backups@s1\t" + strconv.FormatInt(freshTS, 10) + "\n",
			holdOut: "cannot hold snapshot 'tank/backups@s1': tag already exists on this dataset",
			holdErr: errors.New("exit 1"),
		}
		stats, err := reconcileOnce(context.Background(), holdConfig{RootDataset: "tank/backups", HoldTag: "zz"}, fzRace, now, logger)
		if err != nil || stats.Held != 0 {
			t.Fatalf("expected idempotent skip on tag already exists, got %+v err=%v", stats, err)
		}

		fzErr := &fakeZFS{
			listOut:    "tank/backups@old\t" + strconv.FormatInt(oldTS, 10) + "\ntank/backups@new\t" + strconv.FormatInt(freshTS, 10) + "\n",
			holdsOut:   "tank/backups@old\tzz\t" + strconv.FormatInt(oldTS, 10) + "\n",
			holdOut:    "permission denied",
			holdErr:    errors.New("exit 1"),
			releaseErr: errors.New("busy"),
		}
		stats2, err := reconcileOnce(context.Background(), holdConfig{RootDataset: "tank/backups", HoldTag: "zz", Retention: time.Hour}, fzErr, now, logger)
		if err != nil || stats2.Held != 0 || stats2.Released != 0 {
			t.Fatalf("expected errors logged without aborting pass, got %+v err=%v", stats2, err)
		}
	})
}

func TestValidateConfigAndCLIAndDaemon(t *testing.T) {
	badConfigs := []holdConfig{
		{RootDataset: "", HoldTag: "zz", Once: true},
		{RootDataset: "/tank/backups", HoldTag: "zz", Once: true},
		{RootDataset: "tank/../bad", HoldTag: "zz", Once: true},
		{RootDataset: "-flag", HoldTag: "zz", Once: true},
		{RootDataset: "tank/bad!", HoldTag: "zz", Once: true},
		{RootDataset: "tank/backups", HoldTag: "", Once: true},
		{RootDataset: "tank/backups", HoldTag: "-bad", Once: true},
		{RootDataset: "tank/backups", HoldTag: "bad/tag", Once: true},
		{RootDataset: "tank/backups", HoldTag: "zz", Interval: 0, Once: false},
		{RootDataset: "tank/backups", HoldTag: "zz", Retention: -time.Second, Once: true},
	}
	for _, cfg := range badConfigs {
		if err := validateConfig(cfg); err == nil {
			t.Fatalf("expected validateConfig error for %+v", cfg)
		}
	}
	if err := validateConfig(holdConfig{RootDataset: "tank/backups", HoldTag: "zz_immutable", Once: true}); err != nil {
		t.Fatalf("unexpected once config error: %v", err)
	}
	if err := validateConfig(holdConfig{RootDataset: "tank/backups", HoldTag: "zz_immutable", Interval: 10 * time.Second}); err != nil {
		t.Fatalf("unexpected valid config error: %v", err)
	}

	nowFn := func() time.Time { return time.Unix(1700000000, 0).UTC() }
	var stdout, stderr bytes.Buffer

	// Flag parse & validation failures -> exit 2
	if code := runCLI(context.Background(), []string{"--bad-flag"}, &stdout, &stderr, &fakeZFS{}, nowFn); code != 2 {
		t.Fatalf("bad flag code=%d, want 2", code)
	}
	if code := runCLI(context.Background(), []string{"--once"}, &stdout, &stderr, &fakeZFS{}, nowFn); code != 2 {
		t.Fatalf("missing root-dataset code=%d, want 2", code)
	}

	// --once pass failure -> exit 1; success -> exit 0
	if code := runCLI(context.Background(), []string{"--root-dataset=tank/backups", "--once"}, &stdout, &stderr, &fakeZFS{listErr: errors.New("io")}, nowFn); code != 1 {
		t.Fatalf("once error code=%d, want 1", code)
	}
	if code := runCLI(context.Background(), []string{"--root-dataset=tank/backups", "--once"}, &stdout, &stderr, &fakeZFS{listOut: ""}, nowFn); code != 0 {
		t.Fatalf("once ok code=%d, want 0", code)
	}

	// Daemon mode logs initial failure, ticks multiple times, and shuts down cleanly on cancel.
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Millisecond)
	defer cancel()
	fzTick := &fakeZFS{listOut: fmt.Sprintf("tank/backups@s1\t%d\n", nowFn().Unix())}
	stdout.Reset()
	code := runCLI(ctx, []string{"--root-dataset=tank/backups", "--interval=8ms"}, &stdout, &stderr, fzTick, nowFn)
	if code != 0 || !strings.Contains(stdout.String(), "shutting down zfs-holdd") {
		t.Fatalf("daemon loop code=%d out=%q", code, stdout.String())
	}

	// Cover initial failure continuing into daemon ticker loop + tick error branch.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel2()
	fzErrTick := &fakeZFS{listErr: errors.New("transient")}
	stdout.Reset()
	code2 := runDaemon(ctx2, holdConfig{RootDataset: "tank/backups", HoldTag: "zz", Interval: 8 * time.Millisecond}, fzErrTick, nowFn,
		slog.New(slog.NewTextHandler(&stdout, nil)))
	if code2 != 0 || !strings.Contains(stdout.String(), "reconcile pass failed") {
		t.Fatalf("daemon err loop code=%d out=%q", code2, stdout.String())
	}

	// Cover osZFSRunner.Output with real executable script
	script := filepath.Join(t.TempDir(), "fake-zfs")
	_ = os.WriteFile(script, []byte("#!/bin/sh\necho ok\n"), 0o755)
	out, err := (osZFSRunner{}).Output(context.Background(), script, "version")
	if err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("osZFSRunner failed: out=%q err=%v", string(out), err)
	}
}
