package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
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
}

func (f *fakeZFS) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if len(args) > 0 {
		switch args[0] {
		case "list":
			return []byte(f.listOut), f.listErr
		case "holds":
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
			"tank/backups/alice@old\tzz_immutable\tMon",
			"tank/backups/alice@already\tzz_immutable\tMon",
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

	var sawHold, sawRelease bool
	for _, call := range fz.calls {
		line := strings.Join(call, " ")
		if line == "zfs hold zz_immutable tank/backups/alice@new" {
			sawHold = true
		}
		if line == "zfs release zz_immutable tank/backups/alice@old" {
			sawRelease = true
		}
	}
	if !sawHold || !sawRelease {
		t.Fatalf("expected hold and release calls, got %v", fz.calls)
	}
}

func TestReconcileEdgeCasesAndDryRun(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Unix(1700000000, 0).UTC()
	oldTS := now.Add(-72 * time.Hour).Unix()
	freshTS := now.Add(-1 * time.Hour).Unix()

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
			holdsOut: "tank/backups@old\tzz_immutable\tMon\n",
		}
		stats, err := reconcileOnce(context.Background(), holdConfig{
			RootDataset: "tank/backups",
			HoldTag:     "zz_immutable",
			Retention:   24 * time.Hour,
			DryRun:      true,
		}, fz, now, logger)
		if err != nil {
			t.Fatalf("dry-run failed: %v", err)
		}
		if stats.Held != 1 || stats.Released != 1 {
			t.Fatalf("unexpected dry-run stats: %+v", stats)
		}
		if len(fz.calls) != 2 {
			t.Fatalf("dry-run must not invoke hold/release, calls=%v", fz.calls)
		}
	})

	t.Run("zero_retention_never_releases", func(t *testing.T) {
		fz := &fakeZFS{
			listOut:  "tank/backups@ancient\t" + strconv.FormatInt(oldTS, 10) + "\n",
			holdsOut: "tank/backups@ancient\tzz_immutable\tMon\n",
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
			holdsOut:   "tank/backups@old\tzz\tMon\n",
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

func TestValidateConfig(t *testing.T) {
	if err := validateConfig(holdConfig{RootDataset: "", HoldTag: "zz_immutable", Once: true}); err == nil {
		t.Fatal("expected missing root-dataset error")
	}
	if err := validateConfig(holdConfig{RootDataset: "tank/backups", HoldTag: "bad/tag", Once: true}); err == nil {
		t.Fatal("expected invalid hold-tag error")
	}
	if err := validateConfig(holdConfig{RootDataset: "tank/backups", HoldTag: "zz", Interval: 0, Once: false}); err == nil {
		t.Fatal("expected non-positive interval error")
	}
	if err := validateConfig(holdConfig{RootDataset: "tank/backups", HoldTag: "zz", Retention: -time.Second, Once: true}); err == nil {
		t.Fatal("expected negative retention error")
	}
	if err := validateConfig(holdConfig{RootDataset: "tank/backups", HoldTag: "zz_immutable", Once: true}); err != nil {
		t.Fatalf("unexpected once config error: %v", err)
	}
	if err := validateConfig(holdConfig{RootDataset: "tank/backups", HoldTag: "zz_immutable", Interval: 10 * time.Second}); err != nil {
		t.Fatalf("unexpected valid config error: %v", err)
	}
}
