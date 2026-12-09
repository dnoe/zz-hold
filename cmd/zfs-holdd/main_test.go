package main

import (
	"context"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"
)

type fakeZFS struct {
	listOut  string
	holdsOut string
	calls    [][]string
}

func (f *fakeZFS) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if len(args) > 0 && args[0] == "list" {
		return []byte(f.listOut), nil
	}
	if len(args) > 0 && args[0] == "holds" {
		return []byte(f.holdsOut), nil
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

func TestValidateConfig(t *testing.T) {
	if err := validateConfig(holdConfig{RootDataset: "", HoldTag: "zz_immutable", Once: true}); err == nil {
		t.Fatal("expected missing root-dataset error")
	}
	if err := validateConfig(holdConfig{RootDataset: "tank/backups", HoldTag: "bad/tag", Once: true}); err == nil {
		t.Fatal("expected invalid hold-tag error")
	}
	if err := validateConfig(holdConfig{RootDataset: "tank/backups", HoldTag: "zz_immutable", Interval: 10 * time.Second}); err != nil {
		t.Fatalf("unexpected valid config error: %v", err)
	}
}
