package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHoldTagIsolationAndRetentionBoundaries(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Unix(1700000000, 0).UTC()
	retention := 24 * time.Hour

	// Snapshot ages right on boundary (retention - 1s stays held, retention releases),
	// zero/future timestamps never release, and foreign hold tag on snapshot does NOT satisfy HoldTag.
	atBoundaryKeep := now.Add(-(retention - time.Second)).Unix()
	atBoundaryRelease := now.Add(-retention).Unix()
	futureTS := now.Add(2 * time.Hour).Unix()

	fz := &fakeZFS{
		listOut: strings.Join([]string{
			"tank/backups@keep_foreign\t" + strconv.FormatInt(atBoundaryKeep, 10),
			"tank/backups@keep_boundary\t" + strconv.FormatInt(atBoundaryKeep, 10),
			"tank/backups@release_exact\t" + strconv.FormatInt(atBoundaryRelease, 10),
			"tank/backups@future_skew\t" + strconv.FormatInt(futureTS, 10),
			"tank/backups@zero_ts\t0",
			"tank/backups@bad_ts\tnot_a_number",
		}, "\n") + "\n",
		holdsOut: strings.Join([]string{
			"tank/backups@keep_foreign\tmanual_hold\t" + strconv.FormatInt(atBoundaryRelease, 10),
			"tank/backups@keep_boundary\tzz_immutable\t" + strconv.FormatInt(atBoundaryKeep, 10),
			"tank/backups@release_exact\tzz_immutable\t" + strconv.FormatInt(atBoundaryRelease, 10),
			"tank/backups@release_exact\tmanual_hold\t" + strconv.FormatInt(atBoundaryRelease, 10),
			"tank/backups@future_skew\tzz_immutable\t" + strconv.FormatInt(futureTS, 10),
			"tank/backups@zero_ts\tzz_immutable\t0",
			"tank/backups@bad_ts\tzz_immutable\tnot_a_number",
		}, "\n") + "\n",
	}

	stats, err := reconcileOnce(context.Background(), holdConfig{
		RootDataset: "tank/backups",
		HoldTag:     "zz_immutable",
		Retention:   retention,
	}, fz, now, logger)
	if err != nil {
		t.Fatalf("reconcileOnce failed: %v", err)
	}
	if stats.Scanned != 6 || stats.Held != 1 || stats.Released != 1 {
		t.Fatalf("boundary stats=%+v, want Scanned=6 Held=1 Released=1", stats)
	}

	var calls []string
	for _, c := range fz.calls {
		calls = append(calls, strings.Join(c, " "))
	}
	joined := strings.Join(calls, "\n")

	if !strings.Contains(joined, "zfs hold -- zz_immutable tank/backups@keep_foreign") {
		t.Fatalf("expected zz_immutable placed despite foreign tag; calls:\n%s", joined)
	}
	if !strings.Contains(joined, "zfs release -- zz_immutable tank/backups@release_exact") {
		t.Fatalf("expected zz_immutable released at exact boundary; calls:\n%s", joined)
	}
	if strings.Contains(joined, "manual_hold") {
		t.Fatalf("daemon touched foreign hold tag! calls:\n%s", joined)
	}
	for _, untouched := range []string{"@keep_boundary", "@future_skew", "@zero_ts", "@bad_ts"} {
		if strings.Contains(joined, "release -- zz_immutable tank/backups"+untouched) {
			t.Fatalf("unexpected release on %s; calls:\n%s", untouched, joined)
		}
	}
}

func TestQueryHeldSnapshotsChunkingOver250(t *testing.T) {
	var snaps []snapshotInfo
	for i := 0; i < 255; i++ {
		snaps = append(snaps, snapshotInfo{Name: fmt.Sprintf("tank/backups@s%03d", i)})
	}
	fz := &fakeZFS{holdsOut: "tank/backups@s001\tzz_immutable\t1700000000\n"}
	held, err := queryHeldSnapshots(context.Background(), fz, "zfs", "zz_immutable", snaps)
	if err != nil {
		t.Fatal(err)
	}
	if fz.holdsCalls.Load() != 3 {
		t.Fatalf("expected 3 holds calls for 255 snaps (100+100+55), got %d", fz.holdsCalls.Load())
	}
	if len(fz.calls[0]) != 104 || len(fz.calls[1]) != 104 || len(fz.calls[2]) != 59 {
		t.Fatalf("unexpected batch arg counts: %d %d %d", len(fz.calls[0]), len(fz.calls[1]), len(fz.calls[2]))
	}
	if _, ok := held["tank/backups@s001"]; !ok {
		t.Fatal("expected s001 in heldAtMap")
	}
}

func FuzzParseSnapshotList(f *testing.F) {
	f.Add("tank/backups@s1\t1700000000\nno-at\t123\ntank/backups@bad\t-5\n")
	f.Fuzz(func(t *testing.T, raw string) {
		snaps := parseSnapshotList(raw)
		for _, sn := range snaps {
			if !strings.Contains(sn.Name, "@") {
				t.Fatalf("snapshot missing '@': %q", sn.Name)
			}
		}
	})
}

func FuzzValidateConfig(f *testing.F) {
	f.Add("tank/backups", "zz_immutable", int64(30), int64(0), false)
	f.Add("../etc", "-bad", int64(0), int64(-1), false)
	f.Fuzz(func(t *testing.T, root, tag string, intervalSec, retSec int64, once bool) {
		cfg := holdConfig{
			RootDataset: root,
			HoldTag:     tag,
			Interval:    time.Duration(intervalSec) * time.Second,
			Retention:   time.Duration(retSec) * time.Second,
			Once:        once,
		}
		if err := validateConfig(cfg); err != nil {
			return
		}
		if strings.HasPrefix(cfg.RootDataset, "-") || strings.Contains(cfg.RootDataset, "..") {
			t.Fatalf("accepted unsafe RootDataset: %q", cfg.RootDataset)
		}
		if strings.HasPrefix(cfg.HoldTag, "-") || strings.Contains(cfg.HoldTag, "/") {
			t.Fatalf("accepted unsafe HoldTag: %q", cfg.HoldTag)
		}
	})
}
