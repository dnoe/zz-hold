package main

import (
	"testing"
	"time"
)

func FuzzParseHoldsAndSnapshots(f *testing.F) {
	f.Add("tank/data@snap1\t1700000000\n", "tank/data@snap1\tzz_hold\t1700000000\n", "zz_hold", "tank/data")
	f.Add("bad line\n\t\n", "malformed", "../bad", "tank/../esc")
	f.Add("", "", "", "")

	f.Fuzz(func(t *testing.T, snapRaw, holdsRaw, holdTag, ds string) {
		_ = isSafeDatasetPath(ds)
		_ = isSafeTagSegment(holdTag)
		_ = parseSnapshotList(snapRaw)
		m := make(map[string]time.Time)
		parseHoldsOutput(holdsRaw, holdTag, m)
	})
}
