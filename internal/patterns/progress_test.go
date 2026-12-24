package patterns

import (
	"reflect"
	"testing"
	"time"
)

// How far it is never goes back, ends at the total, and names each round; what's found is the same with it.
func TestProgress(t *testing.T) {
	log := demoLog()
	view := all(log)
	want, wantAll := FindKinds(log, view, nobody, nil)

	// As it is: a round within ProgressEvery only tells that it's done. The interval is long here, because a
	// slow machine under -race can take more than 100 ms.
	progressEvery = time.Hour
	defer func() { progressEvery = ProgressEvery }()
	var reports []Progress
	found, n := FindReporting(log, view, nobody, nil, func(p Progress) { reports = append(reports, p) })
	if !reflect.DeepEqual(found, want) || n != wantAll {
		t.Errorf("%d findings with progress, %d without", len(found), len(want))
	}
	if len(reports) != 1 || reports[0].Done != reports[0].Total || reports[0].Total == 0 {
		t.Errorf("a quick round: %+v", reports)
	}

	// With every step told.
	progressEvery = 0
	reports = nil
	found, _ = FindReporting(log, view, nobody, nil, func(p Progress) { reports = append(reports, p) })
	if !reflect.DeepEqual(found, want) {
		t.Errorf("%d findings with progress, %d without", len(found), len(want))
	}
	if len(reports) < 2*len(passes) {
		t.Fatalf("%d reports", len(reports))
	}
	names := map[string]bool{}
	last := Progress{}
	for i, p := range reports {
		if p.Done < last.Done || p.Done > p.Total || p.Total != reports[0].Total || p.Pass == "" {
			t.Fatalf("report %d: %+v after %+v", i, p, last)
		}
		names[p.Pass] = true
		last = p
	}
	if last.Done != last.Total || len(names) != len(passes) {
		t.Errorf("the last: %+v, of the rounds %v", last, names)
	}
	// Nothing to look at is done too, and at most every ProgressEvery is that.
	reports = nil
	FindReporting(log, nil, nobody, nil, func(p Progress) { reports = append(reports, p) })
	if len(reports) != 1 || reports[0].Done != reports[0].Total {
		t.Errorf("no requests: %+v", reports)
	}
	progressEvery = time.Hour
	reports = nil
	FindReporting(log, view, nobody, nil, func(p Progress) { reports = append(reports, p) })
	if len(reports) != 1 {
		t.Errorf("%d reports in less than an hour", len(reports))
	}
}

// Asked whether to go on, Find stops when told not to, with no findings, and goes on otherwise.
func TestFindWatched(t *testing.T) {
	log := demoLog()
	asked := 0
	found, counts, ok := FindWatched(log, all(log), nobody, nil, 0, nil, func() bool { asked++; return true })
	want, _ := FindUpTo(log, all(log), nobody, nil, 0, nil)
	if !ok || len(found) == 0 || len(found) != len(want) || counts.All != len(want) || asked < 4 {
		t.Errorf("going on: %v, %d of %d findings, asked %d times", ok, len(found), len(want), asked)
	}
	for _, at := range []int{1, 2, 3} {
		asked = 0
		found, counts, ok = FindWatched(log, all(log), nobody, nil, 0, nil, func() bool { asked++; return asked < at })
		if ok || found != nil || counts.All != 0 || asked != at {
			t.Errorf("stopped at %d: %v, %d findings, asked %d times", at, ok, len(found), asked)
		}
	}
}
