package pairs

import (
	"math/rand/v2"
	"testing"
)

// A set counts what a map of sets counts, past making its list unique a few times on the way.
func TestSet(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	var s Set
	want := map[uint32]map[uint32]bool{}
	for range 5 * least {
		high, low := uint32(rng.IntN(300)), uint32(rng.IntN(2000))
		if rng.IntN(10) == 0 {
			high = 1<<32 - 1 // the last high there is
		}
		s.Add(high, low)
		if want[high] == nil {
			want[high] = map[uint32]bool{}
		}
		want[high][low] = true
	}
	all := 0
	for high, lows := range want {
		all += len(lows)
		if got := s.Count(high); got != len(lows) {
			t.Errorf("%d: %d, not %d", high, got, len(lows))
		}
	}
	if s.Count(300) != 0 || s.Len() != all || len(s.list) > 2*all {
		t.Errorf("%d pairs of %d, in a list of %d", s.Len(), all, len(s.list))
	}
	if want[7] == nil {
		want[7] = map[uint32]bool{}
	}
	previous, seen := int64(-1), 0
	s.Add(7, 7)
	s.Add(7, 7)
	s.Each(func(high uint32, n int) {
		if int64(high) <= previous {
			t.Errorf("%d after %d", high, previous)
		}
		previous = int64(high)
		seen++
		lows := len(want[high])
		if high == 7 && !want[7][7] {
			lows++
		}
		if n != lows {
			t.Errorf("each %d: %d, not %d", high, n, lows)
		}
	})
	if seen != len(want) {
		t.Errorf("each: %d highs, not %d", seen, len(want))
	}
}
