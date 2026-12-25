// Package pairs keeps pairs of numbers each once, such as a path and a client, to count how many different ones
// of the second each of the first has: how many clients got a 4xx on a path, how many paths a scanner asked for.
package pairs

import "slices"

// Set is pairs, each once. They're kept in a list that's sorted and made unique each time it has doubled, which
// is quicker than a set of them, and takes about as much as there are different pairs.
type Set struct {
	list   []uint64 // high<<32 | low
	unique int      // how many were left when the list was made unique last
}

// least is how many pairs there are, at least, before they're made unique.
const least = 1 << 16

// Add adds a pair.
func (s *Set) Add(high, low uint32) {
	s.list = append(s.list, uint64(high)<<32|uint64(low))
	if len(s.list) >= 2*max(s.unique, least) {
		s.compact()
	}
}

// compact sorts the pairs and leaves each once.
func (s *Set) compact() {
	if len(s.list) == s.unique {
		return
	}
	slices.Sort(s.list)
	s.list = slices.Compact(s.list)
	s.unique = len(s.list)
}

// Len is how many different pairs there are.
func (s *Set) Len() int {
	s.compact()
	return len(s.list)
}

// Count is how many different pairs there are with this high.
func (s *Set) Count(high uint32) int {
	s.compact()
	from, _ := slices.BinarySearch(s.list, uint64(high)<<32)
	to, found := slices.BinarySearch(s.list, uint64(high)<<32|0xffffffff)
	if found {
		to++
	}
	return to - from
}

// Each calls each for every high that's in a pair, in order, with how many different pairs it's in.
func (s *Set) Each(each func(high uint32, n int)) {
	s.compact()
	for i := 0; i < len(s.list); {
		high := s.list[i] >> 32
		j := i + 1
		for j < len(s.list) && s.list[j]>>32 == high {
			j++
		}
		each(uint32(high), j-i)
		i = j
	}
}
