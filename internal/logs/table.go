package logs

import (
	"hash/maphash"
	"sync"
)

// table shares equal strings (clients, hosts, agents and so on) between all requests of a log, which keeps a month
// of requests small. It's filled by several readers at once, so it's a set in parts, each with its own lock.
type table struct {
	seed  maphash.Seed
	parts [64]struct {
		sync.Mutex
		texts map[string]string
	}
}

func newTable() *table {
	t := &table{seed: maphash.MakeSeed()}
	for i := range t.parts {
		t.parts[i].texts = map[string]string{}
	}
	return t
}

func (t *table) share(b []byte, hash uint64) string {
	part := &t.parts[hash>>58]
	part.Lock()
	text, ok := part.texts[string(b)] // no allocation
	if !ok {
		text = string(b)
		part.texts[text] = text
	}
	part.Unlock()
	return text
}

// sharer is one reader's way into the table: the strings it saw last are found without a lock, and those come back
// all the time. A nil sharer shares nothing.
type sharer struct {
	table *table
	last  [1 << 12]string
}

func (s *sharer) share(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if s == nil {
		return string(b)
	}
	hash := maphash.Bytes(s.table.seed, b)
	last := &s.last[hash&(1<<12-1)]
	if *last != string(b) {
		*last = s.table.share(b, hash)
	}
	return *last
}
