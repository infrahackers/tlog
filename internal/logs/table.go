package logs

import (
	"hash/maphash"
	"sync"
	"sync/atomic"
)

const (
	tableBits  = 13 // the strings are kept in pieces of this many, so that none has to move when there are more
	tablePiece = 1 << tableBits
	shardBits  = 7
	cacheBits  = 12
)

// Table gives each different text a number, counted from 1 in the order they're first seen; 0 is "". A request
// holds its client, host, path and so on as such numbers, which is what makes it small, and what lets the filter
// and the summary work per different text instead of per request.
//
// Several readers fill it at once. Text of a number that was handed out can be read without a lock.
type Table struct {
	seed   maphash.Seed
	count  atomic.Uint32
	pieces atomic.Pointer[[]*[tablePiece]string] // replaced when a piece is added, never changed
	grow   sync.Mutex
	shards [1 << shardBits]struct {
		sync.Mutex
		ids map[string]uint32
		_   [48]byte // each on its own cache line
	}
}

func newTable() *Table {
	t := &Table{seed: maphash.MakeSeed()}
	pieces := []*[tablePiece]string{new([tablePiece]string)}
	t.pieces.Store(&pieces)
	for i := range t.shards {
		t.shards[i].ids = map[string]uint32{}
	}
	return t
}

// Len is one more than the highest number: the size of a list with a place for each text.
func (t *Table) Len() int { return int(t.count.Load()) + 1 }

// Text is the text with a number.
func (t *Table) Text(id uint32) string {
	return (*t.pieces.Load())[id>>tableBits][id&(tablePiece-1)]
}

// ID is the number of a text, which it gets when it's new.
func (t *Table) ID(text string) uint32 {
	if text == "" {
		return 0
	}
	return t.id([]byte(text), maphash.String(t.seed, text))
}

func (t *Table) id(b []byte, hash uint64) uint32 {
	shard := &t.shards[hash>>(64-shardBits)]
	shard.Lock()
	defer shard.Unlock()
	if id, ok := shard.ids[string(b)]; ok {
		return id
	}
	text := string(b)
	id := t.count.Add(1)
	pieces := *t.pieces.Load()
	if int(id>>tableBits) >= len(pieces) {
		t.grow.Lock()
		pieces = *t.pieces.Load()
		for int(id>>tableBits) >= len(pieces) {
			pieces = append(pieces[:len(pieces):len(pieces)], new([tablePiece]string))
		}
		t.pieces.Store(&pieces)
		t.grow.Unlock()
	}
	// Written before anyone can know the number: it's handed out below, and through the shard's map.
	pieces[id>>tableBits][id&(tablePiece-1)] = text
	shard.ids[text] = id
	return id
}

// cache is the texts one reader saw last, found without a lock: the clients, hosts and agents that come back all
// the time.
type cache struct {
	table *Table
	slots [1 << cacheBits]struct {
		text string
		id   uint32
	}
}

func (c *cache) id(b []byte) uint32 {
	if len(b) == 0 {
		return 0
	}
	hash := maphash.Bytes(c.table.seed, b)
	slot := &c.slots[hash&(1<<cacheBits-1)]
	if slot.text == string(b) {
		return slot.id
	}
	id := c.table.id(b, hash)
	slot.text, slot.id = c.table.Text(id), id
	return id
}
