package logs

import (
	"sync"
	"sync/atomic"
)

// short gives the few different texts of a field a small number of their own, counted from 1 in the order
// they're first seen; 0 is "". A request holds its method and its router as such numbers, in one and two bytes.
//
// Several readers fill it at once. The text's number in the Table can be read without a lock.
type short struct {
	mu   sync.Mutex
	ids  atomic.Pointer[[]uint32] // the numbers in the Table, by short number
	of   map[uint32]uint16
	most int // the highest short number there's room for
}

func newShort(most int) *short {
	s := &short{of: map[uint32]uint16{0: 0}, most: most}
	s.ids.Store(&[]uint32{0})
	return s
}

// number is the short number of a text, by its number in the Table; false when it's new and there's no room.
func (s *short) number(id uint32) (uint16, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.of[id]; ok {
		return n, true
	}
	ids := *s.ids.Load()
	if len(ids) > s.most {
		return 0, false
	}
	// Written before anyone can know the number: the list that has it is put in place after it.
	ids = append(ids, id)
	s.ids.Store(&ids)
	s.of[id] = uint16(len(ids) - 1)
	return uint16(len(ids) - 1), true
}

func (s *short) id(n uint16) uint32 { return (*s.ids.Load())[n] }

// shorts are the short numbers of a log: of its methods and of its routers. Requests whose method or router
// came when there was no number left (a log has to be made for that: there are 254 methods and 65534 routers
// first) are the odd ones: theirs are kept beside the list, by the place of their line.
type shorts struct {
	methods, routers *short
	mu               sync.RWMutex
	odds             map[uint64]odd
}

type odd struct{ method, router uint32 }

func newShorts() *shorts {
	return &shorts{methods: newShort(oddMethod - 1), routers: newShort(oddRouter - 1)}
}

func (s *shorts) odd(r *Request) odd {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.odds[r.place()]
}

// set gives a request its method and its router, by their numbers in the Table.
func (s *shorts) set(r *Request, method, router uint32) {
	m, ok1 := s.methods.number(method)
	n, ok2 := s.routers.number(router)
	s.put(r, method, router, m, ok1, n, ok2)
}

func (s *shorts) put(r *Request, method, router uint32, m uint16, ok1 bool, n uint16, ok2 bool) {
	r.method, r.router = uint8(m), n
	if ok1 && ok2 {
		return
	}
	if !ok1 {
		r.method = oddMethod
	}
	if !ok2 {
		r.router = oddRouter
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.odds == nil {
		s.odds = map[uint64]odd{}
	}
	s.odds[r.place()] = odd{method, router}
}

// shortCache is the short numbers one reader saw, found without a lock.
type shortCache struct {
	shorts           *shorts
	methods, routers map[uint32]uint16
}

func newShortCache(s *shorts) *shortCache {
	return &shortCache{shorts: s, methods: map[uint32]uint16{0: 0}, routers: map[uint32]uint16{0: 0}}
}

func (c *shortCache) set(r *Request, method, router uint32) {
	m, ok1 := c.methods[method]
	if !ok1 {
		if m, ok1 = c.shorts.methods.number(method); ok1 {
			c.methods[method] = m
		}
	}
	n, ok2 := c.routers[router]
	if !ok2 {
		if n, ok2 = c.shorts.routers.number(router); ok2 {
			c.routers[router] = n
		}
	}
	c.shorts.put(r, method, router, m, ok1, n, ok2)
}
