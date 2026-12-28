package summary

import (
	"sync"

	"github.com/infrahackers/tlog/internal/logs"
)

// Counter counts requests as a log is read (logs.Options.Count), for a summary or for the groups of one field, so
// that the log doesn't have to keep them: what it takes grows with the number of different texts, not with the
// number of requests. It gives the same as Make and GroupBy would of all the requests that were read, in
// whatever order they come: it counts as they do, in one round.
type Counter struct {
	mu      sync.Mutex
	by      string // the field to group by; "" for a summary
	lookup  func(string) string
	tally   *tally
	grouper *grouper
}

// CountSummary is a Counter for Make.
func CountSummary() *Counter {
	return &Counter{tally: newTally()}
}

// CountGroups is a Counter for GroupBy, by a field that ParseField takes. lookup gives, as the log is read with,
// the code of a client's country for the field country, or its provider for the field asn; for those only.
func CountGroups(by string, lookup func(client string) string) *Counter {
	return &Counter{by: by, lookup: lookup}
}

// Count is for logs.Options.Count.
func (c *Counter) Count(log *logs.Log, requests []logs.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// With room to spare for the texts: the table grows while it's read.
	size := log.Strings.Len()
	size += size / 4
	if c.by != "" {
		if c.grouper == nil {
			c.grouper = newGrouper(log, c.by, c.lookup)
			c.grouper.whole = true
		}
		if len(c.grouper.byText) < log.Strings.Len() {
			c.grouper.room(size)
		}
		for i := range requests {
			c.grouper.count(&requests[i])
		}
		return
	}
	if len(c.tally.hosts) < log.Strings.Len() {
		c.tally.room(size)
	}
	for i := range requests {
		c.tally.add(&requests[i])
	}
}

// Summary sums up what was counted, as Make does: isHome tells the home addresses, top is how many of each list.
// log is the log that was read: it has the texts.
func (c *Counter) Summary(log *logs.Log, isHome func(string) bool, top int) Summary {
	var countryOf func(uint32) uint32
	if log.Countries() {
		countryOf = log.Place // the log has no requests to have found them of
	}
	return c.tally.summary(log.Strings, countryOf, isHome, top)
}

// Groups gives the groups, as GroupBy does: the most requests first, at most limit, and how many there are.
func (c *Counter) Groups(limit int) ([]Group, int) {
	g := c.grouper
	if g == nil {
		return []Group{}, 0
	}
	best := g.best(limit)
	groups := make([]Group, len(best))
	for i, n := range best {
		groups[i] = g.tallies[n-1].group(g.value(n), g.requests[n-1])
	}
	return groups, len(g.values)
}
