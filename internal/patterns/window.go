package patterns

// agentWindow counts the different agents of one client in the hour up to each of its requests, and keeps the
// hour with the most: an agent that's made up anew for each request comes in a stretch of seconds to minutes,
// and many agents over days are what a proxy or a carrier's NAT has. It keeps that hour's requests, so only for
// the few clients that change their agent a lot.
type agentWindow struct {
	times  []int64  // of the requests in the hour, from head on
	agents []uint32 // their agents
	head   int
	count  map[uint32]int // of each agent in the hour
	// The hour with the most different agents: how many, its requests, and the first and the last of them.
	most, requests int
	first, last    int64
}

// add counts a request.
func (w *agentWindow) add(t int64, agent uint32) {
	if w.count == nil {
		w.count = map[uint32]int{}
	}
	w.times, w.agents = append(w.times, t), append(w.agents, agent)
	w.count[agent]++
	for t-w.times[w.head] >= hour {
		a := w.agents[w.head]
		if w.count[a]--; w.count[a] == 0 {
			delete(w.count, a)
		}
		w.head++
	}
	if w.head > 1024 && w.head > len(w.times)/2 {
		w.times, w.agents = append(w.times[:0], w.times[w.head:]...), append(w.agents[:0], w.agents[w.head:]...)
		w.head = 0
	}
	// Of the hours with as many agents, the one with the most requests: an office with twenty browsers has twenty
	// agents in its first twenty requests, and two hundred in its hour.
	if n, requests := len(w.count), len(w.times)-w.head; n > w.most || n == w.most && requests > w.requests {
		w.most, w.requests, w.first, w.last = n, requests, w.times[w.head], t
	}
}
