// Limits on how fast things can be guessed. Nobody is blocked. Instead,
// requests that test a guess wait for a turn at a gate. There is one gate for
// each share's password, and one for all slugs, so guessing is as slow from many
// addresses as from one, and an attack on one share's password doesn't affect
// other shares.
//
// A gate has a few attempts. A turn holds one, and gives it back at the end
// unless the guess was wrong. Those of wrong guesses come back steadily. An
// attempt never comes back while its turn lasts, because it would come back a
// second time at the end. So right guesses are free, and guesses sent at once
// can't exceed the attempts that are left. Right ones have to wait like wrong
// ones, because an attacker could take a slow answer for a wrong guess.
//
// The next turn goes to the client with the fewest wrong guesses, and to equal
// ones in rotation. So whoever has guessed wrong lets everyone else go first, and
// an attacker needs a new address for each turn by which guests are delayed.
// That is the only use of a client's address.

package proxy

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"time"
)

// pace is how many attempts a gate has, and how fast they come back.
type pace struct {
	attempts int
	every    time.Duration // time in which one comes back
}

// guessPace allows about 8640 guesses per day.
var guessPace = pace{attempts: 5, every: 10 * time.Second}

const (
	// maxWait is how long a request waits for its turns. It is well below the
	// time after which front ends give up.
	maxWait = 30 * time.Second
	// maxWaiting is how many requests wait at one gate. If the line is full of
	// clients that haven't guessed wrong, a guest can lose their place to the next
	// one that joins. So it is well above 256, the number of clients that someone
	// with an IPv6 /48 counts as (see clientNetwork). A waiting request takes about
	// 25 KB, or up to 90 KB with the largest headers.
	maxWaiting = 1000
	// usedUpEvery is how often turn.end reports that a gate's attempts are used
	// up, since that happens again and again during an attack.
	usedUpEvery = time.Hour
	// forgetAfter is how long wrong guesses put a client behind others.
	forgetAfter = 24 * time.Hour
	// slugCountsFor is how long a wrong slug isn't counted again. Otherwise people
	// who open a few expired links could use up attempts as fast as they come
	// back. In this time 60 come back, so it takes about that many such links.
	slugCountsFor = 10 * time.Minute
)

// gate hands out turns. It is safe for concurrent use.
type gate struct {
	pace pace
	now  func() time.Time

	mu   sync.Mutex
	held int // attempts of turns that haven't ended
	// fullAt is when the attempts of all wrong guesses will be back. Each wrong
	// guess moves it forward by pace.every.
	fullAt   time.Time
	reported time.Time // when end last returned true
	// waiting has the requests of each client, and order the clients, the one
	// whose last turn is longest ago first. Both have the same clients.
	waiting map[string][]*waiter
	order   []string
	// wrong counts the wrong guesses of each client since the time counted. Its
	// size is limited by how fast attempts come back.
	wrong   map[string]int
	counted time.Time
	timer   *time.Timer // for the next attempt that comes back, while requests wait
}

type waiter struct {
	done chan struct{} // closed when the wait is over
	ok   bool          // whether it ended with a turn
}

func newGate(p pace) *gate {
	return &gate{pace: p, now: time.Now, waiting: map[string][]*waiter{}, wrong: map[string]int{}}
}

// turn is the right to test one guess. Its holder must end it. A nil turn is
// valid and does nothing.
type turn struct {
	g      *gate
	client string
	ended  bool
}

// enter waits for a turn. It returns nil if ctx ends first, or if too many
// requests are waiting. client identifies whom the request is from.
func (g *gate) enter(ctx context.Context, client string) *turn {
	w := &waiter{done: make(chan struct{})}
	g.mu.Lock()
	if !g.join(client, w) {
		g.mu.Unlock()
		return nil
	}
	g.serve()
	g.mu.Unlock()

	select {
	case <-w.done:
	case <-ctx.Done():
		g.mu.Lock()
		defer g.mu.Unlock()
		select {
		case <-w.done: // at the same moment
		default:
			g.remove(client, w)
			return nil
		}
	}
	if !w.ok {
		return nil
	}
	return &turn{g: g, client: client}
}

// end ends the turn, and gives its attempt back unless the guess was wrong. Only
// the first call has an effect. It returns true if the attempts are used up, but
// not more often than usedUpEvery.
func (t *turn) end(wrong bool) (usedUp bool) {
	if t == nil {
		return false
	}
	g := t.g
	g.mu.Lock()
	defer g.mu.Unlock()
	if t.ended {
		return false
	}
	t.ended = true
	g.held--
	if !wrong {
		g.serve()
		return false
	}
	now := g.now()
	if now.Sub(g.counted) >= forgetAfter {
		clear(g.wrong)
		g.counted = now
	}
	g.wrong[t.client]++
	g.fullAt = later(g.fullAt, now).Add(g.pace.every)
	if g.nextTurn().After(now) && now.Sub(g.reported) >= usedUpEvery {
		g.reported = now
		return true
	}
	return false
}

// The methods below must be called with g.mu held.

// nextTurn returns the earliest time at which a turn can start, which isn't after
// now if one can start now. It can turn out to be later if open turns last.
func (g *gate) nextTurn() time.Time {
	return later(g.fullAt, g.now()).Add(time.Duration(g.held+1-g.pace.attempts) * g.pace.every)
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// serve starts all turns that can start now.
func (g *gate) serve() {
	for len(g.order) > 0 && !g.nextTurn().After(g.now()) {
		client := slices.MinFunc(g.order, func(a, b string) int { return cmp.Compare(g.wrong[a], g.wrong[b]) })
		w := g.waiting[client][0]
		g.remove(client, w)
		if len(g.waiting[client]) > 0 { // to the end of the line
			i := slices.Index(g.order, client)
			g.order = append(slices.Delete(g.order, i, i+1), client)
		}
		g.held++
		w.finish(true)
	}
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
	if len(g.order) > 0 {
		g.timer = time.AfterFunc(g.nextTurn().Sub(g.now()), func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.serve()
		})
	}
}

// join adds w to the line and reports whether there was room. If there isn't,
// the client with the most wrong guesses loses a request, or of equal ones the
// client with the most requests.
func (g *gate) join(client string, w *waiter) bool {
	total, worst := 0, client
	for _, c := range slices.Backward(g.order) {
		total += len(g.waiting[c])
		if cmp.Or(cmp.Compare(g.wrong[c], g.wrong[worst]), cmp.Compare(len(g.waiting[c]), len(g.waiting[worst]))) > 0 {
			worst = c
		}
	}
	if total >= maxWaiting {
		if worst == client {
			return false
		}
		last := g.waiting[worst][len(g.waiting[worst])-1]
		g.remove(worst, last)
		last.finish(false)
	}
	if len(g.waiting[client]) == 0 {
		g.order = append(g.order, client)
	}
	g.waiting[client] = append(g.waiting[client], w)
	return true
}

// remove takes w out of the line.
func (g *gate) remove(client string, w *waiter) {
	ws := g.waiting[client]
	i := slices.Index(ws, w)
	ws = slices.Delete(ws, i, i+1)
	if len(ws) > 0 {
		g.waiting[client] = ws
		return
	}
	delete(g.waiting, client)
	i = slices.Index(g.order, client)
	g.order = slices.Delete(g.order, i, i+1)
}

func (w *waiter) finish(ok bool) {
	w.ok = ok
	close(w.done)
}

// gates holds the gate of each share. Only shares that exist get one, so there
// aren't many.
type gates struct {
	pace pace
	mu   sync.Mutex
	m    map[share]*gate
}

func newGates(p pace) *gates { return &gates{pace: p, m: map[share]*gate{}} }

func (gs *gates) get(s share) *gate {
	gs.mu.Lock()
	defer gs.mu.Unlock()
	g := gs.m[s]
	if g == nil {
		g = newGate(gs.pace)
		gs.m[s] = g
	}
	return g
}

// recent remembers values until the end of a period. It is safe for concurrent
// use.
type recent struct {
	period time.Duration
	now    func() time.Time

	mu     sync.Mutex
	start  time.Time
	values map[string]bool
}

func newRecent(period time.Duration) *recent {
	return &recent{period: period, now: time.Now, values: map[string]bool{}}
}

// add remembers v and reports whether it is new in this period.
func (r *recent) add(v string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := r.now(); now.Sub(r.start) >= r.period {
		clear(r.values)
		r.start = now
	}
	if r.values[v] {
		return false
	}
	r.values[v] = true
	return true
}
