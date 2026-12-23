package proxy

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// clock is a fake time source for gates.
type clock struct{ t time.Time }

func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newTestGate(p pace) (*gate, *clock) {
	g, c := newGate(p), &clock{time.Unix(1_000_000, 0)}
	g.now = func() time.Time { return c.t }
	return g, c
}

// take takes a turn, which must be available at once.
func take(t *testing.T, g *gate) *turn {
	t.Helper()
	if !g.isOpen() {
		t.Fatal("no turn available")
	}
	return g.enter(context.Background(), "x")
}

func (g *gate) isOpen() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.nextTurn().After(g.now())
}

// used returns how many attempts aren't back yet.
func (g *gate) used() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	left := max(g.fullAt.Sub(g.now()), 0)
	return g.held + int((left+g.pace.every-1)/g.pace.every)
}

func (g *gate) numWaiting() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, ws := range g.waiting {
		n += len(ws)
	}
	return n
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func TestAttempts(t *testing.T) {
	g, c := newTestGate(guessPace)
	for round := range 2 {
		for i := range guessPace.attempts {
			last := i == guessPace.attempts-1
			if usedUp := take(t, g).end(true); usedUp != (last && round == 0) {
				t.Errorf("round %d, wrong guess %d: used up = %v", round, i+1, usedUp)
			}
		}
		for range 3 { // then one at a time
			c.advance(guessPace.every - time.Millisecond)
			if g.isOpen() {
				t.Fatal("attempt came back too soon")
			}
			c.advance(time.Millisecond)
			if take(t, g).end(true) {
				t.Error("reported again")
			}
		}
		// All are back after this, however long the attack was, but no more.
		c.advance(time.Duration(guessPace.attempts) * guessPace.every)
		if n := g.used(); n != 0 {
			t.Errorf("%d attempts not back", n)
		}
		c.advance(10 * guessPace.every)
	}
	c.advance(usedUpEvery)
	reported := false
	for range guessPace.attempts {
		reported = take(t, g).end(true)
	}
	if !reported {
		t.Error("not reported again after usedUpEvery")
	}
}

// However guesses are timed and mixed with ones whose attempt is given back
// later, there can't be more wrong ones than the attempts that come back.
func TestGuessRate(t *testing.T) {
	const period = 6 * time.Hour
	most := int(period/guessPace.every) + guessPace.attempts
	for _, rest := range []time.Duration{0, time.Second, guessPace.every, time.Minute, time.Hour} {
		for _, burst := range []int{1, 5, 6, 100, 1 << 30} {
			for _, giveBack := range []int{0, 2, 3} { // each how manieth guess
				g, c := newTestGate(guessPace)
				start, wrong, n := c.t, 0, 0
				type held struct {
					*turn
					until time.Time
				}
				var open []held
				for c.t.Sub(start) < period {
					for i := 0; i < burst && c.t.Sub(start) < period; i++ {
						for {
							for len(open) > 0 && !c.t.Before(open[0].until) {
								open[0].end(false)
								open = open[1:]
							}
							if g.isOpen() {
								break
							}
							c.t = g.nextTurn()
						}
						turn := take(t, g)
						if n++; giveBack > 0 && n%giveBack == 0 {
							open = append(open, held{turn, c.t.Add(35 * time.Second)})
							continue
						}
						turn.end(true)
						wrong++
					}
					c.advance(rest)
				}
				if wrong > most {
					t.Errorf("rest %v, burst %d, give back %d: %d wrong guesses in 6 hours, want at most %d", rest, burst, giveBack, wrong, most)
				}
				if rest == 0 && giveBack == 0 && wrong < most-1 {
					t.Errorf("only %d guesses, so this doesn't test the limit", wrong)
				}
			}
		}
	}
}

// A turn that lasts long gives back only one attempt.
func TestLongTurns(t *testing.T) {
	g, c := newTestGate(guessPace)
	var open []*turn
	for range guessPace.attempts {
		open = append(open, take(t, g))
	}
	c.advance(time.Hour)
	if g.isOpen() {
		t.Error("an attempt came back during its turn")
	}
	for _, turn := range open {
		turn.end(false)
	}
	for range guessPace.attempts {
		take(t, g).end(true)
	}
	if g.isOpen() {
		t.Error("more turns than attempts")
	}
}

func TestRightGuesses(t *testing.T) {
	g, c := newTestGate(guessPace)
	for range 1000 {
		take(t, g).end(false)
	}
	for range guessPace.attempts {
		take(t, g).end(true)
	}
	// During an attack a right guess doesn't give the attacker another one.
	c.advance(guessPace.every)
	take(t, g).end(false)
	take(t, g).end(true)
	if g.isOpen() {
		t.Error("a right guess left more than its own attempt")
	}
}

// Typos at a party must not make guests wait: one login every 30 seconds, and
// each fifth guest mistypes once.
func TestTyposDontAddUp(t *testing.T) {
	g, c := newTestGate(guessPace)
	for i := range 240 {
		if i%5 == 0 {
			take(t, g).end(true)
		}
		take(t, g).end(false)
		c.advance(30 * time.Second)
	}
}

// Turns that haven't ended have taken their attempts.
func TestTurnsAtOnce(t *testing.T) {
	for wrong := range guessPace.attempts + 1 {
		g, _ := newTestGate(guessPace)
		for range wrong {
			take(t, g).end(true)
		}
		n := 0
		for g.isOpen() {
			take(t, g)
			n++
		}
		if want := guessPace.attempts - wrong; n != want {
			t.Errorf("after %d wrong guesses: %d turns at once, want %d", wrong, n, want)
		}
	}
}

// line starts a request that waits at g, and returns once it is in the line.
// The name is sent to served when it gets a turn, which it ends.
func line(t *testing.T, g *gate, client, name string, served chan string) {
	t.Helper()
	before := g.numWaiting()
	go func() {
		turn := g.enter(context.Background(), client)
		if turn == nil {
			served <- "refused " + name
			return
		}
		served <- name
		turn.end(false)
	}()
	waitFor(t, name+" to wait", func() bool { return g.numWaiting() == before+1 })
}

func receive(served chan string, n int) []string {
	var got []string
	for range n {
		got = append(got, <-served)
	}
	return got
}

func TestTurnsRotate(t *testing.T) {
	g := newGate(pace{attempts: 1, every: time.Hour})
	first := g.enter(context.Background(), "x")
	served := make(chan string) // unbuffered, so turns end in order
	for _, name := range []string{"a1", "a2", "a3", "a4", "b1", "b2", "c1"} {
		line(t, g, name[:1], name, served)
	}
	first.end(false)
	if got, want := receive(served, 7), []string{"a1", "b1", "c1", "a2", "b2", "a3", "a4"}; !slices.Equal(got, want) {
		t.Errorf("served %v, want %v", got, want)
	}
}

// A client that fills the line loses places to others, and gets no more.
func TestFullLine(t *testing.T) {
	g := newGate(pace{attempts: 1, every: time.Hour})
	first := g.enter(context.Background(), "x")
	flood := make(chan string, maxWaiting)
	for i := range maxWaiting {
		line(t, g, "flood", fmt.Sprint(i), flood)
	}
	if g.enter(context.Background(), "flood") != nil {
		t.Fatal("got a turn in a full line")
	}
	other := make(chan string, 1)
	go func() {
		turn := g.enter(context.Background(), "other")
		if turn == nil {
			other <- "refused"
			return
		}
		turn.end(false)
		other <- "served"
	}()
	if got, want := <-flood, fmt.Sprint("refused ", maxWaiting-1); got != want {
		t.Errorf("%s, want %s", got, want)
	}
	first.end(false)
	if got := <-other; got != "served" {
		t.Errorf("other client %s", got)
	}
	receive(flood, maxWaiting-1)
	if g.numWaiting() != 0 || len(g.order) != 0 {
		t.Error("line not empty")
	}
}

// Guests go before clients that have guessed wrong more often, whoever came first.
func TestFewestWrongFirst(t *testing.T) {
	g, c := newTestGate(pace{attempts: 1, every: time.Hour})
	guess := func(client string, n int) {
		for range n {
			g.enter(context.Background(), client).end(true)
			c.advance(time.Hour)
		}
	}
	guess("attacker1", 3)
	guess("attacker2", 2)
	guess("typo", 1)
	order := func(want ...string) {
		t.Helper()
		first := g.enter(context.Background(), "x")
		served := make(chan string)
		for _, client := range []string{"attacker1", "attacker2", "typo", "guest"} {
			line(t, g, client, client, served)
		}
		first.end(false)
		if got := receive(served, 4); !slices.Equal(got, want) {
			t.Errorf("served %v, want %v", got, want)
		}
	}
	order("guest", "typo", "attacker2", "attacker1")

	// The next wrong guess after a day starts a new count.
	c.advance(forgetAfter)
	guess("guest", 1)
	order("attacker1", "attacker2", "typo", "guest")
}

// Someone with a whole IPv6 /48 can't fill the line and push out a guest, even
// without a wrong guess.
func TestLineHoldsNetwork(t *testing.T) {
	g := newGate(pace{attempts: 1, every: time.Hour})
	first := g.enter(context.Background(), "x")
	clients := map[string]bool{}
	for i := range 1 << 16 {
		clients[clientNetwork(fmt.Sprintf("2001:db8:1:%x::1", i))] = true
	}
	served := make(chan string, len(clients)+1)
	join := func(from, to int) {
		for i, client := range sortedKeys(clients)[from:to] {
			line(t, g, client, fmt.Sprint("attacker", from+i), served)
		}
	}
	join(0, len(clients)-10)
	line(t, g, "guest", "guest", served)
	join(len(clients)-10, len(clients))
	first.end(false)
	if got := receive(served, len(clients)+1); !slices.Contains(got, "guest") {
		t.Error("guest lost their place")
	}
}

// In a full line, clients that have guessed wrong lose their places first, even
// to a guest with more requests.
func TestFullLineOfAttackers(t *testing.T) {
	g, c := newTestGate(pace{attempts: 1, every: time.Hour})
	for i := range maxWaiting {
		g.enter(context.Background(), fmt.Sprint(i)).end(true)
		c.advance(time.Hour)
		if i == 0 {
			g.counted = c.t.Add(maxWaiting * time.Hour) // don't forget them during the test
		}
	}
	first := g.enter(context.Background(), "x")
	served := make(chan string, 2*maxWaiting)
	for i := range maxWaiting - 3 {
		line(t, g, fmt.Sprint(i), "attacker", served)
	}
	for range 3 {
		line(t, g, "guest", "guest", served)
	}
	const more = 5
	for range more {
		go func() {
			turn := g.enter(context.Background(), "guest")
			if turn == nil {
				served <- "refused guest"
				return
			}
			turn.end(false)
			served <- "guest"
		}()
	}
	for _, got := range receive(served, more) {
		if got != "refused attacker" {
			t.Errorf("%s, want refused attacker", got)
		}
	}
	g.mu.Lock()
	g.wrong["0"]++
	g.mu.Unlock()
	if g.enter(context.Background(), "0") != nil {
		t.Error("the worst client got a place in a full line")
	}
	first.end(false)
	guests := 0
	for _, got := range receive(served, maxWaiting) {
		if got == "guest" {
			guests++
		}
	}
	if guests != 3+more {
		t.Errorf("%d guests served, want %d", guests, 3+more)
	}
}

// An attempt that comes back wakes the next request.
func TestWaitForAttempt(t *testing.T) {
	const every = 50 * time.Millisecond
	g := newGate(pace{attempts: 1, every: every})
	start := time.Now()
	for range 4 {
		turn := g.enter(context.Background(), "x")
		if turn == nil {
			t.Fatal("no turn")
		}
		turn.end(true)
	}
	if d := time.Since(start); d < 3*every {
		t.Errorf("four guesses took %v, want at least %v", d, 3*every)
	}
}

// Requests that give up leave no trace, whenever that happens.
func TestGiveUp(t *testing.T) {
	g := newGate(pace{attempts: 2, every: time.Hour})
	var wg sync.WaitGroup
	for i := range 500 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(i%20)*100*time.Microsecond)
			defer cancel()
			if turn := g.enter(ctx, fmt.Sprint(i%7)); turn != nil {
				time.Sleep(50 * time.Microsecond)
				turn.end(false)
			}
		}()
	}
	wg.Wait()
	if g.used() != 0 || len(g.waiting) != 0 || len(g.order) != 0 {
		t.Errorf("left behind: %d attempts, waiting %v, order %v", g.used(), g.waiting, g.order)
	}
}

func TestEndTwice(t *testing.T) {
	g, _ := newTestGate(guessPace)
	first := take(t, g)
	first.end(false)
	first.end(true)
	if n := g.used(); n != 0 {
		t.Errorf("%d attempts used, want 0", n)
	}
	var none *turn
	none.end(true)
}

func TestClientNetwork(t *testing.T) {
	for ip, want := range map[string]string{
		"203.0.113.7":           "203.0.113.7",
		"2001:db8:1:2::3":       "2001:db8:1::/56",
		"2001:db8:1:ff:ffff::1": "2001:db8:1::/56",
		"2001:db8:1:100::1":     "2001:db8:1:100::/56",
		"::ffff:203.0.113.7":    "::ffff:203.0.113.7",
		"not an address":        "not an address",
	} {
		if got := clientNetwork(ip); got != want {
			t.Errorf("%s: got %s, want %s", ip, got, want)
		}
	}
}
