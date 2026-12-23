// Tests of the failure limit with a simulated clock.

package proxy

import (
	"fmt"
	"strconv"
	"testing"
	"time"
)

const testIP = "203.0.113.7"

type clock struct{ t time.Time }

func newTestLimiter(limit int) (*failLimiter, *clock) {
	l := newFailLimiter(limit)
	c := &clock{time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	l.now = func() time.Time { return c.t }
	return l, c
}

// failUntilBlocked returns the number of failures it took and the block's
// length.
func failUntilBlocked(l *failLimiter) (int, time.Duration) {
	for n := 1; ; n++ {
		if b := l.fail(testIP, attempt{}); b != nil {
			return n, b.length
		}
	}
}

func TestBackoff(t *testing.T) {
	l, c := newTestLimiter(30)
	expect := func(minutes int) {
		t.Helper()
		n, d := failUntilBlocked(l)
		if want := time.Duration(minutes) * time.Minute; n != 30 || d != want {
			t.Fatalf("blocked for %v after %d failures, want %v after 30", d, n, want)
		}
		c.t = c.t.Add(d - 1)
		if !l.blocked(testIP) {
			t.Fatal("block ended early")
		}
		c.t = c.t.Add(1)
		if l.blocked(testIP) {
			t.Fatal("block didn't end")
		}
	}
	for _, m := range []int{10, 20, 40, 80, 160, 160, 160} {
		expect(m)
	}
	// Each maxBlock without a block undoes one doubling.
	c.t = c.t.Add(maxBlock - 1)
	expect(160)
	c.t = c.t.Add(maxBlock)
	expect(80)
	c.t = c.t.Add(3 * maxBlock)
	expect(20)
	c.t = c.t.Add(30 * maxBlock)
	expect(10)
}

// However guesses are paced, an IP gets few of them.
func TestGuessesPerDay(t *testing.T) {
	const limit, days = 30, 30
	// Guessing again as soon as each block ends: five blocks of growing
	// length, then one every 160 minutes.
	const firstDay, laterDay = 13 * limit, 9 * limit
	// keep is how many failures short of a block the guesser stops, and gap
	// the time between attempts. keep 0 means guessing until blocked.
	for keep := range 4 {
		for _, gap := range []time.Duration{time.Minute, 10 * time.Minute, 47 * time.Minute, 49 * time.Minute, 170 * time.Minute, 5 * time.Hour, 25 * time.Hour} {
			l, c := newTestLimiter(limit)
			start := c.t
			var perDay [days]int
			total := 0
			for ; c.t.Before(start.Add(days * failDay)); c.t = c.t.Add(gap) {
				for !l.blocked(testIP) && l.room(l.entry(scope{testIP, limit})) > keep {
					l.fail(testIP, attempt{})
					perDay[int(c.t.Sub(start)/failDay)]++
					total++
				}
			}
			name := "keep " + strconv.Itoa(keep) + " gap " + gap.String()
			if perDay[0] > firstDay {
				t.Errorf("%s: %d guesses on the first day", name, perDay[0])
			}
			for d, n := range perDay[1:] {
				if n > laterDay+limit {
					t.Errorf("%s: %d guesses on day %d", name, n, d+2)
				}
			}
			if most := firstDay + (days-1)*laterDay; total > most {
				t.Errorf("%s: %d guesses in %d days, want at most %d", name, total, days, most)
			}
		}
	}
}

// Waiting for the block length to drop doesn't allow more guesses than
// continuing through the longest blocks.
func TestWaitingOutBackoffDoesNotPay(t *testing.T) {
	const limit, days = 30, 30
	for blocks := 1; blocks <= 6; blocks++ {
		for quiet := minBlock; quiet <= 5*maxBlock; quiet += minBlock {
			l, c := newTestLimiter(limit)
			end := c.t.Add(days * failDay)
			total := 0
			for c.t.Before(end) {
				for range blocks {
					n, d := failUntilBlocked(l)
					total += n
					c.t = c.t.Add(d)
				}
				c.t = c.t.Add(quiet)
			}
			// Nine blocks a day, plus slack for the short blocks at the start
			// and a last round that runs past the end.
			if most := (days*9 + 2*6) * limit; total > most {
				t.Errorf("%d blocks, then quiet for %v: %d guesses in %d days, want at most %d", blocks, quiet, total, days, most)
			}
		}
	}
}

// A few failures every day, as from a household, never cause a block.
func TestOccasionalFailuresForgiven(t *testing.T) {
	l, c := newTestLimiter(30)
	for day := range 365 {
		for range 25 {
			if l.fail(testIP, attempt{}) != nil {
				t.Fatalf("blocked on day %d", day)
			}
		}
		c.t = c.t.Add(failDay)
	}
	l.entry(scope{"other", 30})
	if len(l.entries) != 1 {
		t.Errorf("%d entries, want the forgiven one removed", len(l.entries))
	}
}

// Failures of requests that were running when the IP was blocked don't lead to
// a longer block.
func TestBurstBlocksOnce(t *testing.T) {
	l, c := newTestLimiter(5)
	blocks := 0
	for range 100 {
		if l.fail(testIP, attempt{}) != nil {
			blocks++
		}
	}
	c.t = c.t.Add(minBlock)
	if blocks != 1 || l.blocked(testIP) {
		t.Errorf("%d blocks, blocked after the first: %v", blocks, l.blocked(testIP))
	}
	if n, d := failUntilBlocked(l); n != 5 || d != 2*minBlock {
		t.Errorf("then blocked for %v after %d failures, want %v after 5", d, n, 2*minBlock)
	}
}

func TestLimitDisabled(t *testing.T) {
	l, _ := newTestLimiter(0)
	for range 100 {
		l.fail(testIP, attempt{})
	}
	if _, ok, _ := l.reserve(testIP, attempt{}, places{}); !ok || l.blocked(testIP) {
		t.Error("limit 0 should disable the limit")
	}
}

// Moving to a new /64 for each few guesses doesn't avoid the limit.
func TestIPv6LargerNetworks(t *testing.T) {
	const limit = 30
	for _, c := range []struct {
		network, format string
		want            int
	}{
		{"2001:db8:1:100::/56", "2001:db8:1:1%02x::1", 4 * limit},
		{"2001:db8:1::/48", "2001:db8:1:%02x00::1", 16 * limit},
	} {
		for _, perAddress := range []int{1, limit - 1, limit} {
			l, clk := newTestLimiter(limit)
			total := 0
			var last *block
			for i := range 256 {
				ip := fmt.Sprintf(c.format, i)
				for range perAddress {
					got, ok, _ := l.reserve(ip, attempt{}, places{})
					if !ok {
						break
					}
					if b := l.fail(ip, attempt{}); b != nil {
						last = b
					}
					l.release(ip, got)
					total++
				}
			}
			// With one guess per /64, 256 of them are fewer than 16*limit.
			if c.want > 256*perAddress {
				continue
			}
			if total != c.want || last == nil || last.network != c.network || last.length != minBlock {
				t.Errorf("%s, %d per address: %d guesses, block %v, want %d", c.network, perAddress, total, last, c.want)
			}
			if l.blocked("2001:db8:2::1") {
				t.Error("another /48 is blocked")
			}
			clk.t = clk.t.Add(minBlock)
			if l.blocked(fmt.Sprintf(c.format, 255)) {
				t.Error("block didn't end")
			}
			if len(l.pending) != 0 {
				t.Errorf("places not released: %v", l.pending)
			}
		}
	}
}

// Concurrent guesses from many /64s are held to the larger network's limit too.
func TestIPv6PendingLargerNetwork(t *testing.T) {
	l, _ := newTestLimiter(5)
	n := 0
	for i := range 1000 {
		if _, ok, _ := l.reserve(fmt.Sprintf("2001:db8:1:%x::1", i), attempt{}, places{}); ok {
			n++
		}
	}
	// 1000 /64s are in four /56s, with 20 places each.
	if n != 4*20 {
		t.Errorf("%d pending guesses allowed, want 80", n)
	}
	if len(l.entries) != 0 {
		t.Errorf("%d entries stored for requests that haven't failed", len(l.entries))
	}
}

// Larger networks forget counted tokens sooner. That must not make a visitor's
// already counted tokens cost more in the smaller one.
func TestIPv6CountedTokens(t *testing.T) {
	const ip = "2001:db8:1:2::1"
	l, c := newTestLimiter(30)
	guesses := make([]guess, 20)
	for i := range guesses {
		guesses[i][0] = byte(i + 1)
	}
	if b := l.fail(ip, attempt{tokens: guesses}); b != nil {
		t.Fatalf("blocked: %v", b)
	}
	c.t = c.t.Add(6 * time.Hour)
	got, ok, b := l.reserve(ip, attempt{tokens: guesses}, places{})
	if want := (places{1, 20, 20}); !ok || b != nil || got != want {
		t.Errorf("reserved %v, %v, block %v, want %v", got, ok, b, want)
	}
}

// Cookies with too many tokens block their /64 without reaching Immich, but
// still count for the larger networks, so they can't fill the table.
func TestIPv6PackedCookies(t *testing.T) {
	const limit = 5
	l, _ := newTestLimiter(limit)
	guesses := make([]guess, limit+1)
	for i := range guesses {
		guesses[i][0] = byte(i + 1)
	}
	for i := range 0x10000 {
		l.reserve(fmt.Sprintf("2001:db8:1:%x::1", i), attempt{tokens: guesses}, places{})
	}
	if !l.blocked("2001:db8:1:ffff::1") {
		t.Error("the /48 isn't blocked")
	}
	if n := len(l.entries); n > 2*16*limit {
		t.Errorf("%d entries", n)
	}
}
