// Per-IP failure limit with exponential backoff. Failed requests (denied share
// checks, upstream auth errors on API routes, and Immich's 404s for share
// pages) are counted per client IP. An IP that reaches the limit is blocked,
// for 10 minutes the first time and twice as long each further time, up to 160
// minutes. This slows down guessing of share keys, slugs, IDs and share passwords.
//
// Failures are forgiven steadily, at the limit per day, rather than all at
// once when some window ends. Otherwise guesses paced to stay just under the
// limit would never cause a block. Each 160 minutes without a block undo one
// doubling. That time is the longest block, not the latest one, because
// otherwise waiting for the block length to drop again after each short block
// would allow many more guesses than continuing through the long ones.
//
// A share cookie can hold many tokens, and Immich tests them all, so each
// token in a denied cookie counts as a failure. It counts only once until the
// IP is blocked or all its failures are forgiven, so a visitor who has unlocked
// other shares isn't charged for them on every request. A denied request
// always counts at least once.
//
// IPv6 clients are counted per /64, the smallest block an ISP normally
// assigns, so rotating addresses within it doesn't reset the count.
//
// A failure is only known once Immich has answered, so requests that test a
// guess reserve places in the limit first. Otherwise a burst of concurrent
// guesses would all be forwarded before the first failure is counted.

package proxy

import (
	"net"
	"sync"
	"time"
)

const (
	failDay   = 24 * time.Hour
	minBlock  = 10 * time.Minute
	maxBlock  = minBlock << 4    // four doublings
	failSweep = 10 * time.Minute // how often forgiven entries are removed
	// maxFailEntries bounds memory when failures come from very many IPs.
	maxFailEntries = 100_000
)

// guess is the hash of a share token.
type guess [32]byte

// failLimiter implements the limit. It is safe for concurrent use.
type failLimiter struct {
	limit int
	now   func() time.Time

	mu        sync.Mutex
	entries   map[string]*failEntry
	pending   map[string]int // reserved, outcome not known yet
	lastSweep time.Time
}

type failEntry struct {
	// clearAt is when all failures will have been forgiven. Each failure
	// moves it forward by failLimiter.perFailure.
	clearAt time.Time
	counted map[guess]bool // tokens already counted
	// blockedUntil is the end of the latest block, and nextBlock the length
	// of the next one, before allowing for the time since then.
	blockedUntil time.Time
	nextBlock    time.Duration
}

func newFailLimiter(limit int) *failLimiter {
	return &failLimiter{limit: limit, now: time.Now,
		entries: map[string]*failEntry{}, pending: map[string]int{}}
}

func (l *failLimiter) enabled() bool { return l.limit > 0 }

// perFailure is the time it takes for one failure to be forgiven.
func (l *failLimiter) perFailure() time.Duration { return failDay / time.Duration(l.limit) }

// limitKey returns the counting key for a client IP: the address itself
// for IPv4, its /64 prefix for IPv6.
func limitKey(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() != nil {
		return ip
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func (l *failLimiter) blocked(ip string) bool {
	if !l.enabled() {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[limitKey(ip)]
	return e != nil && e.blocked(l.now())
}

func (e *failEntry) blocked(now time.Time) bool { return now.Before(e.blockedUntil) }

// blockLength returns how long a block starting now lasts: nextBlock, halved
// for each maxBlock since the last block ended.
func (e *failEntry) blockLength(now time.Time) time.Duration {
	d := e.nextBlock
	for t := now.Sub(e.blockedUntil); t >= maxBlock && d > minBlock; t -= maxBlock {
		d /= 2
	}
	return max(d, minBlock)
}

// block blocks the IP and clears its failures.
func (e *failEntry) block(now time.Time) time.Duration {
	d := e.blockLength(now)
	e.nextBlock = min(2*d, maxBlock)
	e.blockedUntil = now.Add(d)
	e.clearAt, e.counted = now, nil
	return d
}

// expired reports whether e no longer has any effect.
func (e *failEntry) expired(now time.Time) bool {
	return !e.blocked(now) && !now.Before(e.clearAt) && e.blockLength(now) == minBlock
}

// entry returns the state for a limitKey, creating it if needed. It must be
// called with l.mu held.
func (l *failLimiter) entry(key string) *failEntry {
	now := l.now()
	if now.Sub(l.lastSweep) >= failSweep {
		for k, e := range l.entries {
			if e.expired(now) {
				delete(l.entries, k)
			}
		}
		l.lastSweep = now
	}
	e := l.entries[key]
	if e == nil {
		if len(l.entries) >= maxFailEntries {
			for k := range l.entries { // any one
				delete(l.entries, k)
				break
			}
		}
		e = &failEntry{clearAt: now}
		l.entries[key] = e
	}
	if !now.Before(e.clearAt) {
		e.clearAt, e.counted = now, nil
	}
	return e
}

// room returns how many more failures lead to a block. It is at least 1 for an
// entry that isn't blocked.
func (l *failLimiter) room(e *failEntry) int {
	// A partly forgiven failure still counts as one.
	per := l.perFailure()
	used := (e.clearAt.Sub(l.now()) + per - 1) / per
	return l.limit - int(used)
}

// cost returns how many failures a denied request with these guesses adds.
func (e *failEntry) cost(guesses []guess) int {
	n := 0
	for _, g := range guesses {
		if !e.counted[g] {
			n++
		}
	}
	return max(n, 1)
}

// reserve takes places for a request that may fail, one for each failure it
// would add. held is the number it already has, and the returned number is
// what it has afterwards, which the caller must release after any failure has
// been counted. ok is false if the request must not be forwarded.
//
// If the request has more guesses than the IP has failures left, even with
// nothing pending, the IP is blocked, and the block's length is returned.
// Otherwise a visitor with that many shares unlocked would be refused until
// enough failures are forgiven, which can take longer than a block.
func (l *failLimiter) reserve(ip string, guesses []guess, held int) (places int, ok bool, block time.Duration) {
	if !l.enabled() {
		return held, true, 0
	}
	key := limitKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	e, now := l.entry(key), l.now()
	if e.blocked(now) {
		return held, false, 0
	}
	n, room := e.cost(guesses), l.room(e)
	if n > room {
		return held, false, e.block(now)
	}
	if n <= held {
		return held, true, 0
	}
	if l.pending[key]-held+n > room {
		return held, false, 0
	}
	l.pending[key] += n - held
	return n, true, 0
}

func (l *failLimiter) release(ip string, places int) {
	key := limitKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pending[key] -= places; l.pending[key] <= 0 {
		delete(l.pending, key)
	}
}

// fail counts a failed request that tested guesses. If that blocks the IP, it
// returns the block's length, and otherwise 0. Requests that were already
// running when the IP was blocked don't count, or one burst of failures could
// cause several blocks.
func (l *failLimiter) fail(ip string, guesses []guess) time.Duration {
	if !l.enabled() {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e, now := l.entry(limitKey(ip)), l.now()
	if e.blocked(now) {
		return 0
	}
	n := e.cost(guesses)
	if n >= l.room(e) {
		return e.block(now)
	}
	e.clearAt = e.clearAt.Add(time.Duration(n) * l.perFailure())
	if e.counted == nil {
		e.counted = map[guess]bool{}
	}
	for _, g := range guesses {
		e.counted[g] = true
	}
	return 0
}
