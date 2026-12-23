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
// counts at least once, unless it repeats a denied key and cookie, which tests
// nothing new. Otherwise a gallery left open would block its visitor when the
// share expires. Requests that test something else, such as a password or an
// asset ID, always count.
//
// IPv6 clients are counted per /64, the smallest block an ISP normally
// assigns, so rotating addresses within it doesn't reset the count. Many ISPs
// and tunnel brokers assign a /56 or /48, which holds up to 65,536 of those, so
// failures also count for these larger blocks, with higher limits. They are
// higher because a /48 can also hold many unrelated customers, each with a /64,
// as in mobile networks. A request is refused if any of its networks is blocked.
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

// v6Scopes are the prefix lengths counted for an IPv6 client, and how many
// times the limit each one gets.
var v6Scopes = [...]struct{ bits, factor int }{{64, 1}, {56, 4}, {48, 16}}

// A scope is a network whose failures are counted together.
type scope struct {
	key   string
	limit int
}

// places are the places a request holds in the limit of each of its scopes.
type places [len(v6Scopes)]int

// A block is reported when a network is blocked.
type block struct {
	network string
	length  time.Duration
}

// guess is a hash that identifies something a request tests.
type guess [32]byte

// attempt is what a request tests. The zero value always counts once.
type attempt struct {
	id     guess   // the share key or slug with the cookie, zero if it tests something else
	tokens []guess // in the cookie
}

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
	limit int
	// clearAt is when all failures will have been forgiven. Each failure
	// moves it forward by perFailure.
	clearAt time.Time
	counted map[guess]bool // attempts and tokens already counted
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
func (e *failEntry) perFailure() time.Duration { return max(failDay/time.Duration(e.limit), 1) }

// limitKey returns the counting key for a client IP: the address itself
// for IPv4, its /64 prefix for IPv6.
func limitKey(ip string) string {
	if v6 := parseIPv6(ip); v6 != nil {
		return v6Prefix(v6, v6Scopes[0].bits)
	}
	return ip
}

// parseIPv6 returns nil if ip isn't an IPv6 address.
func parseIPv6(ip string) net.IP {
	parsed := net.ParseIP(ip)
	if parsed.To4() != nil {
		return nil
	}
	return parsed
}

func v6Prefix(ip net.IP, bits int) string {
	return (&net.IPNet{IP: ip.Mask(net.CIDRMask(bits, 128)), Mask: net.CIDRMask(bits, 128)}).String()
}

// scopes returns the networks that ip's failures count for, smallest first.
func (l *failLimiter) scopes(ip string) []scope {
	v6 := parseIPv6(ip)
	if v6 == nil {
		return []scope{{ip, l.limit}}
	}
	var out []scope
	for _, s := range v6Scopes {
		out = append(out, scope{v6Prefix(v6, s.bits), s.factor * l.limit})
	}
	return out
}

func (l *failLimiter) blocked(ip string) bool {
	if !l.enabled() {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.scopes(ip) {
		if e := l.entries[s.key]; e != nil && e.blocked(l.now()) {
			return true
		}
	}
	return false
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

// peek returns the state for a scope. If there is none, it returns a new one
// without storing it. It must be called with l.mu held.
func (l *failLimiter) peek(s scope) *failEntry {
	now := l.now()
	e := l.entries[s.key]
	if e == nil {
		return &failEntry{limit: s.limit, clearAt: now}
	}
	if !now.Before(e.clearAt) {
		e.clearAt, e.counted = now, nil
	}
	return e
}

// entry is like peek, but stores a new state. It is only for failures.
// Otherwise requests that never fail could push out the entries of blocked
// networks (see maxFailEntries).
func (l *failLimiter) entry(s scope) *failEntry {
	now := l.now()
	if now.Sub(l.lastSweep) >= failSweep {
		for k, e := range l.entries {
			if e.expired(now) {
				delete(l.entries, k)
			}
		}
		l.lastSweep = now
	}
	e := l.peek(s)
	if l.entries[s.key] == nil {
		if len(l.entries) >= maxFailEntries {
			for k := range l.entries { // any one
				delete(l.entries, k)
				break
			}
		}
		l.entries[s.key] = e
	}
	return e
}

// room returns how many more failures lead to a block. It is at least 1 for an
// entry that isn't blocked.
func (l *failLimiter) room(e *failEntry) int {
	// A partly forgiven failure still counts as one.
	per := e.perFailure()
	used := (e.clearAt.Sub(l.now()) + per - 1) / per
	return e.limit - int(used)
}

// cost returns how many failures a adds if it is denied.
func (e *failEntry) cost(a attempt) int {
	n := 0
	for _, g := range a.tokens {
		if !e.counted[g] {
			n++
		}
	}
	if n == 0 && e.counted[a.id] { // the zero id is never stored
		return 0
	}
	return max(n, 1)
}

// reserve takes places for a request that may fail, one for each failure it
// would add. held are those it already has, and the returned places are
// what it has afterwards, which the caller must release after any failure has
// been counted. ok is false if the request must not be forwarded. The number
// can differ between scopes, because larger ones forgive failures, and so
// forget counted tokens, sooner.
//
// If the request has more tokens than the IP has failures left, even with
// nothing pending, the IP is blocked, and the block is returned.
// Otherwise a visitor with that many shares unlocked would be refused until
// enough failures are forgiven, which can take longer than a block.
func (l *failLimiter) reserve(ip string, a attempt, held places) (got places, ok bool, blocked *block) {
	if !l.enabled() {
		return held, true, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	scopes, now := l.scopes(ip), l.now()
	for _, s := range scopes {
		if l.peek(s).blocked(now) {
			return held, false, nil
		}
	}
	want, crowded := held, false
	for i, s := range scopes {
		e := l.peek(s)
		n, room := e.cost(a), l.room(e)
		if n > room {
			blocked = &block{s.key, l.entry(s).block(now)}
			// Counts for the larger networks, or one client could fill the
			// table with blocked /64s (see maxFailEntries).
			if b := l.count(scopes[i+1:], attempt{}); b != nil {
				blocked = b
			}
			return held, false, blocked
		}
		if n > held[i] {
			want[i] = n
			crowded = crowded || l.pending[s.key]-held[i]+n > room
		}
	}
	if crowded {
		return held, false, nil
	}
	for i, s := range scopes {
		l.pending[s.key] += want[i] - held[i]
	}
	return want, true, nil
}

// overHalf reports whether failures, with those that pending requests may add,
// exceed half the limit in any of ip's networks.
func (l *failLimiter) overHalf(ip string) bool {
	if !l.enabled() {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.scopes(ip) {
		if used := s.limit - l.room(l.peek(s)); used+l.pending[s.key] > s.limit/2 {
			return true
		}
	}
	return false
}

func (l *failLimiter) release(ip string, held places) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, s := range l.scopes(ip) {
		if l.pending[s.key] -= held[i]; l.pending[s.key] <= 0 {
			delete(l.pending, s.key)
		}
	}
}

// fail counts a denied request that tested a. If that blocks a network,
// it returns the block, the largest one if there are several, and otherwise
// nil. Requests that were already running when a network was blocked don't
// count for it, or one burst of failures could cause several blocks.
func (l *failLimiter) fail(ip string, a attempt) *block {
	if !l.enabled() {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count(l.scopes(ip), a)
}

// count adds a failure to each scope, as described at fail. It must be called
// with l.mu held.
func (l *failLimiter) count(scopes []scope, a attempt) *block {
	var blocked *block
	now := l.now()
	for _, s := range scopes {
		e := l.entry(s)
		if e.blocked(now) {
			continue
		}
		n := e.cost(a)
		if n == 0 {
			continue
		}
		if n >= l.room(e) {
			blocked = &block{s.key, e.block(now)}
			continue
		}
		e.clearAt = e.clearAt.Add(time.Duration(n) * e.perFailure())
		if e.counted == nil {
			e.counted = map[guess]bool{}
		}
		for _, g := range a.tokens {
			e.counted[g] = true
		}
		if a.id != (guess{}) {
			e.counted[a.id] = true
		}
	}
	return blocked
}
