// Limit on log messages that any client can cause. Requests the proxy refuses
// by itself don't count as failures (see Proxy.fail), so a client can send
// them forever, and without a limit their log messages could fill the disk.
// Messages over the limit are logged at debug level instead of being dropped.

package proxy

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

const (
	logWindow = time.Minute
	// Messages per client (an IP, or an IPv6 /64) in each window. An IPv6 /56
	// and /48 get more (see v6Scopes), but still only part of the total, so one
	// client can't hide the messages about all others.
	maxClientLogs = 30
	// Messages of one kind from all clients in each window. It also bounds the
	// memory used.
	maxTotalLogs = 3000

	// Limits on what clients can put in one message.
	maxLogURL    = 512
	maxLogReason = 256
	maxLogMethod = 20
	maxLogItems  = 10
)

// logLimiter counts messages in fixed windows. It is safe for concurrent use.
type logLimiter struct {
	now func() time.Time

	mu      sync.Mutex
	start   time.Time
	clients map[string]int // by network
	total   int
}

func newLogLimiter() *logLimiter {
	return &logLimiter{now: time.Now, clients: map[string]int{}}
}

// allow counts a message caused by ip and reports whether it is within the
// limits. last is true for the final one before a limit is reached.
func (l *logLimiter) allow(ip string) (ok, last bool) {
	scopes := scopesOf(ip, maxClientLogs)
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := l.now(); now.Sub(l.start) >= logWindow {
		l.start, l.total = now, 0
		clear(l.clients)
	}
	if l.total >= maxTotalLogs {
		return false, false
	}
	for _, s := range scopes {
		if l.clients[s.key] >= s.limit {
			return false, false
		}
	}
	l.total++
	last = l.total == maxTotalLogs
	for _, s := range scopes {
		l.clients[s.key]++
		last = last || l.clients[s.key] == s.limit
	}
	return true, last
}

// logLimited logs a message caused by a client's request, at debug level if
// there have been too many. Log-only mode has no limit, because it is used to
// find every request that would be blocked.
func (p *Proxy) logLimited(l *logLimiter, level slog.Level, msg, ip string, attrs ...any) {
	if !p.cfg.LogOnly {
		ok, last := l.allow(ip)
		switch {
		case !ok:
			level = slog.LevelDebug
		case last:
			attrs = append(attrs, "note", "log limit reached, similar messages are hidden for up to "+logWindow.String())
		}
	}
	p.log.Log(context.Background(), level, msg, attrs...)
}
