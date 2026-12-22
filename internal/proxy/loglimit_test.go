package proxy

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRefusedRequestLogsLimited(t *testing.T) {
	p, log := newLoggedProxy(t, newUpstream(t), nil)
	now := time.Now()
	p.refuseLogs.now = func() time.Time { return now }
	flood := func(ip string) (info, debug int) {
		before := len(log.String())
		for range maxClientLogs + 20 {
			r := get("/nope")
			r.RemoteAddr = ip + ":1"
			do(p, r)
		}
		added := log.String()[before:]
		return strings.Count(added, "level=INFO msg=blocked"), strings.Count(added, "level=DEBUG msg=blocked")
	}
	check := func(what, ip string) {
		t.Helper()
		if info, debug := flood(ip); info != maxClientLogs || debug != 20 {
			t.Errorf("%s: %d info and %d debug messages, want %d and 20", what, info, debug, maxClientLogs)
		}
	}
	check("first client", "203.0.113.7")
	if n := strings.Count(log.String(), "log limit reached"); n != 1 {
		t.Errorf("%d notes about the limit, want 1", n)
	}
	check("another client", "203.0.113.8")
	now = now.Add(logWindow)
	check("next window", "203.0.113.7")
}

func TestLogLimitTotal(t *testing.T) {
	l := newLogLimiter()
	n := 0
	for i := range maxTotalLogs + 100 {
		if ok, _ := l.allow(fmt.Sprintf("10.0.%d.%d", i/256, i%256)); ok {
			n++
		}
	}
	if n != maxTotalLogs || len(l.clients) != maxTotalLogs {
		t.Errorf("%d messages allowed, %d clients kept, want %d", n, len(l.clients), maxTotalLogs)
	}
}

func TestLogModeNotLimited(t *testing.T) {
	p, log := newLoggedProxy(t, newUpstream(t), func(c *Config) { c.LogOnly = true })
	const n = maxClientLogs + 20
	for range n {
		do(p, get("/nope"))
	}
	if got := strings.Count(log.String(), `level=WARN msg="would block"`); got != n {
		t.Errorf("%d messages, want %d", got, n)
	}
}

// No part of a request may make its log messages long.
func TestLogMessagesShort(t *testing.T) {
	long := strings.Repeat("A", 50_000)
	cookies := get("/nope")
	cookies.Header.Set("Cookie", strings.Repeat("\x80;", 25_000))
	method := get("/nope")
	method.Method = long
	for name, r := range map[string]*http.Request{
		"path":         get("/" + long),
		"query":        get("/nope?a=" + long),
		"bad query":    get("/" + long + "?%zz"),
		"repeated":     get("/api/server/config?" + long + "=1&" + long + "=2"),
		"content type": post("/api/shared-links/login?key="+testKey, long, "{}"),
		"cookies":      cookies,
		"method":       method,
	} {
		p, log := newLoggedProxy(t, newUpstream(t), nil)
		do(p, r)
		if n := len(log.String()); n == 0 || n > 4000 {
			t.Errorf("%s: logged %d bytes", name, n)
		}
	}
}
