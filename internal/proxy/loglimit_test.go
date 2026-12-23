package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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

// Responses that break off, which ReverseProxy would log without a limit.
func TestCutOffResponseLogsLimited(t *testing.T) {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		w.Header().Set("Content-Length", "20000")
		_, _ = w.Write(make([]byte, 10000)) // enough that some is passed on
	}
	p, buf := newLoggedProxy(t, up, nil)
	srv := httptest.NewServer(p)
	defer srv.Close()
	const n = 2 * maxClientLogs
	for range n {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/_app/x.js", nil)
		req.Header.Set("X-Forwarded-For", testIP) // as from a front end, or there is a warning
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(resp.Body); err == nil {
			t.Fatal("the client got a complete response")
		}
		resp.Body.Close()
	}
	shown, all := 0, 0
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.Contains(line, "response cut off") {
			all++
		}
		if line != "" && !strings.Contains(line, "level=DEBUG") {
			shown++
		}
	}
	if shown != maxClientLogs || all != n {
		t.Errorf("%d messages shown of %d, want %d of %d", shown, all, maxClientLogs, n)
	}
}

// One client with many IPv6 networks can't hide the messages about others, and
// refused requests don't hide API changes or errors.
func TestLogLimitPerNetwork(t *testing.T) {
	up := newUpstream(t)
	p, log := newLoggedProxy(t, up, nil)
	flood := func(target string) {
		for i := range 200 { // a /56 has 256 /64s
			for range maxClientLogs {
				r := get(target)
				r.RemoteAddr = fmt.Sprintf("[2001:db8:0:%x::1]:1", i)
				do(p, r)
			}
		}
	}
	unknown := "/api/timeline/buckets?new=1&albumId=" + testAlbum + "&key=" + testKey
	flood("/nope")
	flood(unknown)
	for what, msg := range map[string]string{"/nope": "level=INFO msg=blocked", unknown: `level=WARN msg="possible Immich API change`} {
		if n, want := strings.Count(log.String(), msg), 4*maxClientLogs; n != want {
			t.Errorf("%s: %d messages from one /56, want %d", what, n, want)
		}
	}
	up.Close()
	before := len(log.String())
	for _, target := range []string{"/nope", unknown, "/favicon.ico"} {
		do(p, get(target))
	}
	for _, msg := range []string{"level=INFO msg=blocked", `level=WARN msg="possible Immich API change`, `level=ERROR msg="upstream error"`} {
		if !strings.Contains(log.String()[before:], msg) {
			t.Errorf("no %q for another client", msg)
		}
	}
}

func TestFrontEndWarning(t *testing.T) {
	const msg = "can't tell visitors apart"
	for _, c := range []struct {
		remote, xff string
		want        int
	}{
		{"172.18.0.5:1", "203.0.113.9", 1},    // the front end isn't trusted
		{"127.0.0.1:1", "", 1},                // it sends no address
		{"127.0.0.1:1", "unknown", 1},         // or no usable one
		{"127.0.0.1:1", "203.0.113.9:444", 0}, // with a port
		{"127.0.0.1:1", "127.0.0.1", 0},       // a local client
		{"203.0.113.9:1", "", 0},              // no front end
	} {
		p, log := newLoggedProxy(t, newUpstream(t), nil)
		for range 3 {
			r := get("/favicon.ico")
			r.RemoteAddr = c.remote
			if c.xff != "" {
				r.Header.Set("X-Forwarded-For", c.xff)
			}
			do(p, r)
		}
		if n := strings.Count(log.String(), msg); n != c.want {
			t.Errorf("%s, X-Forwarded-For %q: %d warnings, want %d", c.remote, c.xff, n, c.want)
		}
	}
}
