// Tests of what an attack does to the attacker and to other visitors.

package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newAttackedProxy returns a proxy with bothShares and three attempts at each
// gate. every is the time in which one comes back.
func newAttackedProxy(t *testing.T, every time.Duration) (*Proxy, *upstream, *syncBuffer) {
	up := newShareUpstream(t, bothShares)
	p, log := newLoggedProxy(t, up, func(c *Config) { c.AllowSlugs = true })
	quick := pace{attempts: 3, every: every}
	p.passwords.pace, p.slugs.pace = quick, quick
	return p, up, log
}

func from(ip string, r *http.Request) *http.Request {
	r.RemoteAddr = ip + ":1"
	return r
}

// exhaust uses up the attempts with wrong guesses, each from another address.
func exhaust(t *testing.T, p *Proxy, guess func(i int) *http.Request, want int) {
	t.Helper()
	for i := range p.slugs.pace.attempts {
		if w := do(p, from(fmt.Sprintf("198.51.100.%d", i), guess(i))); w.Code != want {
			t.Fatalf("guess %d: got %d, want %d", i, w.Code, want)
		}
	}
}

func wrongLogin(query string) func(int) *http.Request {
	return func(i int) *http.Request { return loginRequest(query, fmt.Sprint("guess", i)) }
}

func wrongSlug(i int) *http.Request { return get(fmt.Sprint("/s/guess", i)) }

// mustRefuse checks that r gives up waiting for a turn.
func mustRefuse(t *testing.T, p *Proxy, what string, r *http.Request) {
	t.Helper()
	p.wait = 20 * time.Millisecond
	defer func() { p.wait = maxWait }()
	if w := do(p, r); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Errorf("%s: got %d, Retry-After %q, want 429", what, w.Code, w.Header().Get("Retry-After"))
	}
}

// Wrong passwords from many addresses slow down that share's logins, for all
// addresses, and nothing else.
func TestPasswordAttack(t *testing.T) {
	p, up, log := newAttackedProxy(t, time.Hour)
	unlocked := map[string]string{}
	if w := browse(p, unlocked, loginRequest("key="+testKey, "hunter2")); w.Code != http.StatusCreated {
		t.Fatalf("login: got %d", w.Code)
	}
	exhaust(t, p, wrongLogin("key="+testKey), 401)
	before := up.countPath("/api/shared-links/login")
	mustRefuse(t, p, "wrong password", loginRequest("key="+testKey, "guess"))
	mustRefuse(t, p, "right password", loginRequest("key="+testKey, "hunter2"))
	if n := up.countPath("/api/shared-links/login") - before; n != 0 {
		t.Errorf("%d guesses reached Immich after the attempts were used up", n)
	}

	// All from an address the attacker used, too.
	for _, ip := range []string{testIP, "198.51.100.0"} {
		if w := do(p, from(ip, loginRequest("key="+otherKey, "swordfish"))); w.Code != http.StatusCreated {
			t.Errorf("login to another share: got %d", w.Code)
		}
		for _, target := range []string{"/api/shared-links/me?key=" + testKey, "/api/assets/" + testAsset + "?key=" + testKey} {
			if w := browse(p, unlocked, from(ip, get(target))); w.Code != 200 {
				t.Errorf("visitor who is logged in, %s: got %d", target, w.Code)
			}
		}
		for _, target := range []string{"/share/" + testKey, "/share/" + publicKey, "/s/trip", "/api/assets/" + testAsset + "?key=" + publicKey} {
			if w := do(p, from(ip, get(target))); w.Code != 200 {
				t.Errorf("%s: got %d", target, w.Code)
			}
		}
	}

	if n := strings.Count(log.String(), "too many wrong share passwords"); n != 1 {
		t.Errorf("%d warnings, want 1", n)
	}
	for _, secret := range []string{testKey, "hunter2", "guess0"} {
		if strings.Contains(log.String(), secret) {
			t.Errorf("%q logged", secret)
		}
	}
}

// Another spelling of the key must not be another set of guesses.
func TestKeySpellingsShareGate(t *testing.T) {
	p, _, _ := newAttackedProxy(t, time.Hour)
	exhaust(t, p, wrongLogin("key="+testKey), 401)
	last := strings.IndexByte(base64URLChars, testKey[len(testKey)-1])
	other := testKey[:len(testKey)-1] + base64URLChars[last+1:last+2]
	mustRefuse(t, p, "key with other unused bits", loginRequest("key="+other, "hunter2"))
}

// In an attack a visitor waits for their turn, then gets in.
func TestLoginDuringAttack(t *testing.T) {
	p, up, _ := newAttackedProxy(t, 100*time.Millisecond)
	exhaust(t, p, wrongLogin("key="+testKey), 401)
	stop, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := range 40 { // from one address
		wg.Add(1)
		go func() {
			defer wg.Done()
			for stop.Err() == nil {
				do(p, from("198.51.100.1", wrongLogin("key="+testKey)(i)).WithContext(stop))
			}
		}()
	}
	g := p.passwords.get(share{"key", testKey})
	waitFor(t, "the attack", func() bool { return g.numWaiting() > 30 })
	before, start := up.countPath("/api/shared-links/login"), time.Now()
	w := do(p, loginRequest("key="+testKey, "hunter2"))
	d, n := time.Since(start), up.countPath("/api/shared-links/login")-before
	cancel()
	wg.Wait()
	if w.Code != http.StatusCreated {
		t.Errorf("got %d", w.Code)
	}
	// One guess may have been running, and the attacker's next is first in line.
	if n > 4 {
		t.Errorf("waited %v, for %d turns of the attacker", d, n)
	}
}

// Guesses sent at once, before Immich has answered any.
func TestBurst(t *testing.T) {
	for name, c := range map[string]struct {
		path  string
		guess func(i int) *http.Request
	}{
		"login":    {"/api/shared-links/login", wrongLogin("key=" + testKey)},
		"slug":     {"/s/", wrongSlug},
		"slug API": {"/s/", func(i int) *http.Request { return get(fmt.Sprint("/api/shared-links/me?slug=guess", i)) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, up, _ := newAttackedProxy(t, time.Hour)
			do(p, get("/share/"+testKey)) // so that the logins get straight to their gate
			var guesses atomic.Int32
			release := make(chan struct{})
			respond := up.respond
			up.respond = func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, c.path) {
					guesses.Add(1)
					<-release
				}
				respond(w, r)
			}
			p.wait = 500 * time.Millisecond
			var wg sync.WaitGroup
			for i := range 50 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					do(p, c.guess(i))
				}()
			}
			free := int32(p.slugs.pace.attempts)
			waitFor(t, "the first guesses", func() bool { return guesses.Load() == free })
			time.Sleep(50 * time.Millisecond)
			if n := guesses.Load(); n != free {
				t.Errorf("%d guesses at once, want %d", n, free)
			}
			close(release)
			wg.Wait()
			// The page of a slug that is known to be wrong is still fetched, so
			// count slugs, not requests.
			seen := map[string]bool{}
			up.mu.Lock()
			for _, r := range up.reqs {
				if strings.HasPrefix(r.path, c.path) {
					seen[r.path+r.body] = true
				}
			}
			up.mu.Unlock()
			if len(seen) != int(free) {
				t.Errorf("%d guesses reached Immich, want %d", len(seen), free)
			}
		})
	}
}

// Many guests with the right password don't slow each other down.
func TestManyRightLogins(t *testing.T) {
	p, _, _ := newAttackedProxy(t, time.Hour)
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w := do(p, from(fmt.Sprintf("192.0.2.%d", i/10), loginRequest("key="+testKey, "hunter2"))); w.Code != http.StatusCreated {
				t.Errorf("got %d", w.Code)
			}
		}()
	}
	wg.Wait()
}

// Only Immich's refusal is a wrong guess, not a failure or a visitor who leaves.
func TestFailedLoginsDontCount(t *testing.T) {
	p, up, _ := newAttackedProxy(t, time.Hour)
	do(p, get("/share/"+testKey))
	respond := up.respond
	var recovered atomic.Bool
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		if recovered.Load() {
			respond(w, r)
			return
		}
		if r.Header.Get("Accept") == "hang" {
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}
	for range 2 * p.slugs.pace.attempts {
		do(p, loginRequest("key="+testKey, "hunter2"))
		r := loginRequest("key="+testKey, "hunter2")
		r.Header.Set("Accept", "hang")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		do(p, r.WithContext(ctx))
		cancel()
	}
	recovered.Store(true)
	if w := do(p, loginRequest("key="+testKey, "hunter2")); w.Code != http.StatusCreated {
		t.Errorf("got %d", w.Code)
	}
}

// Logins that Immich never answers don't keep their turns.
func TestUnansweredLogins(t *testing.T) {
	p, up, _ := newAttackedProxy(t, time.Hour)
	p.timeouts.answer = 200 * time.Millisecond
	do(p, get("/share/"+testKey))
	respond := up.respond
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") == "hang" {
			<-r.Context().Done()
			return
		}
		respond(w, r)
	}
	var wg sync.WaitGroup
	for range p.slugs.pace.attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := loginRequest("key="+testKey, "x")
			r.Header.Set("Accept", "hang")
			if w := do(p, r); w.Code != http.StatusBadGateway {
				t.Errorf("unanswered login: got %d, want 502", w.Code)
			}
		}()
	}
	g := p.passwords.get(share{"key", testKey})
	waitFor(t, "all to have a turn", func() bool { return g.used() == p.slugs.pace.attempts })
	if w := do(p, loginRequest("key="+testKey, "hunter2")); w.Code != http.StatusCreated {
		t.Errorf("login: got %d", w.Code)
	}
	wg.Wait()
}

// The limit is only for the start of the answer. For a share of many single
// photos it is long, and a slow client may need more time to receive it.
func TestSlowLoginAnswer(t *testing.T) {
	const limit = 200 * time.Millisecond
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", typeJSON)
		if r.Method != http.MethodPost {
			return
		}
		_, _ = io.WriteString(w, `{"assets":[`)
		_ = http.NewResponseController(w).Flush()
		time.Sleep(3 * limit)
		_, _ = io.WriteString(w, `1]}`)
	}
	p := newTestProxy(t, up, nil)
	p.timeouts.answer = limit
	w := do(p, loginRequest("key="+testKey, "x"))
	if w.Code != http.StatusOK || w.Body.String() != `{"assets":[1]}` {
		t.Errorf("got %d %q", w.Code, w.Body)
	}
}

func TestSlugAttack(t *testing.T) {
	for name, guess := range map[string]func(int) *http.Request{
		"page": wrongSlug,
		"API":  func(i int) *http.Request { return get(fmt.Sprintf("/api/albums/%s?slug=guess%d", testAlbum, i)) },
		"login": func(i int) *http.Request {
			return loginRequest(fmt.Sprint("slug=guess", i), "x")
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, up, log := newAttackedProxy(t, time.Hour)
			known := map[string]string{}
			browse(p, known, get("/s/trip"))
			exhaust(t, p, guess, map[bool]int{true: 404, false: 401}[name == "page"])

			// A slug that exists must take as long as one that doesn't, although
			// the first visit has put it into the cache.
			mustRefuse(t, p, "unknown slug", get("/s/another"))
			mustRefuse(t, p, "slug that exists", get("/s/trip"))
			mustRefuse(t, p, "slug that exists, API", get("/api/shared-links/me?slug=trip"))
			if n := up.countPath("/s/another"); n != 0 {
				t.Error("guess reached Immich after the attempts were used up")
			}
			for _, target := range []string{"/s/trip", "/api/shared-links/me?slug=trip", "/api/assets/" + testAsset + "?slug=trip"} {
				if w := browse(p, known, get(target)); w.Code != 200 {
					t.Errorf("visitor who knows the slug, %s: got %d", target, w.Code)
				}
			}
			if w := do(p, get("/share/"+publicKey)); w.Code != 200 {
				t.Errorf("share with a key: got %d", w.Code)
			}
			if n := strings.Count(log.String(), "too many unknown slugs"); n != 1 {
				t.Errorf("%d warnings, want 1", n)
			}
		})
	}
}

// A slug that is denied again doesn't count again, as when a gallery stays open
// after its share has expired.
func TestRepeatedSlugCountsOnce(t *testing.T) {
	p, _, _ := newAttackedProxy(t, time.Hour)
	for range 10 {
		do(p, get("/s/expired"))
		do(p, get("/api/assets/"+testAsset+"?slug=expired"))
	}
	if n := p.slugs.used(); n != 1 {
		t.Errorf("counted %d times, want 1", n)
	}
	// Nor does one that the visitor had opened before it expired.
	p.shares.now = func() time.Time { return time.Now().Add(time.Hour) }
	r := get("/s/expired")
	r.AddCookie(p.cookies.slugCookie("expired", false))
	do(p, r)
	if n := p.slugs.used(); n != 1 {
		t.Errorf("counted %d times after a visit with a cookie, want 1", n)
	}
}

// Nor does it after its answer has left the cache, for a while. Otherwise people
// opening a few expired links would use up the attempts.
func TestExpiredLinksDontUseUpAttempts(t *testing.T) {
	p, up, _ := newAttackedProxy(t, time.Hour)
	p.shares.ttl = 0 // ask Immich each time
	c := &clock{time.Now()}
	p.wrongSlugs.now = func() time.Time { return c.t }
	visit := func() {
		for i := range 10 {
			for _, slug := range []string{"expired1", "expired2"} {
				if w := do(p, from(fmt.Sprintf("198.51.100.%d", i), get("/s/"+slug))); w.Code != http.StatusNotFound {
					t.Fatalf("%s: got %d", slug, w.Code)
				}
			}
		}
	}
	visit()
	if n := p.slugs.used(); n != 2 {
		t.Errorf("two slugs counted %d times", n)
	}
	if n := up.countPath("/s/expired1"); n < 20 { // the check and the page
		t.Errorf("Immich asked only %d times, so a new link wouldn't work at once", n)
	}
	c.advance(slugCountsFor)
	do(p, get("/s/expired1"))
	if n := p.slugs.used(); n != 3 {
		t.Errorf("counted %d times after the period, want 3", n)
	}
}

// Log-only mode has no limit on guesses, so it must not remember them.
func TestLogModeForgetsSlugs(t *testing.T) {
	p, _, _ := newAttackedProxy(t, time.Hour)
	p.cfg.LogOnly = true
	do(p, wrongSlug(1))
	if n := len(p.wrongSlugs.values); n != 0 {
		t.Errorf("remembered %d slugs", n)
	}
}

// Nor do several requests for it at once, which share one answer.
func TestSameSlugAtOnceCountsOnce(t *testing.T) {
	p, up, _ := newAttackedProxy(t, time.Hour)
	release := make(chan struct{})
	respond := up.respond
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		<-release
		respond(w, r)
	}
	var wg sync.WaitGroup
	for range p.slugs.pace.attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			do(p, get("/api/assets/"+testAsset+"?slug=expired"))
		}()
	}
	waitFor(t, "all to have a turn", func() bool {
		return p.slugs.used() == p.slugs.pace.attempts
	})
	close(release)
	wg.Wait()
	if n := p.slugs.used(); n != 1 {
		t.Errorf("counted %d times, want 1", n)
	}
}

// Keys and IDs can't be guessed, so nothing happens to those who send wrong
// ones, and made-up shares leave nothing behind.
func TestWrongKeysAndIDs(t *testing.T) {
	p, up, _ := newAttackedProxy(t, time.Hour)
	respond := up.respond
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/albums/") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		respond(w, r)
	}
	for i := range 100 {
		key := fmt.Sprintf("bad-key-bad-key-%d", i)
		for _, r := range []*http.Request{
			get("/share/" + key), get("/api/shared-links/me?key=" + key), get("/api/assets/" + testAsset + "?key=" + key),
			loginRequest("key="+key, "x"), get("/api/albums/" + testAlbum + "?key=" + publicKey),
		} {
			if w := do(p, r); w.Code < 400 || w.Code > 404 {
				t.Fatalf("%s: got %d", r.URL, w.Code)
			}
		}
	}
	if n := up.countPath("/api/shared-links/login"); n != 0 {
		t.Errorf("%d logins to unknown shares forwarded", n)
	}
	if n := len(p.passwords.m); n != 0 {
		t.Errorf("%d gates for unknown shares", n)
	}
	if w := do(p, loginRequest("key="+testKey, "hunter2")); w.Code != http.StatusCreated {
		t.Errorf("login afterwards: got %d", w.Code)
	}
}

func TestNoCheckCache(t *testing.T) {
	up := newShareUpstream(t, bothShares)
	p := newTestProxy(t, up, func(c *Config) { c.ShareCheckTTL = 0 })
	for range 3 {
		do(p, get("/api/assets/"+testAsset+"?key="+publicKey))
	}
	if n := up.countPath("/api/shared-links/me"); n != 3 {
		t.Errorf("%d checks for 3 requests", n)
	}
}

func TestLogModeNeverWaits(t *testing.T) {
	p, _, _ := newAttackedProxy(t, time.Hour)
	p.cfg.LogOnly = true
	p.wait = 20 * time.Millisecond
	for i := range 10 {
		for _, r := range []*http.Request{wrongLogin("key=" + testKey)(i), wrongSlug(i)} {
			if w := do(p, r); w.Code != 401 && w.Code != 404 {
				t.Fatalf("%s: got %d", r.URL.Path, w.Code)
			}
		}
	}
}

// Immich answers 400 to a login if the share has no password.
func TestLoginWithoutPassword(t *testing.T) {
	p, up, log := newAttackedProxy(t, time.Hour)
	respond := up.respond
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/shared-links/login" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		respond(w, r)
	}
	for range 2 * guessPace.attempts {
		if w := do(p, loginRequest("key="+publicKey, "x")); w.Code != http.StatusBadRequest {
			t.Errorf("got %d", w.Code)
		}
	}
	if strings.Contains(log.String(), "too many wrong share passwords") {
		t.Error("logged as an attack")
	}
}

// Other sites may link to share pages, but not use the API in their visitors'
// browsers.
func TestCrossSite(t *testing.T) {
	p, up, _ := newAttackedProxy(t, time.Hour)
	send := func(r *http.Request, site string) *httptest.ResponseRecorder {
		r.Header.Set("Sec-Fetch-Site", site)
		return do(p, r)
	}
	api := func() []*http.Request {
		return []*http.Request{
			get("/api/shared-links/me?key=" + publicKey),
			get("/api/assets/" + testAsset + "/thumbnail?key=" + publicKey),
			loginRequest("key="+testKey, "hunter2"),
		}
	}
	for _, r := range api() {
		if w := send(r, "cross-site"); w.Code != http.StatusForbidden {
			t.Errorf("%s: got %d, want 403", r.URL.Path, w.Code)
		}
	}
	if n := up.count(); n != 0 {
		t.Errorf("%d requests forwarded", n)
	}
	for _, site := range []string{"same-origin", "same-site", "none"} {
		for _, r := range api() {
			if w := send(r, site); w.Code >= 400 {
				t.Errorf("%s from %s: got %d", r.URL.Path, site, w.Code)
			}
		}
	}
	for _, target := range []string{
		"/share/" + publicKey, "/share/" + publicKey + "?fbclid=1", "/share/" + publicKey + "/photos/" + testAsset, "/s/trip", "/favicon.ico",
	} {
		r := get(target)
		r.Header.Set("Sec-Fetch-Dest", "document")
		if w := send(r, "cross-site"); w.Code != 200 {
			t.Errorf("link to %s: got %d", target, w.Code)
		}
	}

	// Anything but a link is refused before it can count as a guess.
	n := up.count()
	for i := range 2 * p.slugs.pace.attempts {
		for _, dest := range []string{"image", "iframe", "empty", ""} {
			r := get(fmt.Sprintf("/s/%s%d", dest, i))
			r.Header.Set("Sec-Fetch-Dest", dest)
			if w := send(r, "cross-site"); w.Code != http.StatusForbidden {
				t.Errorf("dest %q: got %d, want 403", dest, w.Code)
			}
		}
		r := get(fmt.Sprintf("/s/prefetch%d", i))
		r.Header.Set("Sec-Fetch-Dest", "document")
		r.Header.Set("Sec-Purpose", "prefetch")
		if w := send(r, "cross-site"); w.Code != http.StatusForbidden {
			t.Errorf("prefetch: got %d, want 403", w.Code)
		}
	}
	if up.count() != n || p.slugs.used() != 0 {
		t.Error("refused requests reached Immich or counted as guesses")
	}
}
