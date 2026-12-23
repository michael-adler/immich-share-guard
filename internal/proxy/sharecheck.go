// Checks that ask Immich about a share before a request is forwarded.
//
// exists asks for the share page, which Immich answers with 200 for any valid
// key or slug, even if the share has a password, and with 404 for any other.
// Everything that names a share needs this first, so guesses of slugs are all
// counted in one place, and nothing else has to deal with unknown shares.
//
// accessible asks GET shared-links/me. That is the only shared-link route on
// which Immich checks a share's password. Every other one accepts the bare key,
// so anyone who has the link and an album or asset ID could fetch content
// without the password. The proxy closes that gap by asking this route first,
// with the same key and share cookie, and forwarding only on 200. That covers
// passwords, expiry, and deleted links, with Immich remaining the authority.
//
// Results are cached briefly, and concurrent checks of the same thing are
// merged.

package proxy

import (
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	errShareDenied = errors.New("share access denied")
	errNotTurn     = errors.New("too many attempts at once, gave up waiting for a turn")
)

// share identifies a shared link as the web app does. The zero value is none.
type share struct {
	param string // "key" or "slug"
	value string // the canonical spelling, see canonShareKey
}

func (s share) isSlug() bool { return s.param == "slug" }

// queryShare returns the share named in an API request's query. checkAPI has
// ensured that there is at most one.
func queryShare(q url.Values) share {
	for _, param := range []string{"key", "slug"} {
		if v := q.Get(param); v != "" {
			return share{param, v}
		}
	}
	return share{}
}

// Share entry pages, on which Immich's status shows whether the share exists: /share/<key> or
// /s/<slug>, with no further segments and no query. Deeper paths and query
// strings get a 404 status from Immich even for valid shares, because it
// matches the rest of the URL as part of the key.
var reShareEntry = regexp.MustCompile(`^/(share|s)/[^/]+$`)

func isShareEntry(u *url.URL) bool {
	return u.RawQuery == "" && reShareEntry.MatchString(u.Path)
}

// pageShare returns the share whose entry page u is (see isShareEntry).
func pageShare(u *url.URL) share {
	if key, ok := strings.CutPrefix(u.Path, "/share/"); ok {
		return share{"key", canonShareKey(key)}
	}
	return share{"slug", strings.TrimPrefix(u.Path, "/s/")}
}

// pagePath returns the path of the share's entry page.
func (s share) pagePath() string {
	if s.isSlug() {
		return "/s/" + s.value
	}
	return "/share/" + s.value
}

type shareChecker struct {
	upstream *url.URL
	client   *http.Client
	ttl      time.Duration
	negTTL   time.Duration
	now      func() time.Time

	mu       sync.Mutex
	cache    map[[32]byte]checkResult
	inflight map[[32]byte]*checkCall
}

// checkResult is a cached outcome: nil or errShareDenied.
type checkResult struct {
	err     error
	expires time.Time
}

type checkCall struct {
	done chan struct{}
	err  error // valid once done is closed
}

const maxCheckCache = 10_000

func newShareChecker(upstream *url.URL, transport http.RoundTripper, ttl time.Duration) *shareChecker {
	return &shareChecker{
		upstream: upstream,
		client: &http.Client{Transport: transport, Timeout: maxAnswer,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		ttl:      ttl,
		negTTL:   min(ttl, 10*time.Second),
		now:      time.Now,
		cache:    map[[32]byte]checkResult{},
		inflight: map[[32]byte]*checkCall{},
	}
}

// question is something to ask Immich about a share.
type question struct {
	path, query string
	cookie      string // share cookie to send
}

func existsQuestion(s share) question { return question{path: s.pagePath()} }

func accessQuestion(s share, cookie string) question {
	return question{"/api/shared-links/me", url.Values{s.param: {s.value}}.Encode(), cookie}
}

func (q question) id() [32]byte {
	return sha256.Sum256([]byte(q.path + "\x00" + q.query + "\x00" + q.cookie))
}

// exists returns nil if Immich knows the share, errShareDenied if it doesn't,
// or another error if Immich couldn't be asked.
func (c *shareChecker) exists(s share, clientIP string) error {
	return c.lookup(existsQuestion(s), clientIP)
}

// accessible returns nil if the share's content is accessible with the given
// share cookie, and otherwise the same errors as exists.
func (c *shareChecker) accessible(s share, cookie, clientIP string) error {
	return c.lookup(accessQuestion(s, cookie), clientIP)
}

// lookup answers a question through the cache.
func (c *shareChecker) lookup(q question, clientIP string) error {
	id := q.id()
	c.mu.Lock()
	if r, ok := c.cache[id]; ok && c.now().Before(r.expires) {
		c.mu.Unlock()
		return r.err
	}
	if call, ok := c.inflight[id]; ok {
		c.mu.Unlock()
		<-call.done
		return call.err
	}
	call := &checkCall{done: make(chan struct{})}
	c.inflight[id] = call
	c.mu.Unlock()

	call.err = c.ask(q, clientIP)

	c.mu.Lock()
	delete(c.inflight, id)
	// Other errors aren't an answer from Immich, so they are never cached.
	if c.ttl > 0 && (call.err == nil || errors.Is(call.err, errShareDenied)) {
		c.store(id, call.err)
	}
	c.mu.Unlock()
	close(call.done)
	return call.err
}

// store caches err, which is nil or errShareDenied. It must be called with c.mu
// held.
func (c *shareChecker) store(id [32]byte, err error) {
	now := c.now()
	if len(c.cache) >= maxCheckCache {
		for k, r := range c.cache {
			if !now.Before(r.expires) {
				delete(c.cache, k)
			}
		}
		if len(c.cache) >= maxCheckCache {
			clear(c.cache)
		}
	}
	ttl := c.ttl
	if err != nil {
		ttl = c.negTTL
	}
	c.cache[id] = checkResult{err: err, expires: now.Add(ttl)}
}

// ask sends a question to Immich. It returns nil if the answer is yes,
// errShareDenied if it is no, or another error if there is no answer.
func (c *shareChecker) ask(q question, clientIP string) error {
	u := *c.upstream
	u.Path, u.RawQuery = q.path, q.query
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return errors.New("share check: invalid URL") // err could include the key
	}
	if q.cookie != "" {
		req.Header.Set("Cookie", sharedLinkCookie+"="+q.cookie)
	}
	req.Header.Set("X-Forwarded-For", clientIP)
	resp, err := c.client.Do(req)
	if err != nil {
		// A *url.Error includes the URL, and so the full share key. It is
		// logged as the reason the request was blocked.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return errors.New("share check: " + err.Error())
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
		return errShareDenied
	}
	return errors.New("share check: upstream status " + resp.Status)
}
