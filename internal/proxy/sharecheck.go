// Immich checks a share's password only in GET shared-links/me. Every other
// shared-link route accepts the bare key, so anyone who has the link and an
// album or asset ID can fetch content without the password. shareChecker
// closes that gap: before forwarding a content request, it asks Immich
// GET shared-links/me with the same key and share cookie, and only forwards
// on 200. That covers passwords, expiry, and deleted links, with Immich
// remaining the authority. Results are cached briefly, and concurrent checks
// for the same key and cookie are merged.
//
// The key is checked without the cookie first. Only if Immich refuses that
// (the share has a password, or the key is bad) is it checked again with
// the cookie. So for a share without a password, the cookie never reaches
// the cache key, and varying it can't force new upstream checks or flood
// the cache. For a password share, every wrong cookie is a denial, and the
// rate limiter counts each token in it.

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
	errShareDenied    = errors.New("share access denied")
	errTooManyPending = errors.New("too many pending share checks")
)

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
		client:   &http.Client{Transport: transport, Timeout: 15 * time.Second},
		ttl:      ttl,
		negTTL:   min(ttl, 10*time.Second),
		now:      time.Now,
		cache:    map[[32]byte]checkResult{},
		inflight: map[[32]byte]*checkCall{},
	}
}

// check reports nil if the share identified by param ("key" or "slug") and
// value is accessible with the given share cookie, errShareDenied if Immich
// refuses it, or another error if Immich couldn't be asked. reserve is called
// before Immich is asked, with the cookie to be sent, and the check fails with
// errTooManyPending if it reports false. Cached and merged checks don't call it.
func (c *shareChecker) check(param, value, cookie, clientIP string, reserve func(cookie string) bool) error {
	err := c.lookup(param, value, "", clientIP, reserve)
	if cookie == "" || !errors.Is(err, errShareDenied) {
		return err
	}
	return c.lookup(param, value, cookie, clientIP, reserve)
}

// checkID identifies a combination of key (or slug) and cookie.
func checkID(param, value, cookie string) [32]byte {
	return sha256.Sum256([]byte(param + "\x00" + value + "\x00" + cookie))
}

// shareParam returns the name and value of the parameter that identifies the
// share. checkAPI has ensured that there is only one.
func shareParam(q url.Values) (param, value string) {
	if v := q.Get("key"); v != "" {
		return "key", v
	}
	return "slug", q.Get("slug")
}

// shareAttempt returns what a request with this key (or slug) and sanitized
// Cookie header tests.
func shareAttempt(param, value, cookie string) attempt {
	return attempt{id: checkID(param, value, cookie), tokens: cookieGuesses(cookie)}
}

// pageAttempt is the same for a share entry page (see isShareEntry), on which
// Immich ignores the cookie.
func pageAttempt(path string) attempt {
	if key, ok := strings.CutPrefix(path, "/share/"); ok {
		return shareAttempt("key", canonShareKey(key), "")
	}
	return shareAttempt("slug", strings.TrimPrefix(path, "/s/"), "")
}

// lookup checks one key and cookie combination, through the cache.
func (c *shareChecker) lookup(param, value, cookie, clientIP string, reserve func(cookie string) bool) error {
	id := checkID(param, value, cookie)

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
	if !reserve(cookie) {
		c.mu.Unlock()
		return errTooManyPending
	}
	call := &checkCall{done: make(chan struct{})}
	c.inflight[id] = call
	c.mu.Unlock()

	call.err = c.ask(param, value, cookie, clientIP)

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

// store caches err, which is nil or errShareDenied. It must be called with c.mu held.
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

// ask sends one check to Immich. It returns nil if access is granted,
// errShareDenied if Immich refuses it, or another error if there is no answer.
func (c *shareChecker) ask(param, value, cookie, clientIP string) error {
	u := *c.upstream
	u.Path = "/api/shared-links/me"
	u.RawQuery = url.Values{param: {value}}.Encode()
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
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

// Base64 tokens separated by commas.
var reShareTokens = regexp.MustCompile(`^[A-Za-z0-9+/=,]*$`)

// shareTokens returns the tokens in a share cookie's value. Immich keeps one
// for each password share the visitor has unlocked, and grants access if any
// of them matches. It reports false for a value Immich wouldn't have set.
// Those must not be forwarded: Immich's cookie parser also accepts JSON
// ("j:..."), whose escapes could hide the commas and so the number of tokens.
func shareTokens(value string) ([]string, bool) {
	// Immich sets the cookie URL-encoded.
	decoded, err := url.PathUnescape(value)
	if err != nil || !reShareTokens.MatchString(decoded) {
		return nil, false
	}
	return strings.FieldsFunc(decoded, func(r rune) bool { return r == ',' }), true
}

// cookieGuesses returns the distinct tokens in a sanitized Cookie header,
// which holds only share cookies.
func cookieGuesses(header string) []guess {
	var guesses []guess
	seen := map[guess]bool{}
	for _, pair := range strings.Split(header, ";") {
		_, value, _ := strings.Cut(pair, "=")
		tokens, _ := shareTokens(value)
		for _, t := range tokens {
			if g := guess(sha256.Sum256([]byte(t))); !seen[g] {
				seen[g] = true
				guesses = append(guesses, g)
			}
		}
	}
	return guesses
}
