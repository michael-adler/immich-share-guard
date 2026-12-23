// Test helpers shared by the proxy tests: a fake Immich upstream that
// records requests, test proxies, and request builders.

package proxy

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
)

const testIP = "203.0.113.7" // the client of get and post

const (
	testKey   = "m09rsrwLhZn1fOja0-uLwpt50l7F05ixebVNR9l_76YvAzUhkDnWy_gtM6FXcYFLp5M"
	testAlbum = "4aadf66a-68ef-4c66-b191-49ba024f42eb"
	testAsset = "3d209807-b91f-4f96-b864-a6899e46df0b"
)

type seen struct {
	method, path, rawQuery, body string
	header                       http.Header
}

type upstream struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []seen
	// handler for responses. Default: 200 {"ok":true}.
	respond func(w http.ResponseWriter, r *http.Request)
}

func newUpstream(t *testing.T) *upstream {
	u := &upstream{}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.reqs = append(u.reqs, seen{r.Method, r.URL.Path, r.URL.RawQuery, string(b), r.Header.Clone()})
		u.mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(b)) // for respond
		if u.respond != nil {
			u.respond(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(u.Close)
	return u
}

func (u *upstream) last(t *testing.T) seen {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.reqs) == 0 {
		t.Fatal("upstream received no request")
	}
	return u.reqs[len(u.reqs)-1]
}

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.reqs)
}

func testConfig(t *testing.T, up *upstream) Config {
	t.Helper()
	u, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Upstream = u
	return cfg
}

func newTestProxy(t *testing.T, up *upstream, mutate func(*Config)) *Proxy {
	t.Helper()
	p, _ := newLoggedProxy(t, up, mutate)
	return p
}

// syncBuffer is a log buffer that can be read while the proxy writes to it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// newLoggedProxy also returns the proxy's log, which includes debug messages.
func newLoggedProxy(t *testing.T, up *upstream, mutate func(*Config)) (*Proxy, *syncBuffer) {
	t.Helper()
	cfg := testConfig(t, up)
	if mutate != nil {
		mutate(&cfg)
	}
	buf := &syncBuffer{}
	return New(cfg, slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))), buf
}

func do(p *Proxy, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	return w
}

func get(target string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.RemoteAddr = testIP + ":5555"
	return r
}

func post(target, contentType, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	r.RemoteAddr = testIP + ":5555"
	return r
}

func (u *upstream) countPath(path string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := 0
	for _, r := range u.reqs {
		if r.path == path {
			n++
		}
	}
	return n
}

// passwordUpstream simulates a password-protected share: shared-links/me
// returns 401 unless the share cookie is present, and every other route
// succeeds with the bare key, as Immich 3.3.5 does.
func passwordUpstream(t *testing.T) *upstream {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/shared-links/me" {
			if c, err := r.Cookie(sharedLinkCookie); err != nil || c.Value != "good" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"message":"Password required"}`)
				return
			}
		}
		_, _ = io.WriteString(w, `{}`)
	}
	return up
}

// signedShareCookie returns a Cookie header with a share cookie that Immich
// set to value.
func signedShareCookie(p *Proxy, value string) string {
	return sharedLinkCookie + "=" + value + "." + p.cookies.sign(sharedLinkCookie, value)
}

// newShareUpstream simulates Immich with some shares, each with a password or
// "". A key and a slug of the same share have to be listed separately. Like
// Immich, it answers a share page with 200 if the share exists and 404 if not,
// and keeps the tokens of all unlocked shares in one cookie.
func newShareUpstream(t *testing.T, shares map[share]string) *upstream {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "text/html")
			if isShareEntry(r.URL) {
				if _, ok := shares[pageShare(r.URL)]; !ok {
					w.WriteHeader(http.StatusNotFound)
				}
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		s := queryShare(r.URL.Query())
		password, ok := shares[s]
		var tokens []string
		if c, err := r.Cookie(sharedLinkCookie); err == nil {
			v, _ := url.QueryUnescape(c.Value)
			tokens = strings.Split(v, ",")
		}
		token := "token-" + password
		switch {
		case !ok:
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/api/shared-links/me" && password != "" && !slices.Contains(tokens, token):
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/api/shared-links/login":
			body, _ := io.ReadAll(r.Body)
			if string(body) != `{"password":"`+password+`"}` {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			value := url.QueryEscape(strings.Join(append(tokens, token), ","))
			w.Header().Add("Set-Cookie", sharedLinkCookie+"="+value+"; Max-Age=86400; Path=/; HttpOnly; SameSite=Lax")
			w.Header().Add("Set-Cookie", "immich_access_token=secret; Path=/")
			w.WriteHeader(http.StatusCreated)
		}
		_, _ = io.WriteString(w, `{}`)
	}
	return up
}
