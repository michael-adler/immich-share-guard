package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var bothShares = map[share]string{
	{"key", testKey}:    "hunter2",
	{"key", otherKey}:   "swordfish",
	{"key", publicKey}:  "",
	{"slug", "trip"}:    "",
	{"slug", "wedding"}: "hunter2",
}

const (
	otherKey  = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"
	publicKey = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA"
)

func loginRequest(query, password string) *http.Request {
	return post("/api/shared-links/login?"+query, typeJSON, `{"password":"`+password+`"}`)
}

// browse sends r with the cookies in jar, and stores those it gets.
func browse(p *Proxy, jar map[string]string, r *http.Request) *httptest.ResponseRecorder {
	for name, value := range jar {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	w := do(p, r)
	for _, c := range w.Result().Cookies() {
		jar[c.Name] = c.Value
	}
	return w
}

func TestShareCookie(t *testing.T) {
	up := newShareUpstream(t, bothShares)
	p := newTestProxy(t, up, nil)
	jar := map[string]string{}
	asset := "/api/assets/" + testAsset + "?key="
	expect := func(what, key string, want int) {
		t.Helper()
		if w := browse(p, jar, get(asset+key)); w.Code != want {
			t.Errorf("%s: got %d, want %d", what, w.Code, want)
		}
	}
	expect("before the login", testKey, 401)
	w := browse(p, jar, loginRequest("key="+testKey, "hunter2"))
	if w.Code != http.StatusCreated {
		t.Fatalf("login: got %d", w.Code)
	}
	set := w.Result().Header.Values("Set-Cookie")
	if len(set) != 1 || !strings.HasPrefix(set[0], sharedLinkCookie+"=") ||
		!strings.HasSuffix(set[0], "; Max-Age=86400; Path=/; HttpOnly; SameSite=Lax") {
		t.Errorf("Set-Cookie %q", set)
	}
	expect("after the login", testKey, 200)
	expect("another share", otherKey, 401)
	// Immich adds the second token to the first, so it must get that back.
	browse(p, jar, loginRequest("key="+otherKey, "swordfish"))
	expect("first share after both logins", testKey, 200)
	expect("second share", otherKey, 200)

	restarted := newTestProxy(t, up, nil)
	if w := browse(restarted, jar, get(asset+testKey)); w.Code != 401 {
		t.Errorf("after a restart: got %d, want 401", w.Code)
	}
}

// Tokens can only come from Immich. Anyone who knows a share's ID can compute
// the token for each password they want to try.
func TestMadeUpShareCookies(t *testing.T) {
	up := newShareUpstream(t, bothShares)
	p := newTestProxy(t, up, nil)
	p.passwords.pace.attempts = 1000 // so that none has to wait
	signed := strings.TrimPrefix(signedShareCookie(p, "token-x"), sharedLinkCookie+"=")
	i := strings.LastIndexByte(signed, '.')
	for name, value := range map[string]string{
		"no signature":     "token-hunter2",
		"empty signature":  "token-hunter2.",
		"wrong signature":  "token-hunter2" + signed[i:],
		"token added":      signed[:i] + "%2Ctoken-hunter2" + signed[i:],
		"token in front":   "token-hunter2%2C" + signed,
		"other purpose":    "token-hunter2." + p.cookies.sign(slugCookiePrefix, "token-hunter2"),
		"JSON":             `j:["token-hunter2"]`,
		"a second one":     "x; " + sharedLinkCookie + "=token-hunter2",
		"after a good one": signed + "; " + sharedLinkCookie + "=token-hunter2",
	} {
		for _, logOnly := range []bool{false, true} {
			p.cfg.LogOnly = logOnly
			for _, r := range []*http.Request{
				get("/api/shared-links/me?key=" + testKey),
				get("/api/assets/" + testAsset + "?key=" + testKey),
				loginRequest("key="+testKey, "wrong"), // Immich would return the tokens
			} {
				r.Header.Set("Cookie", sharedLinkCookie+"="+value)
				if w := do(p, r); !logOnly && w.Code != 401 {
					t.Errorf("%s: %s got %d, want 401", name, r.URL.Path, w.Code)
				}
			}
		}
	}
	up.mu.Lock()
	defer up.mu.Unlock()
	for _, r := range up.reqs {
		if strings.Contains(r.header.Get("Cookie"), "hunter2") {
			t.Fatalf("Immich got made-up cookie %q", r.header.Get("Cookie"))
		}
	}
}

func TestSlugCookie(t *testing.T) {
	p := newTestProxy(t, newShareUpstream(t, bothShares), func(c *Config) { c.AllowSlugs = true })
	slugCookies := func(r *http.Request) (found []*http.Cookie) {
		for _, c := range do(p, r).Result().Cookies() {
			if strings.HasPrefix(c.Name, slugCookiePrefix) {
				found = append(found, c)
			}
		}
		return found
	}
	for target, want := range map[string]int{
		"/s/trip":                        1,
		"/s/wedding":                     1, // the slug is known, even if the password isn't
		"/api/shared-links/me?slug=trip": 1,
		"/api/assets/" + testAsset + "/thumbnail?slug=trip": 0, // may be cached
		"/s/nope":           0,
		"/share/" + testKey: 0,
	} {
		if got := slugCookies(get(target)); len(got) != want {
			t.Errorf("%s: got %v, want %d", target, got, want)
		}
	}
	r := get("/s/trip")
	c := slugCookies(r)[0]
	if !c.HttpOnly || c.Secure || c.SameSite != http.SameSiteLaxMode {
		t.Errorf("attributes of %v", c)
	}
	header := []string{"a=b; " + c.Name + "=" + c.Value}
	if !p.cookies.knowsSlug(header, "trip") {
		t.Error("own cookie not accepted")
	}
	forged := []string{slugCookieName("wedding") + "=" + c.Value}
	if p.cookies.knowsSlug(forged, "wedding") || newSigner().knowsSlug(header, "trip") {
		t.Error("cookie for another slug or from another proxy accepted")
	}
	// Not sent again to those who have it, and Secure behind HTTPS.
	r = get("/s/trip")
	r.Header.Set("Cookie", header[0])
	if got := slugCookies(r); len(got) != 0 {
		t.Errorf("sent again: %v", got)
	}
	r = get("/s/trip")
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("X-Forwarded-For", testIP)
	r.Header.Set("X-Forwarded-Proto", "https")
	if got := slugCookies(r); len(got) != 1 || !got[0].Secure {
		t.Errorf("behind HTTPS: %v", got)
	}
}
