// Tests of request handling: the allowlists, share checks, credential
// stripping, query and body canonicalization, response rewriting, rate
// limiting and forwarded headers.

package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAllowedRoutes(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, nil)
	k := "key=" + testKey
	cases := []string{
		"/api/server/config",
		"/api/server/features",
		"/api/shared-links/me?" + k,
		"/api/albums/" + testAlbum + "?" + k,
		"/api/albums/" + testAlbum + "/map-markers?" + k,
		"/api/timeline/buckets?albumId=" + testAlbum + "&order=desc&" + k,
		"/api/timeline/bucket?albumId=" + testAlbum + "&timeBucket=2020-01-01T00:00:00.000Z&order=desc&" + k,
		"/api/assets/" + testAsset + "?" + k,
		"/api/assets/" + testAsset + "/thumbnail?size=preview&c=TestOnlyAbCdEf%2BGhIjKlMn01234%3D&edited=true&" + k,
		"/api/assets/" + testAsset + "/original?edited=true&" + k,
		"/api/assets/" + testAsset + "/video/playback?c=abc&" + k,
		"/api/assets/" + testAsset + "/video/stream/main.m3u8?" + k,
		"/api/assets/" + testAsset + "/video/stream/" + testAlbum + "/0/playlist.m3u8?" + k,
		"/api/assets/" + testAsset + "/video/stream/" + testAlbum + "/1/seg-00012.m4s?" + k,
		"/share/" + testKey,
		"/share/" + testKey + "/photos/" + testAsset,
		"/_app/immutable/entry/start.AbCd1234.js",
		"/service-worker.js",
		"/favicon-32.png",
		"/custom.css",
		"/light_skeleton.png",
		"/dark_skeleton.png",
		"/manifest-icon-192.maskable.png",
		"/api/server/media-types",
		"/api/public/config",
		"/apple-touch-icon.png",
		"/site.webmanifest",
	}
	for _, c := range cases {
		w := do(p, get(c))
		if w.Code != http.StatusOK {
			t.Errorf("GET %s: got %d %s", c, w.Code, w.Body)
		}
	}
	// Each case reached upstream (share checks add shared-links/me requests).
	if n := up.count() - up.countPath("/api/shared-links/me"); n != len(cases)-1 {
		t.Errorf("upstream saw %d non-check requests, want %d", n, len(cases)-1)
	}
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

func TestShareCheckEnforcesPassword(t *testing.T) {
	up := passwordUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.FailLimit = 0 })
	asset := "/api/assets/" + testAsset + "/thumbnail?key=" + testKey

	if w := do(p, get(asset)); w.Code != http.StatusUnauthorized {
		t.Errorf("without cookie: got %d", w.Code)
	}
	if n := up.count() - up.countPath("/api/shared-links/me"); n != 0 {
		t.Errorf("content request reached upstream without password")
	}

	r := get(asset)
	r.Header.Set("Cookie", sharedLinkCookie+"=wrong")
	if w := do(p, r); w.Code != http.StatusUnauthorized {
		t.Errorf("wrong cookie: got %d", w.Code)
	}

	r = get(asset)
	r.Header.Set("Cookie", sharedLinkCookie+"=good")
	if w := do(p, r); w.Code != http.StatusOK {
		t.Errorf("good cookie: got %d", w.Code)
	}
	if up.last(t).path != "/api/assets/"+testAsset+"/thumbnail" {
		t.Errorf("content request not forwarded")
	}

	// shared-links/me itself is not pre-checked: Immich answers it directly.
	before := up.count()
	if w := do(p, get("/api/shared-links/me?key="+testKey)); w.Code != http.StatusUnauthorized {
		t.Errorf("shared-links/me: got %d", w.Code)
	}
	if up.count() != before+1 {
		t.Errorf("shared-links/me made %d upstream requests, want 1", up.count()-before)
	}
}

func TestShareCheckCachedAndMerged(t *testing.T) {
	up := newUpstream(t)
	release := make(chan struct{})
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/shared-links/me" {
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}
	p := newTestProxy(t, up, nil)

	var wg sync.WaitGroup
	codes := make([]int, 20)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = do(p, get("/api/assets/"+testAsset+"/thumbnail?key="+testKey)).Code
		}()
	}
	// Let all requests queue behind the first check, then release it.
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	for i, c := range codes {
		if c != 200 {
			t.Errorf("request %d: got %d", i, c)
		}
	}
	do(p, get("/api/assets/"+testAsset+"?key="+testKey))
	if n := up.countPath("/api/shared-links/me"); n != 1 {
		t.Errorf("share checks = %d, want 1", n)
	}
}

func TestShareCheckUpstreamError(t *testing.T) {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}
	p := newTestProxy(t, up, nil)
	if w := do(p, get("/api/assets/"+testAsset+"?key="+testKey)); w.Code != http.StatusBadGateway {
		t.Errorf("got %d, want 502", w.Code)
	}
	if n := up.count(); n != 1 {
		t.Errorf("upstream saw %d requests, want only the check", n)
	}
}

// An unreachable upstream must not put the full share key in the logged
// reason, which a *url.Error would.
func TestShareCheckErrorRedacted(t *testing.T) {
	up := newUpstream(t)
	p, buf := newLoggedProxy(t, up, nil)
	up.Close()
	if w := do(p, get("/api/assets/"+testAsset+"?key="+testKey)); w.Code != http.StatusBadGateway {
		t.Fatalf("got %d, want 502", w.Code)
	}
	if strings.Contains(buf.String(), testKey) {
		t.Errorf("share key logged:\n%s", buf.String())
	}
}

func TestShareCheckLogMode(t *testing.T) {
	up := passwordUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.LogOnly = true })
	if w := do(p, get("/api/assets/"+testAsset+"?key="+testKey)); w.Code != 200 {
		t.Errorf("log mode should forward, got %d", w.Code)
	}
}

func TestBlockedRoutes(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.FailLimit = 0 })
	k := "key=" + testKey
	cases := []struct {
		method, target string
		want           int
	}{
		{"GET", "/api/users/me?" + k, 404},
		{"GET", "/api/socket.io/?EIO=4&transport=websocket", 404},
		{"POST", "/api/auth/login", 404},
		{"GET", "/api/server/about?" + k, 404},
		{"GET", "/api/albums?" + k, 404},
		{"GET", "/api/albums/not-a-uuid?" + k, 404},
		{"PUT", "/api/albums/" + testAlbum + "?" + k, 404},
		{"DELETE", "/api/assets/" + testAsset + "?" + k, 404},
		{"POST", "/api/search/metadata?" + k, 404},
		{"POST", "/api/assets?" + k, 404}, // upload disabled by default
		{"GET", "/api/assets/" + testAsset + "/video/stream/" + testAlbum + "/0/..?" + k, 404},
		{"GET", "/api/assets/" + testAsset + "%2Fthumbnail?" + k, 404},
		{"GET", "/api//assets/" + testAsset + "?" + k, 404},
		{"GET", "/api/shared-links/me", 401},
		{"GET", "/api/assets/" + testAsset, 401},
		{"GET", "/api/shared-links/me?key=bad!key", 400},
		{"GET", "/api/shared-links/me?slug=my-trip", 400}, // slugs disabled
		{"GET", "/api/shared-links/me?" + k + "&key=" + testKey, 400},
		{"GET", "/api/shared-links/me?" + k + "&withExif=true", 400},
		{"GET", "/api/timeline/buckets?" + k, 400}, // albumId required
		{"GET", "/api/timeline/buckets?albumId=" + testAlbum + "&userId=" + testAlbum + "&" + k, 400},
		{"GET", "/api/timeline/buckets?albumId=" + testAlbum + "&personId=" + testAlbum + "&" + k, 400},
		{"GET", "/api/timeline/buckets?albumId=" + testAlbum + "&order=sideways&" + k, 400},
		{"GET", "/api/assets/" + testAsset + "/thumbnail?size=original&" + k, 400},
		{"GET", "/photos", 404},
		{"GET", "/auth/login", 404},
		{"GET", "/admin", 404},
		{"GET", "/s/my-trip", 404},
		{"GET", "/.well-known/immich", 404},
		{"GET", "/x.php", 404},
		{"GET", "/.env", 404},
		{"GET", "/a/b.png", 404},
		{"POST", "/share/" + testKey, 405},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, c.target, nil)
		r.RemoteAddr = "203.0.113.7:5555"
		w := do(p, r)
		if w.Code != c.want {
			t.Errorf("%s %s: got %d, want %d", c.method, c.target, w.Code, c.want)
		}
	}
	if n := up.count(); n != 0 {
		t.Errorf("upstream saw %d requests, want 0", n)
	}
}

func TestStripsCredentials(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, nil)
	r := get("/api/shared-links/me?key=" + testKey + "&apiKey=secret&sessionKey=secret")
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("X-Api-Key", "secret")
	r.Header.Set("X-Immich-User-Token", "secret")
	r.Header.Set("X-Immich-Session-Token", "secret")
	r.Header.Set("X-Immich-Share-Key", "other")
	r.Header.Add("Cookie", "immich_access_token=secret; immich_is_authenticated=true")
	r.Header.Add("Cookie", "immich_shared_link_token=abc=,def=; other=1")
	w := do(p, r)
	if w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	s := up.last(t)
	for _, h := range []string{"Authorization", "X-Api-Key", "X-Immich-User-Token", "X-Immich-Session-Token", "X-Immich-Share-Key"} {
		if v := s.header.Get(h); v != "" {
			t.Errorf("header %s reached upstream: %q", h, v)
		}
	}
	if got := s.header.Get("Cookie"); got != "immich_shared_link_token=abc=,def=" {
		t.Errorf("Cookie upstream = %q", got)
	}
	q, _ := url.ParseQuery(s.rawQuery)
	if q.Has("apiKey") || q.Has("sessionKey") || q.Get("key") != testKey {
		t.Errorf("query upstream = %q", s.rawQuery)
	}
}

func TestCredentialsStrippedInLogMode(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.LogOnly = true })
	r := get("/api/users/me?apiKey=secret")
	r.Header.Set("X-Api-Key", "secret")
	r.Header.Set("Cookie", "immich_access_token=secret")
	if w := do(p, r); w.Code != 200 {
		t.Fatalf("log mode should forward, got %d", w.Code)
	}
	s := up.last(t)
	if s.path != "/api/users/me" || s.header.Get("X-Api-Key") != "" || s.header.Get("Cookie") != "" || strings.Contains(s.rawQuery, "apiKey") {
		t.Errorf("credentials reached upstream in log mode: %+v", s)
	}
}

func TestCanonicalQuery(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, nil)
	do(p, get("/api/timeline/buckets?order=desc&albumId="+testAlbum+"&key="+testKey))
	s := up.last(t)
	want := "albumId=" + testAlbum + "&key=" + testKey + "&order=desc"
	if s.rawQuery != want {
		t.Errorf("query = %q, want %q", s.rawQuery, want)
	}
}

func TestDownloadInfoBody(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.FailLimit = 0 })
	target := "/api/download/info?key=" + testKey

	w := do(p, post(target, "application/json", `{"albumId":"`+testAlbum+`"}`))
	if w.Code != 200 {
		t.Fatalf("valid body: got %d %s", w.Code, w.Body)
	}
	if got := up.last(t).body; got != `{"albumId":"`+testAlbum+`"}` {
		t.Errorf("canonical body = %s", got)
	}

	bad := []struct{ ct, body string }{
		{"application/json", `{"albumId":"` + testAlbum + `","userId":"` + testAlbum + `"}`},
		{"application/json", `{"ALBUMID":"` + testAlbum + `"}`}, // names must match exactly
		{"application/json", `["` + testAlbum + `"]`},
		{"application/json", `{"assetIds":["x"]}`},
		{"application/json", `{}`},
		{"application/json", `{"albumId":"` + testAlbum + `"} {}`},
		{"application/json", `{"albumId":"` + testAlbum + `","archiveSize":0}`},
		{"text/plain", `{"albumId":"` + testAlbum + `"}`},
	}
	before := up.count()
	for _, b := range bad {
		if w := do(p, post(target, b.ct, b.body)); w.Code == 200 {
			t.Errorf("accepted %s %s", b.ct, b.body)
		}
	}
	if up.count() != before {
		t.Error("invalid bodies reached upstream")
	}
}

func TestDownloadArchiveForm(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.FailLimit = 0 })
	target := "/api/download/archive?key=" + testKey
	form := url.Values{"assetIds": {testAsset + "," + testAlbum}, "archiveName": {"Immich-20261103_120000"}, "edited": {"true"}}
	w := do(p, post(target, "application/x-www-form-urlencoded", form.Encode()))
	if w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	s := up.last(t)
	got, _ := url.ParseQuery(s.body)
	if got.Get("assetIds") != testAsset+","+testAlbum || got.Get("archiveName") != "Immich-20261103_120000" {
		t.Errorf("body upstream = %q", s.body)
	}
	if s.header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Errorf("content type = %q", s.header.Get("Content-Type"))
	}

	for _, body := range []string{
		"assetIds=" + testAsset + "&userId=" + testAlbum,
		"assetIds=" + testAsset + ",nope",
		"assetIds=" + testAsset + "&assetIds=" + testAsset,
		"archiveName=x",
		"assetIds=" + testAsset + "&archiveName=..%2F..%2Fetc",
	} {
		if w := do(p, post(target, "application/x-www-form-urlencoded", body)); w.Code != 400 {
			t.Errorf("body %q: got %d", body, w.Code)
		}
	}
	if w := do(p, post(target, "application/json", `{"assetIds":["`+testAsset+`"],"edited":true}`)); w.Code != 200 {
		t.Errorf("JSON archive body: got %d %s", w.Code, w.Body)
	}
}

func TestLogModeForwardsOriginalBody(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.LogOnly = true })
	body := `{"albumId":"` + testAlbum + `","userId":"x"}`
	do(p, post("/api/download/info?key="+testKey, "application/json", body))
	if got := up.last(t).body; got != body {
		t.Errorf("body upstream = %q, want original", got)
	}
}

func TestBodyTooLarge(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.MaxBody = 100 })
	body := `{"assetIds":["` + strings.Repeat(testAsset+`","`, 10) + testAsset + `"]}`
	if w := do(p, post("/api/download/info?key="+testKey, "application/json", body)); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("got %d", w.Code)
	}
}

func TestScrubOriginalPath(t *testing.T) {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "" && r.Header.Get("Accept-Encoding") != "gzip" {
			t.Errorf("client Accept-Encoding forwarded on scrubbed route: %q", r.Header.Get("Accept-Encoding"))
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, `{"id":"`+testAsset+`","originalPath":"/data/library/user/2020/01/x <1>.webp",`+
			`"exifInfo":{"fileSizeInByte":12345678901234,"latitude":12.345678},`+
			`"assets":[{"originalPath":"C:\\photos\\y.jpg"}],"tags":[],"password":"secret",`+
			`"owner":{"name":"Test User","email":"user@example.com","profileImagePath":"/data/profile/x.jpg"},`+
			`"albumUsers":[{"role":"editor","user":{"name":"Other","email":"other@example.com"}}]}`)
	}
	p := newTestProxy(t, up, nil)
	for _, path := range []string{"/api/assets/" + testAsset, "/api/shared-links/me", "/api/albums/" + testAlbum + "/map-markers"} {
		r := get(path + "?key=" + testKey)
		r.Header.Set("Accept-Encoding", "br, deflate")
		w := do(p, r)
		if w.Code != 200 {
			t.Fatalf("%s: got %d", path, w.Code)
		}
		if cl := w.Header().Get("Content-Length"); cl != strconv.Itoa(w.Body.Len()) {
			t.Errorf("%s: Content-Length %q, body %d bytes", path, cl, w.Body.Len())
		}
		var d map[string]any
		dec := json.NewDecoder(w.Body)
		dec.UseNumber()
		if err := dec.Decode(&d); err != nil {
			t.Fatal(err)
		}
		if d["originalPath"] != "x <1>.webp" {
			t.Errorf("%s: originalPath = %v", path, d["originalPath"])
		}
		if got := d["assets"].([]any)[0].(map[string]any)["originalPath"]; got != "y.jpg" {
			t.Errorf("%s: nested originalPath = %v", path, got)
		}
		if got := d["owner"].(map[string]any)["profileImagePath"]; got != "" {
			t.Errorf("%s: profileImagePath = %v, want blank", path, got)
		}
		if got := d["owner"].(map[string]any)["email"]; got != "" {
			t.Errorf("%s: owner email = %v, want blank", path, got)
		}
		au := d["albumUsers"].([]any)[0].(map[string]any)
		if got := au["user"].(map[string]any)["email"]; got != "" {
			t.Errorf("%s: album user email = %v, want blank", path, got)
		}
		if got := d["password"]; got != "" {
			t.Errorf("%s: password = %v, want blank", path, got)
		}
		if au["role"] != "editor" {
			t.Errorf("%s: album user role = %v", path, au["role"])
		}
		if got := d["owner"].(map[string]any)["name"]; got != "Test User" {
			t.Errorf("%s: unrelated field changed: %v", path, got)
		}
		if got := d["exifInfo"].(map[string]any)["fileSizeInByte"]; got != json.Number("12345678901234") {
			t.Errorf("%s: number not preserved: %v", path, got)
		}
	}
}

func TestSetCookieFiltered(t *testing.T) {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "immich_shared_link_token=abc; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", "immich_access_token=secret; Path=/")
		w.Header().Set("X-Powered-By", "Express")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}
	p := newTestProxy(t, up, nil)
	w := do(p, post("/api/shared-links/login?key="+testKey, "application/json", `{"password":"hunter2"}`))
	if w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	cookies := w.Result().Header.Values("Set-Cookie")
	if len(cookies) != 1 || !strings.HasPrefix(cookies[0], "immich_shared_link_token=") {
		t.Errorf("Set-Cookie = %q", cookies)
	}
	if w.Header().Get("X-Powered-By") != "" {
		t.Error("X-Powered-By not removed")
	}
}

func TestRateLimit(t *testing.T) {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"message":"Invalid share key"}`)
	}
	p := newTestProxy(t, up, func(c *Config) { c.FailLimit = 3 })
	now := time.Now()
	p.limiter.now = func() time.Time { return now }

	guess := "/api/shared-links/me?key=" + strings.Repeat("A", 67)
	for i := 0; i < 3; i++ {
		if w := do(p, get("/api/shared-links/me?key="+strings.Repeat("A", 66)+strconv.Itoa(i))); w.Code != 401 {
			t.Fatalf("attempt %d: got %d", i, w.Code)
		}
	}
	if w := do(p, get(guess)); w.Code != http.StatusTooManyRequests {
		t.Fatalf("after limit: got %d", w.Code)
	}
	other := get(guess)
	other.RemoteAddr = "198.51.100.1:1"
	if w := do(p, other); w.Code != 401 {
		t.Errorf("other IP: got %d", w.Code)
	}
	now = now.Add(minBlock)
	if w := do(p, get(guess)); w.Code != 401 {
		t.Errorf("after block: got %d", w.Code)
	}
}

// Requests the proxy refuses without asking Immich test nothing, so they don't
// count. Those Immich refuses do.
func TestOnlyImmichRefusalsCount(t *testing.T) {
	up := passwordUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.FailLimit = 2 })
	for i := range 5 {
		for _, c := range []struct {
			target string
			want   int
		}{
			{"/wp-login.php", 404},
			{"/api/users/me", 404},
			{"/api/shared-links/me", 401}, // no key
			{"/api/shared-links/me?key=short", 400},
			{"/api/assets/" + testAsset + "?new=1&key=" + testKey, 400},
		} {
			if w := do(p, get(c.target)); w.Code != c.want {
				t.Fatalf("%s, round %d: got %d, want %d", c.target, i, w.Code, c.want)
			}
		}
	}
	if n := up.count(); n != 0 {
		t.Errorf("%d refused requests reached upstream", n)
	}
	do(p, get(cookieTargets["shared-links/me"]))                 // refused by Immich
	do(p, get("/api/assets/"+testAsset+"?key="+testKey[1:]+"A")) // refused by the share check
	if w := do(p, get("/api/server/config")); w.Code != http.StatusTooManyRequests {
		t.Errorf("after two denials: got %d, want 429", w.Code)
	}
}

func TestClientIP(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, nil)
	cases := []struct{ remote, xff, want string }{
		{"203.0.113.7:1", "1.2.3.4", "203.0.113.7"},        // untrusted remote: ignore XFF
		{"127.0.0.1:1", "1.2.3.4", "1.2.3.4"},              // trusted: use XFF
		{"127.0.0.1:1", "6.6.6.6, 1.2.3.4", "1.2.3.4"},     // rightmost untrusted wins
		{"127.0.0.1:1", "1.2.3.4, 127.0.0.1", "1.2.3.4"},   // skip trusted hops
		{"127.0.0.1:1", "", "127.0.0.1"},                   // no XFF
		{"[::1]:1", "2001:db8::1", "2001:db8::1"},          // IPv6
		{"127.0.0.1:1", "garbage, 1.2.3.4", "1.2.3.4"},     // stop at garbage only if reached
		{"127.0.0.1:1", "1.2.3.4, garbage", "127.0.0.1"},   // unparsable hop: fall back
		{"127.0.0.1:1", "6.6.6.6, 1.2.3.4:555", "1.2.3.4"}, // with a port
		{"127.0.0.1:1", "[2001:db8::1]:555", "2001:db8::1"},
		{"127.0.0.1:1", "[2001:db8::1]", "2001:db8::1"},
	}
	for _, c := range cases {
		r := get("/")
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := p.clientIP(r); got != c.want {
			t.Errorf("remote %s xff %q: got %s, want %s", c.remote, c.xff, got, c.want)
		}
	}
}

func TestForwardedHeaders(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, nil)
	r := get("/api/server/config")
	r.RemoteAddr = "127.0.0.1:1"
	r.Host = "internal"
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "photos.example.com")
	do(p, r)
	h := up.last(t).header
	if h.Get("X-Forwarded-For") != "1.2.3.4" || h.Get("X-Forwarded-Proto") != "https" || h.Get("X-Forwarded-Host") != "photos.example.com" {
		t.Errorf("forwarded headers = %v %v %v", h.Get("X-Forwarded-For"), h.Get("X-Forwarded-Proto"), h.Get("X-Forwarded-Host"))
	}

	// Only the entry added by the nearest proxy counts.
	for _, c := range []struct {
		proto, host []string
		wantProto   string
		wantHost    string
	}{
		{[]string{"http, https"}, []string{"evil.example, photos.example.com"}, "https", "photos.example.com"},
		{[]string{"https", "http"}, []string{"evil.example", "photos.example.com:8443"}, "http", "photos.example.com:8443"},
		{[]string{"https,"}, []string{"[2001:db8::1]:443"}, "https", "[2001:db8::1]:443"},
		{[]string{"gopher"}, []string{"photos.example.com, bad host"}, "http", "internal"},
		{nil, []string{"x/y"}, "http", "internal"},
	} {
		r = get("/api/server/config")
		r.RemoteAddr = "127.0.0.1:1"
		r.Host = "internal"
		for _, v := range c.proto {
			r.Header.Add("X-Forwarded-Proto", v)
		}
		for _, v := range c.host {
			r.Header.Add("X-Forwarded-Host", v)
		}
		do(p, r)
		h = up.last(t).header
		if got := h.Values("X-Forwarded-Proto"); len(got) != 1 || got[0] != c.wantProto {
			t.Errorf("proto %q: forwarded %q, want %q", c.proto, got, c.wantProto)
		}
		if got := h.Values("X-Forwarded-Host"); len(got) != 1 || got[0] != c.wantHost {
			t.Errorf("host %q: forwarded %q, want %q", c.host, got, c.wantHost)
		}
	}

	r = get("/api/server/config") // untrusted remote: spoofed headers ignored
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	r.Header.Set("X-Forwarded-Proto", "https")
	do(p, r)
	h = up.last(t).header
	if h.Get("X-Forwarded-For") != "203.0.113.7" || h.Get("X-Forwarded-Proto") != "http" {
		t.Errorf("spoofed forwarded headers passed: %v %v", h.Get("X-Forwarded-For"), h.Get("X-Forwarded-Proto"))
	}
}

type formPart struct{ name, filename, value string }

// uploadForm is what the web UI sends for one file.
func uploadForm(file string) []formPart {
	return []formPart{
		{"fileCreatedAt", "", "2024-01-01T00:00:00.000Z"},
		{"fileModifiedAt", "", "2024-01-01T00:00:00.000Z"},
		{"isFavorite", "", "false"},
		{"assetData", "Fée \"1\".jpg", file},
	}
}

func uploadRequest(t *testing.T, parts []formPart) *http.Request {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	for _, f := range parts {
		var w io.Writer
		var err error
		if f.filename != "" {
			w, err = mw.CreateFormFile(f.name, f.filename)
		} else {
			w, err = mw.CreateFormField(f.name)
		}
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, f.value)
	}
	mw.Close()
	return post("/api/assets?key="+testKey, mw.FormDataContentType(), b.String())
}

func TestUpload(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.AllowUpload = true })
	file := strings.Repeat("data\r\n--", 50_000)
	if w := do(p, uploadRequest(t, uploadForm(file))); w.Code != 200 {
		t.Fatalf("upload: got %d %s", w.Code, w.Body)
	}
	s := up.last(t)
	r := post("/", s.header.Get("Content-Type"), s.body)
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		t.Fatal(err)
	}
	if len(r.MultipartForm.Value) != 3 || r.FormValue("isFavorite") != "false" {
		t.Errorf("fields = %v", r.MultipartForm.Value)
	}
	f, h, err := r.FormFile("assetData")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(f); string(got) != file || h.Filename != "Fée \"1\".jpg" {
		t.Errorf("file %q changed: %d bytes, want %d", h.Filename, len(got), len(file))
	}

	if w := do(p, post("/api/assets?key="+testKey, "application/json", "{}")); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("non-multipart upload: got %d", w.Code)
	}
}

func TestUploadRejected(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.AllowUpload = true; c.FailLimit = 0 })
	with := func(extra ...formPart) []formPart { return append(extra, uploadForm("data")...) }
	cases := []struct {
		name  string
		parts []formPart
	}{
		{"sidecar", with(formPart{"sidecarData", "a.xmp", "<x/>"})},
		{"visibility", with(formPart{"visibility", "", "hidden"})},
		{"filename", with(formPart{"filename", "", "b.jpg"})},
		{"live photo", with(formPart{"livePhotoVideoId", "", testAsset})},
		{"metadata", with(formPart{"metadata", "", "[]"})},
		{"unknown field", with(formPart{"foo", "", "1"})},
		{"repeated field", with(formPart{"isFavorite", "", "false"})},
		{"no file", uploadForm("")[:3]},
		{"no dates", uploadForm("data")[2:]},
		{"long file name", append(uploadForm("")[:3], formPart{"assetData", strings.Repeat("a", 1025), "data"})},
		{"no file name", append(uploadForm("")[:3], formPart{"assetData", "", "data"})},
		{"bad date", append([]formPart{{"fileCreatedAt", "", "yesterday"}}, uploadForm("data")[1:]...)},
		{"favorite", append([]formPart{{"isFavorite", "", "true"}}, uploadForm("data")...)},
		{"huge field", with(formPart{"fileCreatedAt", "", strings.Repeat("1", 1<<20)})},
	}
	for _, c := range cases {
		if w := do(p, uploadRequest(t, c.parts)); w.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d", c.name, w.Code)
		}
	}
	if n := up.countPath("/api/assets"); n != 0 {
		t.Errorf("%d rejected uploads reached upstream", n)
	}
}

func TestUploadAccepted(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.AllowUpload = true })
	long := strings.Repeat("\u5199", 251) + ".jpg" // 255 characters, 757 bytes
	for name, parts := range map[string][]formPart{
		"no isFavorite":  append(uploadForm("")[:2], formPart{"assetData", "a.jpg", "data"}),
		"long file name": append(uploadForm("")[:3], formPart{"assetData", long, "data"}),
	} {
		if w := do(p, uploadRequest(t, parts)); w.Code != 200 {
			t.Errorf("%s: got %d %s", name, w.Code, w.Body)
		}
	}
}

func TestUploadChecksumHeader(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.AllowUpload = true })
	r := uploadRequest(t, uploadForm("data"))
	r.Header.Set("X-Immich-Checksum", "2jmj7l5rSw0yVb/vlWAYkK/YBwk=")
	if w := do(p, r); w.Code != http.StatusBadRequest {
		t.Errorf("got %d", w.Code)
	}
	if n := up.countPath("/api/assets"); n != 0 {
		t.Error("request reached upstream")
	}
}

// Rejections that a changed web UI would cause are logged as drift.
func TestUploadDrift(t *testing.T) {
	form := uploadForm("data")
	for _, c := range []struct {
		name  string
		parts []formPart
		drift bool
	}{
		{"missing date", form[1:], true},
		{"date after the file", []formPart{form[0], form[3], form[1]}, true},
		{"isFavorite after the file", []formPart{form[0], form[1], form[3], form[2]}, true},
		{"unknown field after the file", append(uploadForm("data"), formPart{"foo", "", "1"}), true},
		{"no file", form[:3], true},
		{"sidecar", append([]formPart{{"sidecarData", "a.xmp", "<x/>"}}, form...), false},
		{"sidecar after the file", append(uploadForm("data"), formPart{"sidecarData", "a.xmp", "<x/>"}), false},
	} {
		up := newUpstream(t)
		p, logs := newLoggedProxy(t, up, func(c *Config) { c.AllowUpload = true })
		if w := do(p, uploadRequest(t, c.parts)); w.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d", c.name, w.Code)
		}
		if got := strings.Contains(logs.String(), driftMsg); got != c.drift {
			t.Errorf("%s: logged as drift: %v, want %v\n%s", c.name, got, c.drift, logs.String())
		}
	}
}

// Problems found only while the file is being forwarded abort the upstream
// request, so Immich never sees a complete upload.
func TestUploadCutOff(t *testing.T) {
	const limit = 1 << 20
	truncated := func(t *testing.T) *http.Request {
		r := uploadRequest(t, uploadForm(strings.Repeat("a", 1000)))
		b, _ := io.ReadAll(r.Body)
		return post("/api/assets?key="+testKey, r.Header.Get("Content-Type"), string(b[:len(b)-200]))
	}
	cases := []struct {
		name string
		req  func(t *testing.T) *http.Request
		want int
	}{
		{"at the limit", func(t *testing.T) *http.Request { return uploadRequest(t, uploadForm(strings.Repeat("a", limit))) }, 200},
		{"too large", func(t *testing.T) *http.Request {
			return uploadRequest(t, uploadForm(strings.Repeat("a", limit+1)))
		}, 413},
		{"too large, declared", func(t *testing.T) *http.Request {
			return uploadRequest(t, uploadForm(strings.Repeat("a", 2*limit)))
		}, 413},
		{"too large, chunked", func(t *testing.T) *http.Request {
			r := uploadRequest(t, uploadForm(strings.Repeat("a", 2*limit)))
			r.ContentLength = -1
			return r
		}, 413},
		{"sidecar after the file", func(t *testing.T) *http.Request {
			return uploadRequest(t, append(uploadForm("data"), formPart{"sidecarData", "a.xmp", "<x/>"}))
		}, 400},
		{"truncated", truncated, 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var complete atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, err := io.Copy(io.Discard, r.Body)
				if r.URL.Path == "/api/assets" && err == nil {
					complete.Store(true)
				}
			}))
			defer srv.Close()
			p := newTestProxy(t, &upstream{Server: srv}, func(c *Config) { c.AllowUpload = true; c.MaxUpload = limit; c.FailLimit = 1 })
			if w := do(p, c.req(t)); w.Code != c.want {
				t.Errorf("got %d, want %d", w.Code, c.want)
			}
			if got := complete.Load(); got != (c.want == 200) {
				t.Errorf("complete upload reached upstream: %v", got)
			}
			if c.want == 413 {
				if w := do(p, get("/api/shared-links/me?key="+testKey)); w.Code != 200 {
					t.Errorf("locked out after a large file: got %d", w.Code)
				}
			}
		})
	}
}

func TestUploadDefaultLimit(t *testing.T) {
	up := newUpstream(t)
	for _, c := range []struct {
		name   string
		mutate func(*Config)
		length int64
		want   int
	}{
		{"below the default", func(c *Config) {}, 9 << 30, 200},
		{"above the default", func(c *Config) {}, 11 << 30, 413},
		{"no limit", func(c *Config) { c.MaxUpload = 0 }, 1 << 50, 200},
	} {
		p := newTestProxy(t, up, func(cfg *Config) { cfg.AllowUpload = true; c.mutate(cfg) })
		r := uploadRequest(t, uploadForm("data"))
		r.ContentLength = c.length
		if w := do(p, r); w.Code != c.want {
			t.Errorf("%s: got %d, want %d", c.name, w.Code, c.want)
		}
	}
}

func TestUploadLogMode(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.AllowUpload = true; c.LogOnly = true })
	for _, parts := range [][]formPart{
		uploadForm(strings.Repeat("a", 200_000)),
		append([]formPart{{"visibility", "", "hidden"}}, uploadForm(strings.Repeat("a", 200_000))...),
	} {
		r := uploadRequest(t, parts)
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		do(p, r)
		if up.last(t).body != string(b) {
			t.Error("body changed in log-only mode")
		}
	}
}

func TestRedactURL(t *testing.T) {
	for _, raw := range []string{
		"/share/" + testKey + "?key=" + testKey + "&size=preview",
		"/api/users/me?apiKey=SECRET&sessionKey=SECRET",
		"/api/albums/" + testAlbum + "?slug=SECRET",
		"/s/SECRET/photos/" + testAsset,
		"/share//" + testKey, "/Share/" + testKey, "/x/share/" + testKey, "/S//SECRET",
		"/api/albums?Key=" + testKey,
		"/api/shared-links/login?key=" + testKey + "&password=SECRET",
	} {
		u, _ := url.Parse(raw)
		got := redactURL(u)
		if strings.Contains(got, testKey) || strings.Contains(got, "SECRET") {
			t.Errorf("%s: not redacted: %s", raw, got)
		}
	}
}

// A client that sends an API key and is rate limited must not get the key
// logged: that log line is written before credentials are stripped.
func TestRateLimitLogRedacted(t *testing.T) {
	up := newUpstream(t)
	p, buf := newLoggedProxy(t, up, func(c *Config) { c.FailLimit = 1 })
	p.limiter.fail(testIP, attempt{})
	if w := do(p, get("/api/nope?apiKey=SECRET")); w.Code != http.StatusTooManyRequests {
		t.Fatalf("got %d, want 429", w.Code)
	}
	if strings.Contains(buf.String(), "SECRET") {
		t.Errorf("API key logged:\n%s", buf.String())
	}
}

// For a share without a password, the cookie must not reach the cache key,
// or varying it would force a new upstream check on every request.
func TestShareCheckIgnoresCookieWithoutPassword(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, nil)
	for i := range 5 {
		r := get("/api/assets/" + testAsset + "?key=" + testKey)
		r.Header.Set("Cookie", sharedLinkCookie+"=junk"+strconv.Itoa(i))
		if w := do(p, r); w.Code != 200 {
			t.Fatalf("request %d: got %d", i, w.Code)
		}
	}
	if n := up.countPath("/api/shared-links/me"); n != 1 {
		t.Errorf("share checks = %d, want 1", n)
	}
	up.mu.Lock()
	defer up.mu.Unlock()
	for _, r := range up.reqs {
		if r.path == "/api/shared-links/me" && r.header.Get("Cookie") != "" {
			t.Errorf("share check sent cookie %q", r.header.Get("Cookie"))
		}
	}
}

// Wrong cookies for a password share each count as a failure.
func TestShareCheckWrongCookiesRateLimited(t *testing.T) {
	up := passwordUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.FailLimit = 3 })
	for i := range 5 {
		r := get("/api/assets/" + testAsset + "?key=" + testKey)
		r.Header.Set("Cookie", sharedLinkCookie+"=junk"+strconv.Itoa(i))
		do(p, r)
	}
	if n := up.countPath("/api/shared-links/me"); n > 4 {
		t.Errorf("share checks = %d, want at most 4 (one without cookie, three with)", n)
	}
	r := get("/api/assets/" + testAsset + "?key=" + testKey)
	r.Header.Set("Cookie", sharedLinkCookie+"=good")
	if w := do(p, r); w.Code != http.StatusTooManyRequests {
		t.Errorf("after wrong cookies: got %d, want 429", w.Code)
	}
}

func TestHeadKeepsContentLength(t *testing.T) {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "11")
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, `{"ok":true}`)
		}
	}
	p := newTestProxy(t, up, nil)
	r := httptest.NewRequest(http.MethodHead, "/api/assets/"+testAsset+"?key="+testKey, nil)
	r.RemoteAddr = "203.0.113.7:5555"
	w := do(p, r)
	// Immich's length is of the unscrubbed body, so it must not be passed on.
	if w.Code != 200 || w.Header().Get("Content-Length") != "" {
		t.Errorf("HEAD: got %d, Content-Length %q, want 200, none", w.Code, w.Header().Get("Content-Length"))
	}
}

// Immich validates the key or slug of a share entry page itself. Its 404s
// must count, or slugs could be guessed without limit.
func TestShareEntryPage404sRateLimited(t *testing.T) {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
	}
	p := newTestProxy(t, up, func(c *Config) { c.FailLimit = 3; c.AllowSlugs = true })

	// Deep links and query strings get a 404 from Immich even for valid
	// shares, so they don't count.
	for range 5 {
		do(p, get("/share/"+testKey+"/photos/"+testAsset))
		do(p, get("/share/"+testKey+"?x=1"))
	}
	if w := do(p, get("/api/server/config")); w.Code != 404 {
		t.Fatalf("deep links counted as failures: got %d", w.Code)
	}

	for i := range 3 {
		do(p, get("/s/guess"+strconv.Itoa(i)))
	}
	if w := do(p, get("/s/another")); w.Code != http.StatusTooManyRequests {
		t.Errorf("after slug guesses: got %d, want 429", w.Code)
	}
}

// ReverseProxy removes unparsable query parameters, so without a check, these
// would reach Immich as guesses that held no place in the failure limit.
func TestMalformedQueryRejected(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.AllowSlugs = true })
	for _, path := range []string{"/s/guess", "/share/" + testKey, "/api/server/config"} {
		for _, query := range []string{";", "a;b", "%zz"} {
			r := get(path)
			r.URL.RawQuery = query
			if w := do(p, r); w.Code != http.StatusBadRequest {
				t.Errorf("%s?%s: status %d, want 400", path, query, w.Code)
			}
		}
	}
	if n := up.count(); n != 0 {
		t.Errorf("%d requests reached Immich", n)
	}
}

// A malformed query is forwarded in log-only mode, and the response must still
// be scrubbed.
func TestMalformedQueryScrubbedInLogMode(t *testing.T) {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"email":"user@example.com"}`)
	}
	p := newTestProxy(t, up, func(c *Config) { c.LogOnly = true })
	r := get("/api/albums/" + testAlbum)
	r.URL.RawQuery = "key=" + testKey + "&a;b"
	if body := do(p, r).Body.String(); strings.Contains(body, "user@") {
		t.Errorf("response not scrubbed: %s", body)
	}
}

func TestRateLimitIPv6Prefix(t *testing.T) {
	up := passwordUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.FailLimit = 3 })
	for i := range 3 {
		r := get("/api/shared-links/me?key=" + testKey + strconv.Itoa(i))
		r.RemoteAddr = "[2001:db8:1:2::" + strconv.Itoa(i+1) + "]:1"
		do(p, r)
	}
	r := get("/api/server/config")
	r.RemoteAddr = "[2001:db8:1:2:ffff::9]:1"
	if w := do(p, r); w.Code != http.StatusTooManyRequests {
		t.Errorf("same /64: got %d, want 429", w.Code)
	}
	r = get("/api/server/config")
	r.RemoteAddr = "[2001:db8:1:3::1]:1"
	if w := do(p, r); w.Code != 200 {
		t.Errorf("other /64: got %d, want 200", w.Code)
	}
}

// A burst sent before Immich has answered any of it must not get more
// guesses through than the limit.
func TestRateLimitConcurrentGuesses(t *testing.T) {
	const limit, burst = 5, 50
	cases := []struct {
		name, path string
		request    func(i int) *http.Request
	}{
		{"login", "/api/shared-links/login", func(i int) *http.Request {
			return post("/api/shared-links/login?key="+testKey, "application/json", `{"password":"guess`+strconv.Itoa(i)+`"}`)
		}},
		{"cookie on shared-links/me", "/api/shared-links/me", func(i int) *http.Request {
			r := get("/api/shared-links/me?key=" + testKey)
			r.Header.Set("Cookie", sharedLinkCookie+"=guess"+strconv.Itoa(i))
			return r
		}},
		{"cookie on content", "/api/shared-links/me", func(i int) *http.Request {
			r := get("/api/assets/" + testAsset + "?key=" + testKey)
			r.Header.Set("Cookie", sharedLinkCookie+"=guess"+strconv.Itoa(i))
			return r
		}},
		{"slug page", "/s/", func(i int) *http.Request {
			return get("/s/guess" + strconv.Itoa(i))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			up := newUpstream(t)
			var mu sync.Mutex
			guesses := 0
			release := make(chan struct{})
			up.respond = func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, c.path) && (r.Method == http.MethodPost || r.Header.Get("Cookie") != "" || c.path == "/s/") {
					mu.Lock()
					guesses++
					mu.Unlock()
					<-release
				}
				if c.path == "/s/" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
			}
			p := newTestProxy(t, up, func(cfg *Config) { cfg.FailLimit = limit; cfg.AllowSlugs = true })
			var wg sync.WaitGroup
			for i := range burst {
				wg.Add(1)
				go func() {
					defer wg.Done()
					do(p, c.request(i))
				}()
			}
			time.Sleep(200 * time.Millisecond)
			close(release)
			wg.Wait()
			if guesses > limit {
				t.Errorf("%d guesses reached upstream, limit is %d", guesses, limit)
			}
			if w := do(p, c.request(burst)); w.Code != http.StatusTooManyRequests {
				t.Errorf("after the burst: got %d, want 429", w.Code)
			}
		})
	}
}

// Successful requests give their place back, and content requests only need
// one while the share check is running.
func TestConcurrentRequestsNotLimited(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.FailLimit = 5 })
	for range 20 {
		if w := do(p, get("/api/shared-links/me?key="+testKey)); w.Code != http.StatusOK {
			t.Fatalf("shared-links/me: got %d", w.Code)
		}
	}
	release := make(chan struct{})
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/shared-links/me" {
			<-release
		}
		w.WriteHeader(http.StatusOK)
	}
	const n = 50
	codes := make(chan int, n)
	for range n {
		go func() { codes <- do(p, get("/api/assets/"+testAsset+"/thumbnail?key="+testKey)).Code }()
	}
	time.Sleep(200 * time.Millisecond)
	close(release)
	for range n {
		if code := <-codes; code != http.StatusOK {
			t.Errorf("thumbnail: got %d", code)
		}
	}
}

// A request gives its place back once the share check passes, not when the
// download ends. With the check cache off, every download is checked and
// takes a place, so slow ones would otherwise use up the limit.
func TestSlowDownloadsNotLimited(t *testing.T) {
	const limit = 5
	up := newUpstream(t)
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/shared-links/me" {
			started <- struct{}{}
			<-release
		}
		w.WriteHeader(http.StatusOK)
	}
	p := newTestProxy(t, up, func(c *Config) { c.FailLimit = limit; c.ShareCheckTTL = 0 })
	codes := make(chan int, 2*limit)
	for i := range 2 * limit {
		go func() { codes <- do(p, get("/api/assets/"+testAsset+"/original?key="+testKey)).Code }()
		select {
		case <-started:
		case code := <-codes:
			t.Fatalf("download %d: got %d while earlier ones were running", i, code)
		}
	}
}

func withTokens(r *http.Request, sep string, tokens ...string) *http.Request {
	r.Header.Set("Cookie", sharedLinkCookie+"="+strings.Join(tokens, sep))
	return r
}

func numbered(prefix string, n int) []string {
	var s []string
	for i := range n {
		s = append(s, prefix+strconv.Itoa(i))
	}
	return s
}

// The routes on which a share cookie is tested.
var cookieTargets = map[string]string{
	"shared-links/me": "/api/shared-links/me?key=" + testKey,
	"content":         "/api/assets/" + testAsset + "?key=" + testKey,
}

// countCookies returns how many requests with a share cookie reached Immich.
func countCookies(up *upstream) int {
	up.mu.Lock()
	defer up.mu.Unlock()
	n := 0
	for _, r := range up.reqs {
		if r.header.Get("Cookie") != "" {
			n++
		}
	}
	return n
}

// A cookie with more guesses than the limit is not tested, and blocks the IP.
func TestPackedCookieLocksOut(t *testing.T) {
	for name, target := range cookieTargets {
		for _, sep := range []string{",", "%2C", "%2c", "; " + sharedLinkCookie + "="} {
			t.Run(name+" "+sep, func(t *testing.T) {
				up := passwordUpstream(t)
				p := newTestProxy(t, up, func(c *Config) { c.FailLimit = 5 })
				if w := do(p, withTokens(get(target), sep, numbered("guess", 6)...)); w.Code != http.StatusTooManyRequests {
					t.Errorf("packed cookie: got %d, want 429", w.Code)
				}
				if n := countCookies(up); n != 0 {
					t.Errorf("%d packed cookies reached upstream", n)
				}
				if w := do(p, get("/api/server/config")); w.Code != http.StatusTooManyRequests {
					t.Errorf("afterwards: got %d, want 429", w.Code)
				}
			})
		}
	}
}

// Each token in a denied cookie is a failure, but only the first time.
func TestCookieTokensCounted(t *testing.T) {
	for name, target := range cookieTargets {
		t.Run(name, func(t *testing.T) {
			p := newTestProxy(t, passwordUpstream(t), func(c *Config) { c.FailLimit = 10 })
			failures := func() int { return p.limiter.limit - p.limiter.room(p.limiter.entries["203.0.113.7"]) }
			do(p, withTokens(get(target), ",", numbered("a", 4)...))
			if n := failures(); n != 4 {
				t.Errorf("four tokens: %d failures, want 4", n)
			}
			do(p, withTokens(get(target), ",", numbered("a", 4)...))
			if n := failures(); n != 4 {
				t.Errorf("same tokens again: %d failures, want 4", n)
			}
			do(p, withTokens(get(target), ",", numbered("a", 6)...))
			if n := failures(); n != 6 {
				t.Errorf("two new tokens: %d failures, want 6", n)
			}
			// Known tokens don't make a new key, or a new mix of them, free.
			do(p, withTokens(get(strings.Replace(target, testKey, testKey+"A", 1)), ",", numbered("a", 6)...))
			do(p, withTokens(get(target), ",", numbered("a", 5)...))
			if n := failures(); n != 8 {
				t.Errorf("new key, then new mix of tokens: %d failures, want 8", n)
			}
			if len(p.limiter.pending) != 0 {
				t.Errorf("places not released: %v", p.limiter.pending)
			}
		})
	}
}

// Tokens for other shares cost nothing while the request succeeds, and only
// one failure when it is refused for another reason.
func TestCookieTokensFreeOnSuccess(t *testing.T) {
	up := newUpstream(t)
	status := http.StatusOK
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/shared-links/me" {
			if !strings.Contains(r.Header.Get("Cookie"), "good") {
				w.WriteHeader(http.StatusUnauthorized)
			}
			return
		}
		w.WriteHeader(status)
	}
	p := newTestProxy(t, up, func(c *Config) { c.FailLimit = 6; c.ShareCheckTTL = 0 })
	tokens := append(numbered("other", 4), "good")
	for range 10 {
		for name, target := range cookieTargets {
			if w := do(p, withTokens(get(target), "%2C", tokens...)); w.Code != http.StatusOK {
				t.Fatalf("%s: got %d", name, w.Code)
			}
		}
	}
	if e := p.limiter.entries["203.0.113.7"]; e != nil && p.limiter.room(e) != p.limiter.limit {
		t.Error("successful requests counted as failures")
	}
	status = http.StatusBadRequest
	do(p, withTokens(get(cookieTargets["content"]), ",", tokens...))
	if n := p.limiter.limit - p.limiter.room(p.limiter.entries["203.0.113.7"]); n != 1 {
		t.Errorf("bad asset ID: %d failures, want 1", n)
	}
}

// Forms that would hide the number of tokens from the proxy.
func TestMalformedShareCookieStripped(t *testing.T) {
	for _, v := range []string{
		`j:"a\u002cb"`, `j%3A%22a%5Cu002cb%22`, "a%252Cb", `"a,b"`, "a%2", "a%00b", "a b",
	} {
		up := newUpstream(t)
		p := newTestProxy(t, up, nil)
		do(p, withTokens(get(cookieTargets["shared-links/me"]), "", v))
		if got := up.last(t).header.Get("Cookie"); got != "" {
			t.Errorf("%s: forwarded as %q", v, got)
		}
	}
	// As Immich sets it.
	up := newUpstream(t)
	do(newTestProxy(t, up, nil), withTokens(get(cookieTargets["shared-links/me"]), "%2C", "aB%2B%2F9%3D", "c%3D"))
	if got, want := up.last(t).header.Get("Cookie"), sharedLinkCookie+"=aB%2B%2F9%3D%2Cc%3D"; got != want {
		t.Errorf("valid cookie: got %q, want %q", got, want)
	}
}

// Immich's ETag on a JSON response is a hash of the unscrubbed body.
func TestETagHidden(t *testing.T) {
	const tag = `"c4-TDvYSTRJ4tOsHx4ofHOAyvvoppw"`
	up := newUpstream(t)
	contentType := "application/json; charset=utf-8"
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", tag)
		w.Header().Set("Content-Type", contentType)
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = io.WriteString(w, `{"email":"a@example.com"}`)
	}
	p := newTestProxy(t, up, nil)
	request := func(method, path string) *httptest.ResponseRecorder {
		r := get("/api/" + path + "?key=" + testKey)
		r.Method = method
		r.Header.Set("If-None-Match", tag)
		return do(p, r)
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, path := range []string{"shared-links/me", "albums/" + testAlbum, "assets/" + testAsset} {
			w := request(method, path)
			if w.Code != http.StatusOK || w.Header().Get("ETag") != "" {
				t.Errorf("%s %s: got %d, ETag %q", method, path, w.Code, w.Header().Get("ETag"))
			}
		}
	}

	// Files aren't rewritten, so browsers can still revalidate them.
	contentType = "image/webp"
	for _, path := range []string{"thumbnail", "original", "video/playback"} {
		w := request(http.MethodGet, "assets/"+testAsset+"/"+path)
		if w.Code != http.StatusNotModified || w.Header().Get("ETag") != tag {
			t.Errorf("%s: got %d, ETag %q", path, w.Code, w.Header().Get("ETag"))
		}
	}
}

// Other spellings of an API path that Immich accepts.
func TestAPIPathSpellings(t *testing.T) {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"originalPath":"/srv/secret/a.jpg","email":"a@example.com"}`)
	}
	logOnly := newTestProxy(t, up, func(c *Config) { c.LogOnly = true })
	enforce := newTestProxy(t, up, nil)
	for _, path := range []string{
		"/API/assets/" + testAsset,
		"/Api/server/config",
		"/api/assets/" + strings.Replace(testAsset, "-", "%2D", 1),
	} {
		w := do(logOnly, get(path+"?key="+testKey))
		if b := w.Body.String(); w.Code != http.StatusOK || strings.Contains(b, "secret") || strings.Contains(b, "example.com") {
			t.Errorf("log-only %s: got %d %s", path, w.Code, b)
		}
		if w := do(enforce, get(path+"?key="+testKey)); w.Code != http.StatusNotFound {
			t.Errorf("enforce %s: got %d", path, w.Code)
		}
	}
}

func TestHexKeySpellingsShareCheck(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, nil)
	key := strings.Repeat("aBcDeF0123", 10)
	for _, k := range []string{key, strings.ToLower(key), strings.ToUpper(key)} {
		if w := do(p, get("/api/albums/"+testAlbum+"?key="+k)); w.Code != http.StatusOK {
			t.Fatalf("got %d", w.Code)
		}
		if got := up.last(t).rawQuery; got != "key="+strings.ToLower(key) {
			t.Errorf("forwarded %q", got)
		}
	}
	if n := up.countPath("/api/shared-links/me"); n != 1 {
		t.Errorf("%d share checks, want 1", n)
	}
	// Case matters in base64 keys.
	if got := canonShareKey(testKey); got != testKey {
		t.Errorf("base64 key changed to %q", got)
	}
}

// Another site's page must not be able to use up its visitors' failure limit.
func TestCrossSiteRefused(t *testing.T) {
	const badKey = "AAAAAAAAAAAAAAAAAAAA"
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.String(), badKey) {
			w.WriteHeader(map[bool]int{true: 401, false: 404}[strings.HasPrefix(r.URL.Path, "/api/")])
		}
	}
	p := newTestProxy(t, up, func(c *Config) { c.AllowSlugs = true })
	request := func(method, target, site, dest, purpose string) int {
		r := get(target)
		r.Method = method
		for name, v := range map[string]string{"Sec-Fetch-Site": site, "Sec-Fetch-Dest": dest, "Sec-Purpose": purpose} {
			if v != "" {
				r.Header.Set(name, v)
			}
		}
		return do(p, r).Code
	}

	for range p.cfg.FailLimit {
		for _, target := range []string{
			"/share/" + badKey, "/s/" + badKey,
			"/api/shared-links/me?key=" + badKey,
			"/api/assets/" + testAsset + "/thumbnail?key=" + badKey,
		} {
			if strings.HasPrefix(target, "/api/") {
				if got := request("GET", target, "cross-site", "document", ""); got != http.StatusForbidden {
					t.Fatalf("opening %s: got %d, want 403", target, got)
				}
			}
			for _, how := range [][3]string{
				{"GET", "image", ""}, {"GET", "iframe", ""}, {"GET", "empty", ""}, {"GET", "", ""},
				{"GET", "document", "prefetch"}, {"GET", "document", "prefetch;prerender"},
				{"POST", "document", ""},
			} {
				if got := request(how[0], target, "cross-site", how[1], how[2]); got != http.StatusForbidden {
					t.Fatalf("%v %s: got %d, want 403", how, target, got)
				}
			}
		}
	}
	if n := up.count(); n != 0 {
		t.Errorf("%d requests forwarded", n)
	}

	// The visitor isn't blocked, and links and the share page itself work.
	page, thumb := "/share/"+testKey, "/api/assets/"+testAsset+"/thumbnail?key="+testKey
	for _, c := range [][4]string{
		{page, "cross-site", "document", ""}, // a link on another site
		{page, "none", "document", ""},       // typed, or opened from an app
		{page, "none", "document", "prefetch"},
		{thumb, "same-origin", "image", ""},
		{thumb, "same-site", "image", ""},
		{thumb, "", "", ""},
		{"/favicon.ico", "cross-site", "image", ""}, // can't fail
	} {
		if got := request("GET", c[0], c[1], c[2], c[3]); got != http.StatusOK {
			t.Errorf("%v: got %d, want 200", c, got)
		}
	}

	// Opened links count, but only up to half of the limit, or another site
	// could block a visitor by opening many in a popup.
	before := up.count()
	for i := range 3 * p.cfg.FailLimit {
		request("GET", "/share/"+badKey+strconv.Itoa(i), "cross-site", "document", "")
	}
	if n, want := up.count()-before, p.cfg.FailLimit/2; n != want {
		t.Errorf("%d bad links forwarded, want %d", n, want)
	}
	if got := request("GET", page, "none", "document", ""); got != http.StatusOK {
		t.Errorf("own visit after bad links: got %d, want 200", got)
	}
	// A good link then needs a click, which comes from this site.
	r := get(page)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.Header.Set("Sec-Fetch-Dest", "document")
	w := do(p, r)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `<a href="`+page+`">Continue</a>`) {
		t.Errorf("good link after bad ones: got %d %q", w.Code, w.Body)
	}
	if got := request("GET", page, "same-origin", "document", ""); got != http.StatusOK {
		t.Errorf("continuing: got %d, want 200", got)
	}
	if len(p.limiter.pending) != 0 {
		t.Errorf("places not released: %v", p.limiter.pending)
	}
	// The limit still holds for clients that send other headers.
	for i := range p.cfg.FailLimit {
		request("GET", "/share/"+badKey+"x"+strconv.Itoa(i), "none", "document", "")
	}
	if got := request("GET", page, "none", "document", ""); got != http.StatusTooManyRequests {
		t.Errorf("after bad keys: got %d, want 429", got)
	}
}

// Share pages with longer URLs also load the web app, whose own requests would
// count bad keys and asset IDs. Another site may neither show nor open them.
func TestCrossSiteDeepLinks(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.AllowSlugs = true })
	open := func(target, site, dest string) *httptest.ResponseRecorder {
		r := get(target)
		r.Header.Set("Sec-Fetch-Site", site)
		r.Header.Set("Sec-Fetch-Dest", dest)
		return do(p, r)
	}
	for _, entry := range []string{"/share/" + testKey, "/s/trip"} {
		for tail, asset := range map[string]bool{
			"/": false, "?x": false, "?fbclid=1": false, "/photos": false, "/photos/": false, "/photos?x=1": false,
			"/" + testAsset: true, "/photos/" + testAsset: true, "/photos/" + testAsset + "/?x": true,
		} {
			target := entry + tail
			if w := open(target, "cross-site", "iframe"); w.Code != http.StatusForbidden {
				t.Errorf("%s in a frame: got %d, want 403", target, w.Code)
			}
			w := open(target, "cross-site", "document")
			if asset {
				path, _, _ := strings.Cut(target, "?")
				if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `<a href="`+path+`">Continue</a>`) {
					t.Errorf("%s: got %d %q, want a link to continue", target, w.Code, w.Body)
				}
			} else if w.Code != http.StatusFound || w.Header().Get("Location") != entry {
				t.Errorf("%s: got %d to %q, want a redirect to %s", target, w.Code, w.Header().Get("Location"), entry)
			}
			if n := up.count(); n != 0 {
				t.Fatalf("%s: %d requests forwarded", target, n)
			}
			for _, site := range []string{"none", "same-origin"} {
				if w := open(target, site, "document"); w.Code != http.StatusOK {
					t.Errorf("%s from %s: got %d, want 200", target, site, w.Code)
				}
			}
			up.mu.Lock()
			up.reqs = nil
			up.mu.Unlock()
		}
	}
	// A path that isn't a share page doesn't become a redirect.
	if w := open("/share/"+testKey+"/nope", "cross-site", "document"); w.Code != http.StatusNotFound {
		t.Errorf("unknown page: got %d, want 404", w.Code)
	}
}

func TestPagesNotFramed(t *testing.T) {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "img-src 'self'")
	}
	w := do(newTestProxy(t, up, nil), get("/share/"+testKey))
	if got := w.Header().Values("Content-Security-Policy"); !slices.Equal(got, []string{"img-src 'self'", "frame-ancestors 'self'"}) {
		t.Errorf("got policies %q", got)
	}
}

func TestUpstreamConnectionsReused(t *testing.T) {
	const clients, rounds = 40, 10
	var opened atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Millisecond)
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			opened.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	p := newTestProxy(t, &upstream{Server: srv}, nil)
	var wg sync.WaitGroup
	for range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range rounds {
				do(p, get("/favicon.ico"))
			}
		}()
	}
	wg.Wait()
	// A few more than one per client, since a connection may not be idle yet.
	if n := opened.Load(); n > 2*clients {
		t.Errorf("%d connections for %d requests from %d clients", n, clients*rounds, clients)
	}
}

// Bodies with very many small values are refused without decoding them.
func TestBodyMemory(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, nil)
	fill := func(head, item, tail string) string {
		return head + strings.Repeat(item, (7<<20)/len(item)) + tail
	}
	for name, c := range map[string]struct{ path, ct, body string }{
		"fields":      {"info", typeJSON, fill(`{"a":0`, `,"b":0`, `}`)},
		"IDs":         {"info", typeJSON, fill(`{"assetIds":[""`, `,""`, `]}`)},
		"nested":      {"info", typeJSON, fill(`{"assetIds":[`, `[`, ``)},
		"object":      {"info", typeJSON, fill(`{"albumId":{"a":0`, `,"b":0`, `}}`)},
		"form fields": {"archive", typeForm, fill("a", "&a", "")},
		"form IDs":    {"archive", typeForm, fill("assetIds=", ",", "")},
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		w := do(p, post("/api/download/"+c.path+"?key="+testKey, c.ct, c.body))
		runtime.ReadMemStats(&after)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", name, w.Code)
		}
		// Everything allocated, including garbage. Reading the body takes
		// several times its size, as its buffer grows.
		if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 80 {
			t.Errorf("%s: allocated %d MiB", name, mb)
		}
	}
}

// Slow clients can't make the proxy hold many large bodies, and don't get in
// the way of small ones or other clients.
func TestLargeBodiesLimited(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, nil)
	target := "/api/download/info?key=" + testKey
	small := `{"albumId":"` + testAlbum + `"}`
	large := small + strings.Repeat(" ", 2*smallBody)
	var wg sync.WaitGroup
	var pipes []*io.PipeWriter
	for range maxLargeBodies {
		pr, pw := io.Pipe()
		pipes = append(pipes, pw)
		r := post(target, typeJSON, "")
		r.Body, r.ContentLength = pr, int64(len(large))
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w := do(p, r); w.Code != http.StatusOK {
				t.Errorf("slow body: got %d, want 200", w.Code)
			}
		}()
		// Returns once more than smallBody has been read, so with the slot taken.
		if _, err := io.WriteString(pw, large[:smallBody+2]); err != nil {
			t.Fatal(err)
		}
	}
	other := post(target, typeJSON, large)
	other.RemoteAddr = "198.51.100.1:1"
	for what, c := range map[string]struct {
		r    *http.Request
		want int
	}{
		"one more":     {post(target, typeJSON, large), http.StatusTooManyRequests},
		"small":        {post(target, typeJSON, small), http.StatusOK},
		"other client": {other, http.StatusOK},
	} {
		if w := do(p, c.r); w.Code != c.want {
			t.Errorf("%s: got %d, want %d", what, w.Code, c.want)
		}
	}
	for _, pw := range pipes {
		_, _ = io.WriteString(pw, large[smallBody+2:])
		pw.Close()
	}
	wg.Wait()
	if len(p.largeBodies.used) != 0 {
		t.Errorf("slots not released: %v", p.largeBodies.used)
	}
	if w := do(p, post(target, typeJSON, large)); w.Code != http.StatusOK {
		t.Errorf("afterwards: got %d, want 200", w.Code)
	}
}

// A burst of links opened by another site can't pass its half of the limit.
func TestCrossSiteBurst(t *testing.T) {
	const limit = 10
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		w.WriteHeader(http.StatusNotFound)
	}
	p := newTestProxy(t, up, func(c *Config) { c.FailLimit = limit })
	var wg sync.WaitGroup
	for i := range 5 * limit {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := get("/share/" + testKey + strconv.Itoa(i))
			r.Header.Set("Sec-Fetch-Site", "cross-site")
			r.Header.Set("Sec-Fetch-Dest", "document")
			do(p, r)
		}()
	}
	wg.Wait()
	if n := up.count(); n > limit/2 {
		t.Errorf("%d links forwarded, want at most %d", n, limit/2)
	}
}

// A gallery left open when its share expires doesn't block its visitor, but
// other keys still count.
func TestRepeatedDenialCountsOnce(t *testing.T) {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(map[bool]int{true: 401, false: 404}[strings.HasPrefix(r.URL.Path, "/api/")])
	}
	p := newTestProxy(t, up, func(c *Config) { c.FailLimit = 3; c.AllowSlugs = true })
	for range 10 {
		for target, want := range map[string]int{
			"/api/assets/" + testAsset + "/thumbnail?key=" + testKey: 401,
			"/api/shared-links/me?key=" + testKey:                    401,
			"/share/" + testKey:                                      404,
			"/s/expired":                                             404,
			"/api/shared-links/me?slug=expired":                      401,
		} {
			if w := do(p, get(target)); w.Code != want {
				t.Fatalf("%s: got %d, want %d", target, w.Code, want)
			}
		}
	}
	do(p, get("/s/other"))
	if w := do(p, get("/s/expired")); w.Code != http.StatusTooManyRequests {
		t.Errorf("after a third key: got %d, want 429", w.Code)
	}
}

// Repeated passwords and asset IDs still count each time.
func TestRepeatedGuessesCount(t *testing.T) {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/shared-links/me" {
			w.WriteHeader(http.StatusBadRequest)
		}
	}
	for name, request := range map[string]func() *http.Request{
		"login": func() *http.Request {
			return post("/api/shared-links/login?key="+testKey, typeJSON, `{"password":"x"}`)
		},
		"asset": func() *http.Request { return get("/api/assets/" + testAsset + "?key=" + testKey) },
	} {
		p := newTestProxy(t, up, func(c *Config) { c.FailLimit = 3 })
		for range 3 {
			do(p, request())
		}
		if w := do(p, request()); w.Code != http.StatusTooManyRequests {
			t.Errorf("%s: got %d, want 429", name, w.Code)
		}
	}
}

// The proxy checks one of them, and Immich might use the other.
func TestKeyAndSlugRefused(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, func(c *Config) { c.AllowSlugs = true })
	for _, target := range []string{
		"/api/albums/" + testAlbum + "?key=" + testKey + "&slug=x",
		"/api/shared-links/me?slug=x&key=" + testKey,
	} {
		if w := do(p, get(target)); w.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", target, w.Code)
		}
	}
	if n := up.count(); n != 0 {
		t.Errorf("%d requests reached upstream", n)
	}
}

// Immich would add a file to the archive for each repeat.
func TestRepeatedAssetIDsRemoved(t *testing.T) {
	const other = "11111111-2222-4333-8444-555555555555"
	up := newUpstream(t)
	p := newTestProxy(t, up, nil)
	list := []string{testAsset, other, testAsset, strings.ToUpper(testAsset), other}
	wantJSON := `{"assetIds":["` + testAsset + `","` + other + `"]}`
	for _, c := range []struct{ path, contentType, body, want string }{
		{"archive", typeForm, "assetIds=" + strings.Join(list, ","), "assetIds=" + testAsset + "%2C" + other},
		{"archive", typeJSON, `{"assetIds":["` + strings.Join(list, `","`) + `"]}`, wantJSON},
		{"info", typeJSON, `{"assetIds":["` + strings.Join(list, `","`) + `"]}`, wantJSON},
	} {
		if w := do(p, post("/api/download/"+c.path+"?key="+testKey, c.contentType, c.body)); w.Code != 200 {
			t.Fatalf("%s %s: got %d", c.path, c.contentType, w.Code)
		}
		if got := up.last(t).body; got != c.want {
			t.Errorf("%s %s: forwarded %s, want %s", c.path, c.contentType, got, c.want)
		}
	}
}

// Credentials in trailers must not reach Immich, in log-only mode either.
func TestTrailersRemoved(t *testing.T) {
	for _, logOnly := range []bool{false, true} {
		var got http.Header
		up := newUpstream(t)
		up.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			if r.Method == http.MethodPost {
				got = r.Trailer
			}
		})
		p := newTestProxy(t, up, func(c *Config) { c.AllowUpload = true; c.LogOnly = logOnly })
		srv := httptest.NewServer(p)
		defer srv.Close()
		body := uploadStart() + "\r\n--" + testBoundary + "--\r\n"
		// A reader of unknown length is sent in chunks, which trailers need.
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/assets?key="+testKey, io.MultiReader(strings.NewReader(body)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "multipart/form-data; boundary="+testBoundary)
		req.Trailer = http.Header{"X-Api-Key": {"secret"}, "Cookie": {"immich_access_token=x"}}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 || len(got) != 0 {
			t.Errorf("log-only %v: status %d, trailers forwarded: %v", logOnly, resp.StatusCode, got)
		}
	}
}
