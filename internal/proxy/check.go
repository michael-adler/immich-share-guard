// Checks of a request against the allowlists, and removal of the credentials that
// a client must not send.

package proxy

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Credentials and other headers that are always removed from client requests.
// The share key headers are removed too: the web UI sends the key as a query
// parameter, and accepting only one form keeps validation unambiguous.
var strippedHeaders = []string{
	"Authorization",
	"Proxy-Authorization",
	"X-Api-Key",
	"X-Immich-User-Token",
	"X-Immich-Session-Token",
	"X-Immich-Share-Key",
	"X-Immich-Share-Slug",
	"Upgrade", // no websockets: the share page never opens one
}

// Query parameters that Immich treats as credentials. Always removed.
var strippedQuery = []string{"apiKey", "sessionKey"}

// verdict is the result of checking a request. A zero status means allowed.
type verdict struct {
	status int
	reason string
	// drift marks rejections that a legitimate web UI would cause after an
	// Immich API change: unknown parameters or fields on allowed routes,
	// invalid values, and share routes missing from the allowlist.
	drift bool
}

var allow = verdict{}

func reject(status int, reason string) verdict { return verdict{status: status, reason: reason} }
func drifted(status int, reason string) verdict {
	return verdict{status: status, reason: reason, drift: true}
}

// check validates a sanitized request, except for the contents of its body
// (see checkBody). It may replace the request's query with a canonical version.
func (p *Proxy) check(r *http.Request, info *reqInfo) verdict {
	path := r.URL.Path
	// Set before anything below can fail, because in log-only mode it decides
	// whether the response is scrubbed. Immich ignores case in route names, so
	// this does too. checkAPI still refuses anything but "/api/".
	first, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	info.api = strings.EqualFold(first, "api")
	if r.URL.RawPath != "" || strings.Contains(path, "//") || strings.Contains(path, "/.") ||
		strings.ContainsAny(path, "\\\x00") {
		return reject(http.StatusNotFound, "suspicious path")
	}
	// ReverseProxy removes query parameters it can't parse, so Immich would
	// get a different URL from the one checked here.
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return reject(http.StatusBadRequest, "malformed query string")
	}
	if info.api {
		// The share page never needs this. Otherwise other sites could use their
		// visitors' browsers to guess passwords.
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			return reject(http.StatusForbidden, "request from another site")
		}
		return p.checkAPI(r, info, q)
	}
	// Otherwise images, frames or prefetches on other sites could use up the
	// attempts at slugs, from the addresses of those sites' visitors.
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" &&
		(r.Header.Get("Sec-Fetch-Dest") != "document" || r.Header.Get("Sec-Purpose") != "") {
		return reject(http.StatusForbidden, "request from another site that doesn't open the page")
	}
	if v := p.checkWeb(r); v.status != 0 {
		return v
	}
	if isShareEntry(r.URL) {
		info.share = pageShare(r.URL)
	}
	return allow
}

func (p *Proxy) checkWeb(r *http.Request) verdict {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return reject(http.StatusMethodNotAllowed, "method not allowed on web path")
	}
	if hasBody(r) {
		return reject(http.StatusBadRequest, "unexpected body")
	}
	if !webPathAllowed(r.URL.Path, p.cfg.AllowSlugs) {
		return reject(http.StatusNotFound, "web path not allowed")
	}
	return allow
}

// unmatchedAPI classifies an API request that matches no allowed route.
func (p *Proxy) unmatchedAPI(method, rel string) verdict {
	if si := p.spec.Load(); si != nil {
		if srt := matchRoute(si.shareRoutes, method, rel); srt != nil {
			if reason, ok := excludedShareRoutes[srt.id()]; ok {
				return reject(http.StatusNotFound, "excluded share route "+srt.id()+": "+reason)
			}
			return drifted(http.StatusNotFound, "share route "+srt.id()+" is not in the allowlist")
		}
	}
	return reject(http.StatusNotFound, "API route not allowed")
}

func (p *Proxy) checkAPI(r *http.Request, info *reqInfo, q url.Values) verdict {
	rel := strings.TrimPrefix(r.URL.Path, "/api/")
	rt := matchRoute(p.routes, r.Method, rel)
	if rt == nil {
		return p.unmatchedAPI(r.Method, rel)
	}
	info.route = rt

	for _, name := range sortedKeys(q) {
		vals := q[name]
		if len(vals) != 1 {
			return reject(http.StatusBadRequest, "repeated query parameter "+strconv.Quote(name))
		}
		v := vals[0]
		switch name {
		case "key":
			if !vShareKey(v) {
				return reject(http.StatusBadRequest, "malformed share key")
			}
			// One spelling per key, so the share check is cached once.
			q.Set("key", canonShareKey(v))
		case "slug":
			if !p.cfg.AllowSlugs {
				return reject(http.StatusBadRequest, "slug access is disabled")
			}
			if !vSlug(v) {
				return reject(http.StatusBadRequest, "malformed slug")
			}
		default:
			if reason, ok := rt.deny[name]; ok {
				return reject(http.StatusBadRequest, "query parameter "+strconv.Quote(name)+" not allowed: "+reason)
			}
			val, ok := rt.query[name]
			if !ok {
				return drifted(http.StatusBadRequest, "unknown query parameter "+strconv.Quote(truncate(name, 40)))
			}
			if !val(v) {
				return drifted(http.StatusBadRequest, "invalid value for query parameter "+strconv.Quote(name))
			}
		}
	}
	for _, name := range rt.required {
		if q.Get(name) == "" {
			return drifted(http.StatusBadRequest, "missing query parameter "+strconv.Quote(name))
		}
	}
	if q.Has("key") && q.Has("slug") {
		// The share check tests one, and Immich might use the other.
		return reject(http.StatusBadRequest, "both key and slug")
	}
	if rt.access != accessPublic && q.Get("key") == "" && q.Get("slug") == "" {
		return reject(http.StatusUnauthorized, "missing share key")
	}
	for _, name := range sortedKeys(rt.denyHeaders) {
		if len(r.Header.Values(name)) > 0 {
			return reject(http.StatusBadRequest, "header "+name+" not allowed: "+rt.denyHeaders[name])
		}
	}
	for _, name := range sortedKeys(rt.headers) {
		if vs := r.Header.Values(name); len(vs) > 1 || (len(vs) == 1 && !rt.headers[name](vs[0])) {
			return drifted(http.StatusBadRequest, "invalid header "+name)
		}
	}

	if rt.body != bodyNone && r.Header.Get("Content-Encoding") != "" {
		return reject(http.StatusUnsupportedMediaType, "encoded request body")
	}
	if rt.body == bodyNone && hasBody(r) {
		return reject(http.StatusBadRequest, "unexpected body")
	}

	// Forward a canonical query string, so Immich parses exactly what was checked.
	r.URL.RawQuery = q.Encode()
	if rt.access != accessPublic {
		info.share = queryShare(q)
	}
	return allow
}

// sanitizeRequest removes every credential except the share key and the share
// cookie, and that one too if this proxy hasn't signed it (see cookies.go). It
// returns the credentials that were removed, for logging.
func (p *Proxy) sanitizeRequest(r *http.Request, info *reqInfo) []string {
	var stripped []string
	for _, h := range strippedHeaders {
		if _, ok := r.Header[http.CanonicalHeaderKey(h)]; ok {
			stripped = append(stripped, "header:"+h)
			r.Header.Del(h)
		}
	}

	// Values are used verbatim, because the share cookie's is a list that
	// net/http might quote.
	for _, line := range r.Header.Values("Cookie") {
		for _, pair := range strings.Split(line, ";") {
			name, value, _ := strings.Cut(strings.TrimSpace(pair), "=")
			switch {
			case name == "" || strings.HasPrefix(name, slugCookiePrefix):
			case name != sharedLinkCookie:
				stripped = append(stripped, "cookie:"+truncate(name, 40))
			case info.shareCookie == "":
				// Without a valid signature it is most likely from before a
				// restart, and the visitor is asked for the password again.
				info.shareCookie, _ = p.cookies.openShareCookie(value)
			}
		}
	}
	r.Header.Del("Cookie")
	if info.shareCookie != "" {
		r.Header.Set("Cookie", sharedLinkCookie+"="+info.shareCookie)
	}

	if r.URL.RawQuery != "" {
		q := r.URL.Query()
		changed := false
		for _, name := range strippedQuery {
			if q.Has(name) {
				q.Del(name)
				stripped = append(stripped, "query:"+name)
				changed = true
			}
		}
		if changed {
			r.URL.RawQuery = q.Encode()
		}
	}
	return stripped
}
