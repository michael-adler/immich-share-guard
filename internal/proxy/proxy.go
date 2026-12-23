// Package proxy implements a reverse proxy that exposes only Immich's shared
// link pages, using Immich's own web UI. Every request is checked against an
// allowlist of the routes, parameters and bodies the share page uses, and
// every API request must carry a valid share key.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const sharedLinkCookie = "immich_shared_link_token"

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

type reqInfo struct {
	ip       string
	api      bool
	route    *route  // nil for web paths, or for unmatched API paths in log-only mode
	reserved places  // held in the failure limit
	attempt  attempt // what the request tests, counted if Immich denies it
	// crossSite marks a share page opened from another site (see admit).
	crossSite bool
	body      *idleBody // the client's body, if the route takes one
}

type ctxKey struct{}

// verdict is the result of checking a request. A zero status means allowed.
type verdict struct {
	status int
	reason string
	// drift marks rejections that a legitimate web UI would cause after an
	// Immich API change: unknown parameters or fields on allowed routes,
	// invalid values, and share routes missing from the allowlist.
	drift bool
	// confirm answers with a page that asks the visitor to continue, instead
	// of an error.
	confirm bool
	// location redirects to another path on this site, instead of an error.
	location string
}

var allow = verdict{}

func reject(status int, reason string) verdict { return verdict{status: status, reason: reason} }
func drifted(status int, reason string) verdict {
	return verdict{status: status, reason: reason, drift: true}
}

// Proxy is the http.Handler. It strips credentials from each request, checks
// it, forwards it to Immich, and rewrites the response.
type Proxy struct {
	cfg     Config
	log     *slog.Logger
	routes  []*route
	limiter *failLimiter
	shares  *shareChecker
	// Separate, so that one kind of message doesn't hide the others.
	refuseLogs, driftLogs, errorLogs, stripLogs *logLimiter

	frontEndWarned atomic.Int64 // when warnFrontEnd last logged, in Unix nanoseconds
	largeBodies    *clientSlots
	transport      http.RoundTripper
	rp             *httputil.ReverseProxy
	spec           atomic.Pointer[specInfo] // set by WatchSpec, nil until then

	timeouts                   timeouts
	specRetryMin, specRetryMax time.Duration // WatchSpec backoff
}

// maxIdleUpstream is how many idle connections to Immich are kept for reuse.
const maxIdleUpstream = 256

// New returns a proxy for cfg.Upstream. Call WatchSpec to run the drift check.
func New(cfg Config, log *slog.Logger) *Proxy {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// All requests go to one host. By default only two of its idle connections
	// are kept, so most requests of a gallery, or of a flood, would open a new
	// one. This doesn't limit the connections in use.
	transport.MaxIdleConns = maxIdleUpstream
	transport.MaxIdleConnsPerHost = maxIdleUpstream
	p := &Proxy{
		cfg:       cfg,
		log:       log,
		routes:    buildRoutes(cfg),
		limiter:   newFailLimiter(cfg.FailLimit),
		shares:    newShareChecker(cfg.Upstream, transport, cfg.ShareCheckTTL),
		transport: transport,

		refuseLogs: newLogLimiter(),
		driftLogs:  newLogLimiter(),
		errorLogs:  newLogLimiter(),
		stripLogs:  newLogLimiter(),

		largeBodies: newClientSlots(maxLargeBodies),

		timeouts:     defaultTimeouts,
		specRetryMin: 5 * time.Second,
		specRetryMax: 5 * time.Minute,
	}
	p.rp = &httputil.ReverseProxy{
		Transport:      transport,
		Rewrite:        p.rewrite,
		ModifyResponse: p.finishResponse,
		ErrorHandler:   p.errorHandler,
		ErrorLog:       slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	return p
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	iw := &idleWriter{ResponseWriter: w, limit: p.timeouts.write}
	defer iw.extend() // for what the server still has to send
	w = iw

	ip, problem := p.findClient(r)
	if problem != "" {
		p.warnFrontEnd(remoteHost(r), problem)
	}
	info := &reqInfo{ip: ip}

	if p.limiter.blocked(info.ip) {
		if !p.cfg.LogOnly {
			p.log.Debug("rate limited", requestAttrs(r, info.ip)...)
			p.refuse(w, r, http.StatusTooManyRequests)
			return
		}
		p.log.Warn("would rate limit", requestAttrs(r, info.ip)...)
	}

	if stripped := sanitizeRequest(r); len(stripped) > 0 {
		if n := len(stripped) - maxLogItems; n > 0 {
			stripped = append(stripped[:maxLogItems], fmt.Sprintf("and %d more", n))
		}
		p.logLimited(p.stripLogs, slog.LevelInfo, "stripped credentials", info.ip,
			append(requestAttrs(r, info.ip), "items", stripped)...)
	}

	defer p.release(info)
	v := p.check(r, info)
	// A login's body is read first. Otherwise a client could hold places in the
	// failure limit by sending bodies slowly, and lock out others behind its IP.
	login := info.route != nil && info.route.access == accessLogin
	if v.status == 0 && login {
		v = p.checkBody(w, r, info)
	}
	if v.status == 0 {
		v = p.admit(r, info)
	}
	if v.status == 0 && !login {
		v = p.checkBody(w, r, info)
	}
	p.logVerdict(v, r, info)
	if v.status != 0 && !p.cfg.LogOnly {
		switch {
		case v.confirm:
			writeContinue(w, r.URL.Path, v.status)
		case v.location != "":
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Location", v.location)
			w.WriteHeader(v.status)
		default:
			p.refuse(w, r, v.status)
		}
		return
	}

	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, info))
	p.rp.ServeHTTP(w, r)
}

// refuse answers a request that isn't forwarded. The server reads some of an
// unread body before it reuses the connection, so that gets a time limit.
func (p *Proxy) refuse(w http.ResponseWriter, r *http.Request, status int) {
	if hasBody(r) {
		setReadDeadline(w, p.timeouts.refuse)
	}
	if status == http.StatusRequestTimeout {
		// After a read has timed out, the server cancels every later request on
		// the connection, and a front end may use it for other visitors.
		w.Header().Set("Connection", "close")
	}
	writeError(w, status)
}

// admit decides whether a request that passed check may be forwarded now. It
// runs the share check for routes that need it, and reserves places in the
// failure limit for requests on which Immich tests a guess.
func (p *Proxy) admit(r *http.Request, info *reqInfo) verdict {
	if info.route == nil {
		if !isShareEntry(r.URL) {
			if info.crossSite {
				return admitDeepLink(r.URL.Path)
			}
			return allow
		}
		info.attempt = pageAttempt(r.URL.Path)
	} else {
		switch info.route.access {
		case accessPublic:
			return allow
		case accessLogin:
		case accessCookie:
			param, value := shareParam(r.URL.Query())
			info.attempt = shareAttempt(param, value, r.Header.Get("Cookie"))
		case accessShare:
			fallthrough
		default: // any other value gets the strictest check
			v := p.checkShare(r, info)
			if v.status == 0 {
				// The share is accessible. Don't hold the place for a long download.
				p.release(info)
			}
			return v
		}
	}
	if !p.reserve(info) {
		return tooManyPending
	}
	// Another site's page can open bad share links over and over in a popup, so
	// those may use only half of the limit. After that the visitor has to click.
	// This is checked with the place held, so that a burst can't pass it.
	if info.crossSite && p.limiter.overHalf(info.ip) {
		p.release(info)
		return verdict{status: http.StatusForbidden, confirm: true,
			reason: "opened from another site after too many failures, asking the visitor to continue"}
	}
	return allow
}

// admitDeepLink decides about a share page that another site opened with a URL
// that isn't the entry page's. Immich's answer doesn't show whether the key is
// valid. Only the web app's own requests do, and those come from this site, so
// another site could use bad links to get its visitors blocked. A redirect to
// the entry page, where the key counts within half of the limit, also covers
// tracking parameters that other sites add. A link to a single asset, whose ID
// can be wrong too, needs a click.
func admitDeepLink(path string) verdict {
	if entry, ok := entryPath(path); ok {
		return verdict{status: http.StatusFound, location: entry,
			reason: "opened from another site, redirecting to the plain share link"}
	}
	return verdict{status: http.StatusForbidden, confirm: true,
		reason: "link to a single asset opened from another site, asking the visitor to continue"}
}

func (p *Proxy) logVerdict(v verdict, r *http.Request, info *reqInfo) {
	attrs := requestAttrs(r, info.ip)
	if v.status == 0 {
		p.log.Debug("allow", attrs...)
		return
	}
	attrs = append([]any{"status", v.status, "reason", truncate(v.reason, maxLogReason)}, attrs...)
	refused := func(level slog.Level, msg string) {
		l := p.refuseLogs
		switch {
		case v.drift:
			l = p.driftLogs
		case level == slog.LevelError:
			l = p.errorLogs
		}
		p.logLimited(l, level, msg, info.ip, attrs...)
	}
	switch {
	case v.drift && p.cfg.LogOnly:
		refused(slog.LevelWarn, driftMsg+": would block")
	case v.location != "" && !p.cfg.LogOnly:
		p.log.Debug("redirected", attrs...)
	case p.cfg.LogOnly:
		refused(slog.LevelWarn, "would block")
	case v.status == http.StatusTooManyRequests:
		p.log.Debug("rate limited", attrs...)
	case v.status == http.StatusBadGateway:
		refused(slog.LevelError, "share check failed")
	case v.drift:
		refused(slog.LevelWarn, driftMsg+": blocked")
	default:
		refused(slog.LevelInfo, "blocked")
	}
}

// requestAttrs returns the log attributes that identify a request.
func requestAttrs(r *http.Request, ip string) []any {
	return []any{"ip", ip, "method", truncate(r.Method, maxLogMethod), "url", redactURL(r.URL)}
}

var tooManyPending = reject(http.StatusTooManyRequests, "too many pending requests")

// reserve takes a place in the failure limit for each failure the request may
// cause, less those it already has. It always succeeds in log-only mode.
func (p *Proxy) reserve(info *reqInfo) bool {
	if p.cfg.LogOnly {
		return true
	}
	places, ok, b := p.limiter.reserve(info.ip, info.attempt, info.reserved)
	info.reserved = places
	if b != nil {
		p.log.Warn("client blocked: too many share tokens in cookie", "ip", info.ip, "network", b.network, "tokens", len(info.attempt.tokens), "for", b.length)
	}
	return ok
}

func (p *Proxy) release(info *reqInfo) {
	if info.reserved != (places{}) {
		p.limiter.release(info.ip, info.reserved)
		info.reserved = places{}
	}
}

// fail counts a failed request. Only requests that Immich refused count, here
// or in a share check. Those the proxy refuses by itself test no key, slug, ID
// or password, and ordinary visitors can cause many of them: after an Immich
// API change, or with a leftover Immich login cookie, which makes the share
// page ask for the user's account.
func (p *Proxy) fail(info *reqInfo) {
	if b := p.limiter.fail(info.ip, info.attempt); b != nil && !p.cfg.LogOnly {
		p.log.Warn("client blocked: too many failures", "ip", info.ip, "network", b.network, "for", b.length)
	}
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
	if (info.api || isSharePage(path)) && r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		// Only share pages are meant to be linked to.
		if info.api || !opensLink(r) {
			return reject(http.StatusForbidden, "request from another site")
		}
		info.crossSite = true
	}
	if info.api {
		return p.checkAPI(r, info, q)
	}
	return p.checkWeb(r)
}

// opensLink reports whether a browser sent a cross-site request to open a page,
// and not for something in another site's page. Such a page could otherwise load
// URLs with bad share keys, as hidden images for example, until its visitor's IP
// is blocked. Those requests must be refused, not just left uncounted, because a
// client that isn't a browser can send any header, and would get unlimited
// guesses.
func opensLink(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		r.Header.Get("Sec-Fetch-Dest") == "document" && // not a frame
		// A page can prefetch many links without a click. If that fails, the
		// browser loads the link normally once it is clicked.
		r.Header.Get("Sec-Purpose") == ""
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
	return allow
}

// checkShare asks Immich whether the request's share key (or slug) and share
// cookie grant access, enforcing share passwords on every content route.
func (p *Proxy) checkShare(r *http.Request, info *reqInfo) verdict {
	param, value := shareParam(r.URL.Query())
	cookie := r.Header.Get("Cookie")
	err := p.shares.check(param, value, cookie, info.ip, func(tested string) bool {
		info.attempt = shareAttempt(param, value, tested)
		return p.reserve(info)
	})
	// A cached or merged denial counts too, if it is the client's first.
	info.attempt = shareAttempt(param, value, cookie)
	switch {
	case err == nil:
		// The forwarded request tests other things, such as an asset ID.
		info.attempt = attempt{}
		return allow
	case errors.Is(err, errTooManyPending):
		return tooManyPending
	case errors.Is(err, errShareDenied):
		if !p.cfg.LogOnly { // the request is forwarded, and counted if it fails
			p.fail(info)
		}
		return reject(http.StatusUnauthorized, "share denied by Immich (password required, expired, or invalid)")
	default:
		return reject(http.StatusBadGateway, err.Error())
	}
}

// checkBody validates the request's body and replaces it with a canonical
// version. If that fails, the original body is restored, so log-only mode can
// forward it. It must run after admit. Otherwise a client without a valid
// share key could make the proxy buffer large bodies. The exception is a login,
// which has no share check. Its body is small, and has a limit on the total time.
func (p *Proxy) checkBody(w http.ResponseWriter, r *http.Request, info *reqInfo) verdict {
	if info.route == nil || info.route.body == bodyNone {
		return allow
	}
	info.body = &idleBody{ReadCloser: r.Body, w: w, limit: p.timeouts.idle}
	if info.route.access == accessLogin && p.timeouts.login > 0 {
		info.body.until = time.Now().Add(p.timeouts.login)
	}
	r.Body = info.body
	if info.route.body == bodyUpload {
		return p.canonUpload(r)
	}
	return p.canonBody(r, info)
}

func (p *Proxy) canonBody(r *http.Request, info *reqInfo) verdict {
	rt := info.route
	limit := p.cfg.MaxBody
	if rt.maxBody > 0 {
		limit = min(limit, rt.maxBody)
	}
	orig := r.Body
	raw, tooLarge, err := readLimited(orig, min(limit, smallBody))
	if err == nil && tooLarge && limit > smallBody {
		if p.largeBodies.acquire(info.ip) {
			defer p.largeBodies.release(info.ip)
		} else if !p.cfg.LogOnly {
			return reject(http.StatusTooManyRequests, "too many large request bodies at once")
		}
		raw, tooLarge, err = readLimited(unread(raw, orig), limit)
	}
	if err != nil {
		return reject(bodyErrorStatus(err), "reading body: "+err.Error())
	}
	r.Body = unread(raw, orig) // for log-only mode, if the body is rejected
	if tooLarge {
		return reject(http.StatusRequestEntityTooLarge, "body too large")
	}
	canon, ct, err := rt.bodyFn(raw, r.Header.Get("Content-Type"))
	if err != nil {
		return rejectBody("body", err)
	}
	setBody(r, readCloser{bytes.NewReader(canon), orig}, int64(len(canon)), ct)
	return allow
}

type readCloser struct {
	io.Reader
	io.Closer
}

// unread returns body with head, which was already read from it, put back.
func unread(head []byte, body io.ReadCloser) io.ReadCloser {
	return readCloser{io.MultiReader(bytes.NewReader(head), body), body}
}

// setBody replaces the request's body. length is -1 if it isn't known.
func setBody(r *http.Request, body io.ReadCloser, length int64, contentType string) {
	r.Body = body
	r.ContentLength = length
	r.TransferEncoding = nil
	r.Header.Del("Content-Length")
	r.Header.Set("Content-Type", contentType)
}

func hasBody(r *http.Request) bool {
	return r.ContentLength > 0 || len(r.TransferEncoding) > 0
}

// sanitizeRequest removes every credential except the share key and the
// password-protected share cookie. It returns what was removed, for logging.
func sanitizeRequest(r *http.Request) []string {
	var stripped []string
	for _, h := range strippedHeaders {
		if _, ok := r.Header[http.CanonicalHeaderKey(h)]; ok {
			stripped = append(stripped, "header:"+h)
			r.Header.Del(h)
		}
	}

	// Rebuild the Cookie header from raw pairs, keeping only the share cookie,
	// and only if its tokens can be counted (see shareTokens).
	// Raw pairs are kept verbatim, because the cookie's value is a
	// comma-separated list that net/http would quote on re-serialization.
	var keep []string
	for _, line := range r.Header.Values("Cookie") {
		for _, pair := range strings.Split(line, ";") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			name, value, _ := strings.Cut(pair, "=")
			if name != sharedLinkCookie {
				stripped = append(stripped, "cookie:"+truncate(name, 40))
			} else if _, ok := shareTokens(value); !ok {
				stripped = append(stripped, "malformed cookie:"+name)
			} else {
				keep = append(keep, pair)
			}
		}
	}
	r.Header.Del("Cookie")
	if len(keep) > 0 {
		r.Header.Set("Cookie", strings.Join(keep, "; "))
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

func (p *Proxy) rewrite(pr *httputil.ProxyRequest) {
	info, _ := pr.In.Context().Value(ctxKey{}).(*reqInfo)
	pr.SetURL(p.cfg.Upstream)
	// Trailers can hold the credentials that sanitizeRequest removes from the
	// headers, and the web UI sends none.
	pr.Out.Trailer = nil

	// ReverseProxy has already removed incoming X-Forwarded-* headers.
	proto, host := "http", pr.In.Host
	if pr.In.TLS != nil {
		proto = "https"
	}
	if p.trusted(net.ParseIP(remoteHost(pr.In))) {
		if v := lastForwarded(pr.In.Header, "X-Forwarded-Proto"); v == "http" || v == "https" {
			proto = v
		}
		if v := lastForwarded(pr.In.Header, "X-Forwarded-Host"); reForwardedHost.MatchString(v) {
			host = v
		}
	}
	if info != nil {
		pr.Out.Header.Set("X-Forwarded-For", info.ip)
	}
	pr.Out.Header.Set("X-Forwarded-Proto", proto)
	pr.Out.Header.Set("X-Forwarded-Host", host)

	if info != nil && info.api {
		// JSON API responses are rewritten. Without a client Accept-Encoding,
		// the transport requests gzip itself and decompresses transparently.
		pr.Out.Header.Del("Accept-Encoding")
		if info.route == nil || !info.route.file {
			// A 304 would confirm a guess at the unscrubbed response, whose
			// hash is its ETag (see modifyResponse).
			pr.Out.Header.Del("If-None-Match")
		}
	}
}

// lastForwarded returns the last entry of a comma-separated forwarding
// header, across all its lines. That is the entry added by the nearest
// proxy. Some proxies, Apache's mod_proxy among them, append to a value the
// client sent instead of replacing it, so earlier entries can be forged.
func lastForwarded(h http.Header, name string) string {
	for _, v := range slices.Backward(forwardedValues(h, name)) {
		if v != "" {
			return v
		}
	}
	return ""
}

// forwardedValues returns the entries of a comma-separated forwarding header,
// across all its lines. Empty entries are kept.
func forwardedValues(h http.Header, name string) []string {
	var out []string
	for _, line := range h.Values(name) {
		for _, v := range strings.Split(line, ",") {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out
}

// A host name or IP literal with an optional port.
var reForwardedHost = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?$`)

// finishResponse prepares a response from Immich for the client.
func (p *Proxy) finishResponse(resp *http.Response) error {
	if err := p.modifyResponse(resp); err != nil {
		return err
	}
	if info, _ := resp.Request.Context().Value(ctxKey{}).(*reqInfo); info != nil {
		// Any failure has been counted. Don't hold the place while the client
		// takes the response, which can be slow.
		p.release(info)
		resp.Body = &responseBody{resp.Body, p, resp.Request, info.ip}
	}
	return nil
}

// responseBody logs errors from reading a response. ReverseProxy would log them
// without a limit, and clients that disconnect can cause them.
type responseBody struct {
	io.ReadCloser
	p   *Proxy
	req *http.Request
	ip  string
}

func (b *responseBody) Read(buf []byte) (int, error) {
	n, err := b.ReadCloser.Read(buf)
	if err == nil || err == io.EOF {
		return n, err
	}
	attrs := append(requestAttrs(b.req, b.ip), "err", err)
	if b.req.Context().Err() != nil {
		b.p.log.Debug("client canceled", attrs...)
	} else {
		b.p.logLimited(b.p.errorLogs, slog.LevelError, "response cut off", b.ip, attrs...)
	}
	// ReverseProxy cuts off the response for any error, but doesn't log this one.
	return n, context.Canceled
}

func (p *Proxy) modifyResponse(resp *http.Response) error {
	info, _ := resp.Request.Context().Value(ctxKey{}).(*reqInfo)

	filterSetCookies(resp.Header)
	resp.Header.Del("X-Powered-By")

	if info == nil {
		return nil
	}
	if !info.api {
		// Added to any policy Immich sends, and both apply. Otherwise another
		// site could show share pages in a frame.
		resp.Header.Add("Content-Security-Policy", "frame-ancestors 'self'")
		// Immich answers /share/<key> and /s/<slug> with 404 when the key or
		// slug is invalid, and otherwise with page metadata that includes
		// the share key. Count those 404s, or the web page would be an
		// unlimited oracle for guessing slugs.
		if resp.StatusCode == http.StatusNotFound && isShareEntry(resp.Request.URL) {
			p.fail(info)
		}
		return nil
	}
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
		// Includes invalid share keys and "no access" to asset or album IDs.
		p.fail(info)
		p.log.Debug("upstream rejected", append([]any{"status", resp.StatusCode}, requestAttrs(resp.Request, info.ip)...)...)
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 ||
		mediaType(resp.Header.Get("Content-Type")) != typeJSON {
		return nil
	}
	// Immich's ETag is the length and hash of the unscrubbed body, so anyone
	// could test guesses at the removed values against it.
	resp.Header.Del("ETag")
	if resp.Request.Method == http.MethodHead {
		// No body to scrub, and Immich's Content-Length is that of the
		// unscrubbed GET body, so it would be wrong.
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
		return nil
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && ce != "identity" {
		return fmt.Errorf("unexpected content encoding %q on JSON response", ce)
	}
	if resp.ContentLength > p.cfg.MaxScrubBody {
		return errScrubTooLarge
	}
	body := newScrubReader(resp.Body, p.cfg.MaxScrubBody)
	body.fill(scrubHead)
	switch body.err {
	case nil: // a long response, scrubbed while it is sent
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
	case io.EOF:
		n := body.out.Len()
		resp.Header.Set("Content-Length", strconv.Itoa(n))
		resp.ContentLength = int64(n)
	default:
		return fmt.Errorf("scrubbing JSON response: %w", body.err)
	}
	resp.Body = readCloser{body, resp.Body}
	return nil
}

// filterSetCookies drops every Set-Cookie except the share password cookie.
func filterSetCookies(h http.Header) {
	vals := h.Values("Set-Cookie")
	if len(vals) == 0 {
		return
	}
	h.Del("Set-Cookie")
	for _, v := range vals {
		name, _, _ := strings.Cut(v, "=")
		if strings.TrimSpace(name) == sharedLinkCookie {
			h.Add("Set-Cookie", v)
		}
	}
}

func (p *Proxy) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	// The server cancels the request when reading its body fails, so one that
	// timed out would look as if the client had gone away.
	if info, _ := r.Context().Value(ctxKey{}).(*reqInfo); info != nil && info.body != nil && info.body.timedOut.Load() {
		err = &uploadError{os.ErrDeadlineExceeded}
	}
	if errors.Is(err, context.Canceled) && r.Context().Err() != nil {
		// The client went away, e.g. it scrolled past a timeline bucket or
		// seeked in a video. Nothing to report. Normally nobody gets this answer,
		// but without one the server would send an empty 200.
		p.log.Debug("client canceled", "method", r.Method, "url", redactURL(r.URL))
		w.Header().Set("Connection", "close")
		writeError(w, http.StatusBadGateway)
		return
	}
	// The transport returns errors from reading the request body unchanged.
	var ue *uploadError
	if errors.As(err, &ue) {
		status := bodyErrorStatus(ue)
		ip := p.clientIP(r)
		attrs := append([]any{"status", status, "reason", truncate(ue.Error(), maxLogReason)}, requestAttrs(r, ip)...)
		if isFieldDrift(ue) {
			p.logLimited(p.driftLogs, slog.LevelWarn, driftMsg+": request body cut off", ip, attrs...)
		} else {
			p.logLimited(p.refuseLogs, slog.LevelInfo, "request body cut off", ip, attrs...)
		}
		// The rest of the body may still arrive, and must not be read as another
		// request. Servers built with Go 1.25 or earlier don't ensure that by
		// themselves, because checkBody replaced the request's body.
		w.Header().Set("Connection", "close")
		writeError(w, status)
		return
	}
	ip := p.clientIP(r)
	p.logLimited(p.errorLogs, slog.LevelError, "upstream error", ip, append(requestAttrs(r, ip), "err", err)...)
	writeError(w, http.StatusBadGateway)
}

func writeError(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"message": http.StatusText(status), "statusCode": status})
}

// writeContinue sends a page with a link to the share page at path, which must
// have passed checkWeb. Following it is a request from this site.
func writeContinue(w http.ResponseWriter, path string, status int) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<meta name="viewport" content="width=device-width">
<title>Shared photos</title>
<p>Another site opened this link to shared photos.</p>
<p><a href="%s">Continue</a></p>
</html>
`, html.EscapeString(path))
}

// remoteHost returns the address of the connecting peer, without the port.
func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (p *Proxy) trusted(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range p.cfg.TrustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// clientIP returns the remote address, or, when the request comes from a
// trusted proxy, the rightmost untrusted address in X-Forwarded-For.
func (p *Proxy) clientIP(r *http.Request) string {
	ip, _ := p.findClient(r)
	return ip
}

// findClient is like clientIP, but also returns a problem if the result may be
// a front end's address instead of the client's.
func (p *Proxy) findClient(r *http.Request) (ip, problem string) {
	host := remoteHost(r)
	hops := forwardedValues(r.Header, "X-Forwarded-For")
	if !p.trusted(net.ParseIP(host)) {
		if len(hops) > 0 {
			problem = "X-Forwarded-For ignored, because the sender isn't in " + trustedSetting
		}
		return host, problem
	}
	problem = "no usable X-Forwarded-For from a proxy in " + trustedSetting
	for _, hop := range slices.Backward(hops) {
		ip := parseHop(hop)
		if ip == nil {
			break
		}
		if !p.trusted(ip) {
			return ip.String(), ""
		}
		host, problem = ip.String(), ""
	}
	return host, problem
}

const trustedSetting = "SHARE_GUARD_TRUSTED_PROXIES"

// parseHop parses an X-Forwarded-For entry, to which some proxies add the
// port. It returns nil if there is no valid address.
func parseHop(hop string) net.IP {
	if ip := net.ParseIP(hop); ip != nil {
		return ip
	}
	if host, _, err := net.SplitHostPort(hop); err == nil {
		return net.ParseIP(host)
	}
	if inner, ok := strings.CutPrefix(hop, "["); ok {
		if inner, ok = strings.CutSuffix(inner, "]"); ok {
			return net.ParseIP(inner)
		}
	}
	return nil
}

// warnFrontEnd logs a problem from findClient, but only once in a while,
// because clients that can reach the proxy directly can cause it. If a front
// end isn't recognized, all its visitors share one failure limit, so any of
// them can get all of them blocked.
func (p *Proxy) warnFrontEnd(peer, problem string) {
	now := time.Now().UnixNano()
	last := p.frontEndWarned.Load()
	if last != 0 && now-last < int64(frontEndWarnInterval) || !p.frontEndWarned.CompareAndSwap(last, now) {
		return
	}
	p.log.Warn("can't tell visitors apart if this is the front end: they would all be blocked together",
		"peer", peer, "problem", problem)
}

const frontEndWarnInterval = time.Hour

// Share entry pages, which Immich validates itself: /share/<key> or
// /s/<slug>, with no further segments and no query. Deeper paths and query
// strings get a 404 status from Immich even for valid shares, because it
// matches the rest of the URL as part of the key.
var reShareEntry = regexp.MustCompile(`^/(share|s)/[^/]+$`)

func isShareEntry(u *url.URL) bool {
	return u.RawQuery == "" && reShareEntry.MatchString(u.Path)
}

// A share page in any form. Those that aren't entry pages get a 404 status, but
// the page still contains the web app, which then requests the share.
var reSharePage = regexp.MustCompile(`^(/(?:share|s)/[^/]+)(?:/|$)`)

func isSharePage(path string) bool { return reSharePage.MatchString(path) }

// entryPath returns the entry page for a share page's path. It reports false if
// the page shows a single asset, which the entry page wouldn't.
func entryPath(path string) (string, bool) {
	entry := reSharePage.FindStringSubmatch(path)[1]
	rest := strings.TrimSuffix(strings.TrimPrefix(path, entry), "/")
	return entry, rest == "" || rest == "/photos"
}

// These also match misspelled paths, such as //share/<key>, which are refused
// but logged.
var (
	reShareInPath = regexp.MustCompile(`(?i)^(/+share/+[A-Za-z0-9_-]{6})[A-Za-z0-9_-]*`)
	reSlugInPath  = regexp.MustCompile(`(?i)^(/+s/+)[^/]+`)
	// Anything as long as a share key. UUIDs are shorter.
	reLongToken = regexp.MustCompile(`([A-Za-z0-9_-]{6})[A-Za-z0-9_-]{34,}`)
)

// Query parameters removed from logged URLs. Slugs are short and often
// guessable, so even a prefix would help a guesser.
var redactedQuery = append([]string{"password", "slug"}, strippedQuery...)

// redactURL shortens share keys and removes other credentials, so logs don't
// contain usable ones, and limits the length. It is also used before
// sanitizeRequest has run.
func redactURL(u *url.URL) string {
	path := reShareInPath.ReplaceAllString(u.Path, "$1...")
	path = reSlugInPath.ReplaceAllString(path, "$1<redacted>")
	path = reLongToken.ReplaceAllString(path, "$1...")
	if u.RawQuery == "" {
		return truncate(path, maxLogURL)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return truncate(path, maxLogURL) + "?<malformed>"
	}
	if k := q.Get("key"); k != "" {
		q.Set("key", truncate(k, 6))
	}
	for _, name := range redactedQuery {
		if q.Has(name) {
			q.Set(name, "<redacted>")
		}
	}
	return truncate(path+"?"+reLongToken.ReplaceAllString(q.Encode(), "$1..."), maxLogURL)
}
