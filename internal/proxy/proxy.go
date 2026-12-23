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
	ip    string
	api   bool
	route *route // nil for web paths, or for unmatched API paths in log-only mode
	share share  // what the request names, if that must exist (see admit)
	login *turn  // held while Immich checks a password
	// knowsSlug means that the visitor has a cookie for the share's slug.
	// giveSlug means that they get one with the response.
	knowsSlug, giveSlug bool
	shareCookie         string    // what Immich set, empty if there is no valid one
	body                *idleBody // the client's body, if the route takes one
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
	shares  *shareChecker
	cookies *signer
	// Gates (see gate.go) for guesses of share passwords and slugs.
	passwords *gates
	slugs     *gate
	// Wrong slugs that have counted as guesses.
	wrongSlugs *recent
	wait       time.Duration // for turns, in total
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
		cfg:        cfg,
		log:        log,
		routes:     buildRoutes(cfg),
		cookies:    newSigner(),
		passwords:  newGates(guessPace),
		slugs:      newGate(guessPace),
		wrongSlugs: newRecent(slugCountsFor),
		wait:       maxWait,
		shares:     newShareChecker(cfg.Upstream, transport, cfg.ShareCheckTTL),
		transport:  transport,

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
	cookies := r.Header["Cookie"] // sanitizeRequest removes the proxy's own

	if stripped := p.sanitizeRequest(r, info); len(stripped) > 0 {
		if n := len(stripped) - maxLogItems; n > 0 {
			stripped = append(stripped[:maxLogItems], fmt.Sprintf("and %d more", n))
		}
		p.logLimited(p.stripLogs, slog.LevelInfo, "stripped credentials", info.ip,
			append(requestAttrs(r, info.ip), "items", stripped)...)
	}

	v := p.check(r, info)
	info.knowsSlug = info.share.isSlug() && p.cookies.knowsSlug(cookies, info.share.value)
	// A login's body is read first. Otherwise clients could hold a share's turns
	// by sending bodies slowly, and keep others from logging in.
	login := info.route != nil && info.route.access == accessLogin
	if v.status == 0 && login {
		v = p.checkBody(w, r, info)
	}
	if v.status == 0 {
		v = p.admit(r, info)
		defer info.login.end(false) // unless Immich's answer has ended it
	}
	if v.status == 0 && !login {
		v = p.checkBody(w, r, info)
	}
	p.logVerdict(v, r, info)
	if v.status != 0 && !p.cfg.LogOnly {
		p.refuse(w, r, v.status)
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
	switch status {
	case http.StatusRequestTimeout:
		// After a read has timed out, the server cancels every later request on
		// the connection, and a front end may use it for other visitors.
		w.Header().Set("Connection", "close")
	case http.StatusTooManyRequests:
		w.Header().Set("Retry-After", "10")
	}
	writeError(w, status)
}

// admit decides whether a request that passed check may be forwarded now. It
// asks Immich about the share the request names, and waits for a turn if the
// request may be a guess.
func (p *Proxy) admit(r *http.Request, info *reqInfo) verdict {
	if info.share == (share{}) {
		return allow
	}
	ctx, cancel := context.WithTimeout(r.Context(), p.wait)
	defer cancel()
	err := p.findShare(ctx, info)
	if info.route == nil && errors.Is(err, errShareDenied) {
		return allow // Immich has a page for this
	}
	if err != nil {
		return shareVerdict(err)
	}
	if info.route == nil {
		return allow
	}
	switch info.route.access {
	case accessKnown:
		return allow
	case accessLogin:
		if p.cfg.LogOnly {
			return allow
		}
		if info.login = p.passwords.get(info.share).enter(ctx, clientNetwork(info.ip)); info.login == nil {
			return shareVerdict(errNotTurn)
		}
		return allow
	case accessShare:
		fallthrough
	default: // any other value gets the strictest check
		return shareVerdict(p.shares.accessible(info.share, info.shareCookie, info.ip))
	}
}

// findShare checks that the share exists, and returns nil or one of the errors
// of shareChecker.exists, or errNotTurn.
func (p *Proxy) findShare(ctx context.Context, info *reqInfo) error {
	s := info.share
	var t *turn
	if s.isSlug() && !info.knowsSlug && !p.cfg.LogOnly {
		// Even if the slug is known to exist. Otherwise a fast answer would
		// confirm a guess.
		if t = p.slugs.enter(ctx, clientNetwork(info.ip)); t == nil {
			return errNotTurn
		}
	}
	err := p.shares.exists(s, info.ip)
	// A wrong slug that is requested again isn't a new guess. Without a turn it
	// isn't remembered either, because only turns limit how many there are.
	if t.end(t != nil && errors.Is(err, errShareDenied) && p.wrongSlugs.add(s.value)) {
		p.log.Warn("too many unknown slugs, new visitors to custom URLs have to wait", "ip", info.ip)
	}
	info.giveSlug = err == nil && s.isSlug() && !info.knowsSlug
	return err
}

// shareVerdict turns the result of asking about a share into a verdict.
func shareVerdict(err error) verdict {
	switch {
	case err == nil:
		return allow
	case errors.Is(err, errNotTurn):
		return reject(http.StatusTooManyRequests, err.Error())
	case errors.Is(err, errShareDenied):
		return reject(http.StatusUnauthorized, "share denied by Immich (password required, expired, or invalid)")
	}
	return reject(http.StatusBadGateway, err.Error())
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
	case p.cfg.LogOnly:
		refused(slog.LevelWarn, "would block")
	case v.status == http.StatusTooManyRequests:
		p.log.Debug("too many requests", attrs...)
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
	setBody(r, &sentBody{canon, orig}, int64(len(canon)), ct)
	return allow
}

type readCloser struct {
	io.Reader
	io.Closer
}

// sentBody is a body in memory. It lets go of the data once all of it has been
// read, because the request exists until the response has been sent, and a
// download can take hours.
type sentBody struct {
	rest []byte
	io.Closer
}

func (b *sentBody) Read(p []byte) (int, error) {
	if len(b.rest) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.rest)
	if b.rest = b.rest[n:]; len(b.rest) == 0 {
		b.rest = nil
	}
	return n, nil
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

func (p *Proxy) rewrite(pr *httputil.ProxyRequest) {
	info, _ := pr.In.Context().Value(ctxKey{}).(*reqInfo)
	pr.SetURL(p.cfg.Upstream)
	// Trailers can hold the credentials that sanitizeRequest removes from the
	// headers, and the web UI sends none.
	pr.Out.Trailer = nil

	// ReverseProxy has already removed incoming X-Forwarded-* headers.
	host := pr.In.Host
	if p.trusted(net.ParseIP(remoteHost(pr.In))) {
		if v := lastForwarded(pr.In.Header, "X-Forwarded-Host"); reForwardedHost.MatchString(v) {
			host = v
		}
	}
	if info != nil {
		pr.Out.Header.Set("X-Forwarded-For", info.ip)
	}
	pr.Out.Header.Set("X-Forwarded-Proto", p.scheme(pr.In))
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

// scheme returns "https" or "http", as the client used it.
func (p *Proxy) scheme(r *http.Request) string {
	if p.trusted(net.ParseIP(remoteHost(r))) {
		if v := lastForwarded(r.Header, "X-Forwarded-Proto"); v == "http" || v == "https" {
			return v
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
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

	p.cookies.signSetCookies(resp.Header)
	resp.Header.Del("X-Powered-By")

	if info == nil {
		return nil
	}
	if info.giveSlug && (info.route == nil || !info.route.file) { // files may be cached
		resp.Header.Add("Set-Cookie", p.cookies.slugCookie(info.share.value, resp.Request.Header.Get("X-Forwarded-Proto") == "https").String())
	}
	if !info.api {
		// Added to any policy Immich sends, and both apply. Otherwise another
		// site could show share pages in a frame.
		resp.Header.Add("Content-Security-Policy", "frame-ancestors 'self'")
		return nil
	}
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
		// Immich answers 400 if the share has no password.
		if info.login.end(resp.StatusCode != http.StatusBadRequest) {
			p.log.Warn("too many wrong share passwords, logins to this share have to wait", requestAttrs(resp.Request, info.ip)...)
		}
		p.log.Debug("upstream rejected", append([]any{"status", resp.StatusCode}, requestAttrs(resp.Request, info.ip)...)...)
	default:
		info.login.end(false)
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
// end isn't recognized, all its visitors count as one client, so any of them can
// make the others wait for turns and hide log messages about them.
func (p *Proxy) warnFrontEnd(peer, problem string) {
	now := time.Now().UnixNano()
	last := p.frontEndWarned.Load()
	if last != 0 && now-last < int64(frontEndWarnInterval) || !p.frontEndWarned.CompareAndSwap(last, now) {
		return
	}
	p.log.Warn("can't tell visitors apart if this is the front end: they all count as one client",
		"peer", peer, "problem", problem)
}

const frontEndWarnInterval = time.Hour

// Share entry pages, on which Immich's status shows whether the share exists: /share/<key> or
// /s/<slug>, with no further segments and no query. Deeper paths and query
// strings get a 404 status from Immich even for valid shares, because it
// matches the rest of the URL as part of the key.
var reShareEntry = regexp.MustCompile(`^/(share|s)/[^/]+$`)

func isShareEntry(u *url.URL) bool {
	return u.RawQuery == "" && reShareEntry.MatchString(u.Path)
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
