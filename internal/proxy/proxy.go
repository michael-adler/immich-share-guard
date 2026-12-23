// Package proxy implements a reverse proxy that exposes only Immich's shared
// link pages, using Immich's own web UI. Every request is checked against an
// allowlist of the routes, parameters and bodies the share page uses, and
// every API request must carry a valid share key.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"sync/atomic"
	"time"
)

type reqInfo struct {
	ip    string
	api   bool
	route *route // nil for web paths, or for unmatched API paths in log-only mode
	share share  // what the request names, if that must exist (see admit)
	login *turn  // held while Immich checks a password
	// answerTimer cancels a login that Immich doesn't answer. It is stopped when
	// the answer starts, because sending that to a slow client can take longer.
	answerTimer *time.Timer
	// knowsSlug means that the visitor has a cookie for the share's slug.
	// giveSlug means that they get one with the response.
	knowsSlug, giveSlug bool
	shareCookie         string    // what Immich set, empty if there is no valid one
	body                *idleBody // the client's body, if the route takes one
}

type ctxKey struct{}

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

	ctx := context.WithValue(r.Context(), ctxKey{}, info)
	if info.login != nil && p.timeouts.answer > 0 {
		var cancel context.CancelCauseFunc
		ctx, cancel = context.WithCancelCause(ctx)
		defer cancel(nil)
		info.answerTimer = time.AfterFunc(p.timeouts.answer, func() { cancel(context.DeadlineExceeded) })
		defer info.answerTimer.Stop()
	}
	r = r.WithContext(ctx)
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
	switch {
	case info.route == nil: // the share's page
		if errors.Is(err, errShareDenied) {
			return allow // Immich has a page for this
		}
	case err != nil, info.route.access == accessKnown:
		// Nothing more to check.
	case info.route.access == accessLogin:
		if !p.cfg.LogOnly {
			info.login = p.passwords.get(info.share).enter(ctx, clientNetwork(info.ip))
			if info.login == nil {
				err = errNotTurn
			}
		}
	default: // accessShare, and any other value gets the same strictest check
		err = p.shares.accessible(info.share, info.shareCookie, info.ip)
	}
	return shareVerdict(err)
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
