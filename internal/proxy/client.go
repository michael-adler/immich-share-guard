// Who sent a request, and which address they used. The front end reports that in
// X-Forwarded-* headers, which count only if it is trusted.

package proxy

import (
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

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
