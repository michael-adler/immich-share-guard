// Request details for log messages, without usable credentials.

package proxy

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// requestAttrs returns the log attributes that identify a request.
func requestAttrs(r *http.Request, ip string) []any {
	return []any{"ip", ip, "method", truncate(r.Method, maxLogMethod), "url", redactURL(r.URL)}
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

// maxRedactInput is how much of a path or query is searched for credentials.
// Searching all of a long one takes much more time than the rest of a refused
// request, even if it isn't logged. Share pages use far less.
const maxRedactInput = 4 * maxLogURL

// cutPath shortens a path before it is searched. It also removes the segment
// at the cut, because the patterns don't recognize only part of a share key.
func cutPath(path string) string {
	if len(path) <= maxRedactInput {
		return path
	}
	path = path[:maxRedactInput]
	return path[:strings.LastIndexByte(path, '/')+1] + "..."
}

// redactURL shortens share keys and removes other credentials, so logs don't
// contain usable ones, and limits the length. It is also used before
// sanitizeRequest has run.
func redactURL(u *url.URL) string {
	path := reShareInPath.ReplaceAllString(cutPath(u.Path), "$1...")
	path = reSlugInPath.ReplaceAllString(path, "$1<redacted>")
	path = reLongToken.ReplaceAllString(path, "$1...")
	if u.RawQuery == "" {
		return truncate(path, maxLogURL)
	}
	if len(u.RawQuery) > maxRedactInput {
		return truncate(path, maxLogURL) + "?<too long>"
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
