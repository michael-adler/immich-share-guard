// Tests of the request details in log messages.

package proxy

import (
	"net/url"
	"strings"
	"testing"
)

// Only the start of a long URL is searched for credentials. A key at the cut
// must not be logged in part, wherever it is cut.
func TestRedactLongURL(t *testing.T) {
	visible := testKey[:7] // one character more than is normally logged
	// Shortened to a few bytes, so that what follows is within maxLogURL.
	filler := strings.Repeat("a", maxRedactInput)
	for start := maxRedactInput - len(testKey) - 2; start <= maxRedactInput+2; start++ {
		for _, sep := range []string{"/", "/x."} {
			path := "/" + filler[:start-1-len(sep)] + sep + testKey + "/photos"
			if got := redactURL(&url.URL{Path: path}); strings.Contains(got, visible) || len(got) > maxLogURL+3 {
				t.Errorf("key at %d after %q: logged %q", start, sep, got)
			}
		}
	}

	long := &url.URL{Path: "/api/shared-links/me", RawQuery: "key=" + testKey + "&x=" + filler}
	if got, want := redactURL(long), "/api/shared-links/me?<too long>"; got != want {
		t.Errorf("long query: got %q, want %q", got, want)
	}
}
