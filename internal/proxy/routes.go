// The allowlists: which API routes, path parameters and query parameters
// are forwarded, with validators for their values, and which web paths are
// served.

package proxy

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// validator reports whether a single query, path, or header value is acceptable.
type validator func(string) bool

func re(pattern string) validator {
	r := regexp.MustCompile(pattern)
	return r.MatchString
}

func oneOf(values ...string) validator {
	return func(s string) bool { return slices.Contains(values, s) }
}

// Patterns used in both the API validators and the web paths.
const (
	uuidPat = `[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`
	// Share keys are 50 random bytes, base64url (67 chars) or hex (100 chars).
	shareKeyPat = `[A-Za-z0-9_-]{16,128}`
	slugPat     = `[A-Za-z0-9_.~-]{1,128}`
)

var (
	vUUID       = re(`^` + uuidPat + `$`)
	vInt        = re(`^[0-9]{1,9}$`)
	vNumber     = re(`^[0-9]{1,9}(\.[0-9]{1,9})?$`)
	vBool       = oneOf("true", "false")
	vOrder      = oneOf("asc", "desc")
	vThumbSize  = oneOf("thumbnail", "preview", "fullsize")
	vTimeBucket = re(`^[0-9]{4}-[0-9]{2}-[0-9]{2}(T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,3})?Z)?$`)
	// The web UI uses the asset thumbhash (base64) as a cache-busting "c" parameter.
	vCacheKey = re(`^[A-Za-z0-9+/=_.:-]{1,128}$`)
	// HLS segment file names. No leading dot, so no "..".
	vSegment  = re(`^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}$`)
	vShareKey = re(`^` + shareKeyPat + `$`)
	vDateTime = re(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$`)
	vSlug     = re(`^` + slugPat + `$`)
	// Any single path segment. Used only for spec routes the proxy doesn't
	// serve, to classify blocked requests.
	vAny = re(`^[^/]+$`)
)

// pathParams maps path parameter names used in route patterns to validators.
// The names match Immich's OpenAPI spec, so patterns compare directly.
var pathParams = map[string]validator{
	"id":           vUUID,
	"sessionId":    vUUID,
	"variantIndex": vInt,
	"filename":     vSegment,
}

// undocumentedQuery lists query parameters the web UI sends that Immich's
// spec doesn't document. The drift check doesn't report them as stale.
var undocumentedQuery = map[string]string{
	"c": "cache-busting parameter added by the web UI, ignored by Immich",
}

// excludedShareRoutes are routes that accept share keys but are deliberately
// not allowed. Keys are "METHOD /path" as in the OpenAPI spec.
var excludedShareRoutes = map[string]string{
	"POST /search/metadata": "only used by the /search page, never the share page",
	"POST /assets":          "uploads, enabled with SHARE_GUARD_ALLOW_UPLOAD",
	// Resumable uploads, new (Alpha) in Immich 4.0. The 4.0 web uploader
	// still uses POST /assets.
	"POST /uploads":             "resumable uploads, not used by the web app",
	"GET /uploads/{id}":         "resumable uploads, not used by the web app",
	"PATCH /uploads/{id}":       "resumable uploads, not used by the web app",
	"DELETE /uploads/{id}":      "resumable uploads, not used by the web app",
	"PUT /uploads/{id}/sidecar": "resumable uploads, not used by the web app",
}

type bodyKind int

const (
	bodyNone   bodyKind = iota // request must not have a body
	bodyCanon                  // body is parsed, validated, and re-encoded by bodyFn
	bodyUpload                 // fields are validated, the file is streamed (see upload.go)
)

// bodyFn validates a raw request body and returns the canonical body and
// content type to forward upstream.
type bodyFn func(raw []byte, contentType string) (canon []byte, canonType string, err error)

// access is how a route's share key and password are checked.
type access int

const (
	// accessShare requires a share whose content is accessible with the
	// visitor's share cookie (see sharecheck.go). It is the zero value, so it
	// applies unless a route says otherwise.
	//
	//lint:ignore U1000 admit handles it in its default case, so that an unknown value fails closed
	accessShare access = iota
	// accessLogin requires a share that exists. Immich checks the password in
	// the request, so it waits for a turn at the share's gate (see gate.go).
	accessLogin
	// accessKnown requires a share that exists. Immich checks the share cookie.
	accessKnown
	// accessPublic requires no share key.
	accessPublic
)

type segment struct {
	literal string
	param   validator // nil for a literal segment
}

type route struct {
	method  string
	pattern string // relative to /api/, e.g. "assets/{id}/thumbnail"
	segs    []segment
	access  access
	// file marks routes that send files, whose ETags the client may use. On
	// others the ETag is a hash of the unscrubbed JSON and must stay hidden.
	file bool

	// Every query parameter Immich documents for the route must be either
	// allowed (query) or denied with a reason (deny). key and slug are
	// handled for all routes. The drift check reports anything else.
	query    map[string]validator
	deny     map[string]string
	required []string
	// Header parameters are treated the same way.
	headers     map[string]validator // validated when present
	denyHeaders map[string]string

	body     bodyKind
	bodyFn   bodyFn
	bodySpec *bodyPolicy // field decisions, for routes with a body
	maxBody  int64       // limit for bodyCanon, if lower than Config.MaxBody
}

// id returns the route's key in the OpenAPI spec, e.g. "GET /assets/{id}".
func (rt *route) id() string { return rt.method + " /" + rt.pattern }

func (rt *route) String() string { return rt.id() }

// compile parses the pattern. With lenient, path parameters match any
// segment, which is used for spec routes the proxy doesn't serve.
func (rt *route) compile(lenient bool) *route {
	for _, s := range strings.Split(rt.pattern, "/") {
		if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
			v, ok := pathParams[s[1:len(s)-1]]
			switch {
			case lenient:
				v = vAny
			case !ok:
				panic(fmt.Sprintf("route %q: unknown path parameter %s", rt.pattern, s))
			}
			rt.segs = append(rt.segs, segment{param: v})
		} else {
			rt.segs = append(rt.segs, segment{literal: s})
		}
	}
	return rt
}

func (rt *route) matches(method string, parts []string) bool {
	if method != rt.method && !(method == http.MethodHead && rt.method == http.MethodGet) {
		return false
	}
	if len(parts) != len(rt.segs) {
		return false
	}
	for i, s := range rt.segs {
		if s.param == nil {
			if parts[i] != s.literal {
				return false
			}
		} else if !s.param(parts[i]) {
			return false
		}
	}
	return true
}

// Timeline filters Immich documents but the share page never sends.
var timelineDeny = map[string]string{
	"userId":          "share keys can't read user timelines",
	"tagId":           "share keys can't read tags",
	"personId":        "filters an album by person, and Immich doesn't check it for share keys",
	"withPartners":    "partner timelines aren't shared",
	"visibility":      "not used by the share page",
	"isFavorite":      "not used by the share page",
	"isTrashed":       "not used by the share page",
	"orderBy":         "not used by the share page",
	"bbox":            "not used by the share page",
	"withCoordinates": "not used by the share page",
	"hasCoordinates":  "only used by the geolocation utility page",
	"withStacked":     "not used by the share page",
}

// buildRoutes returns the API allowlist. It is the subset of Immich's
// shared-link routes that the web share page uses, plus the public bootstrap
// routes the web app loads at startup. Query parameters are limited to what
// the web UI sends. excludedShareRoutes lists the shared-link routes left out.
func buildRoutes(cfg Config) []*route {
	media := map[string]validator{"c": vCacheKey, "edited": vBool}
	thumb := map[string]validator{"c": vCacheKey, "edited": vBool, "size": vThumbSize}
	timeline := map[string]validator{"albumId": vUUID, "order": vOrder}
	bucket := map[string]validator{"albumId": vUUID, "order": vOrder, "timeBucket": vTimeBucket}

	rs := []*route{
		{method: http.MethodGet, pattern: "server/config", access: accessPublic},
		{method: http.MethodGet, pattern: "server/features", access: accessPublic},
		// Loaded at startup by the web app's upload manager, even without uploads.
		{method: http.MethodGet, pattern: "server/media-types", access: accessPublic},
		// Loaded at startup since Immich 3.4 (the route exists since 3.2).
		{method: http.MethodGet, pattern: "public/config", access: accessPublic},

		{method: http.MethodGet, pattern: "shared-links/me", access: accessKnown},
		{method: http.MethodPost, pattern: "shared-links/login", access: accessLogin,
			body: bodyCanon, bodyFn: canonLogin, bodySpec: &loginPolicy, maxBody: maxLoginBody},

		{method: http.MethodGet, pattern: "albums/{id}"},
		{method: http.MethodGet, pattern: "albums/{id}/map-markers"},

		{method: http.MethodGet, pattern: "timeline/buckets", query: timeline, deny: timelineDeny,
			required: []string{"albumId"}},
		{method: http.MethodGet, pattern: "timeline/bucket", query: bucket, deny: timelineDeny,
			required: []string{"albumId", "timeBucket"}},

		{method: http.MethodGet, pattern: "assets/{id}"},
		{method: http.MethodGet, pattern: "assets/{id}/thumbnail", file: true, query: thumb},
		{method: http.MethodGet, pattern: "assets/{id}/original", file: true, query: media},
		{method: http.MethodGet, pattern: "assets/{id}/video/playback", file: true, query: map[string]validator{"c": vCacheKey}},
		{method: http.MethodGet, pattern: "assets/{id}/video/stream/main.m3u8"},
		{method: http.MethodGet, pattern: "assets/{id}/video/stream/{sessionId}/{variantIndex}/playlist.m3u8",
			headers: map[string]validator{"X-Immich-Hls-Pos": vNumber}},
		{method: http.MethodGet, pattern: "assets/{id}/video/stream/{sessionId}/{variantIndex}/{filename}",
			headers: map[string]validator{"X-Immich-Hls-Msn": vInt}},
		{method: http.MethodDelete, pattern: "assets/{id}/video/stream/{sessionId}"},

		{method: http.MethodPost, pattern: "download/info",
			body: bodyCanon, bodyFn: canonDownloadInfo, bodySpec: &downloadInfoPolicy},
		{method: http.MethodPost, pattern: "download/archive",
			body: bodyCanon, bodyFn: canonDownloadArchive, bodySpec: &downloadArchivePolicy},
	}
	if cfg.AllowUpload {
		rs = append(rs, &route{method: http.MethodPost, pattern: "assets",
			body: bodyUpload, bodySpec: &uploadPolicy,
			denyHeaders: map[string]string{
				"X-Immich-Checksum": "would reveal whether the owner has a file, even one outside the share",
			}})
	}
	for _, rt := range rs {
		rt.compile(false)
	}
	return rs
}

func matchRoute(routes []*route, method, rel string) *route {
	parts := strings.Split(rel, "/")
	for _, rt := range routes {
		if rt.matches(method, parts) {
			return rt
		}
	}
	return nil
}

// Bytes in a share key.
const shareKeyBytes = 50

// canonShareKey returns the one spelling used for a share key. Immich decodes a
// key of 100 characters as hex, and any other as base64url, where the last
// character has unused bits. Several spellings would each get a gate for the
// share's password. A key of the wrong length isn't valid, and is unchanged.
func canonShareKey(key string) string {
	decode := base64.RawURLEncoding.DecodeString
	if len(key) == 2*shareKeyBytes {
		decode = hex.DecodeString
	}
	if b, err := decode(key); err == nil && len(b) == shareKeyBytes {
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return key
}

// The part of a share page's path after the key or slug, from the SvelteKit
// route share/[key]/[[photos=photos]]/[[assetId=id]].
const webShareTail = `(/photos)?(/` + uuidPat + `)?/?$`

// Web (non-API) paths. Everything here is GET/HEAD only.
var (
	// Any single-segment root file with an asset extension. This covers
	// Immich's web/static (favicons, skeletons, manifest), custom.css, and
	// files browsers request on their own. Names Immich doesn't have get its
	// generic app page, which exposes nothing.
	reWebStatic = regexp.MustCompile(`^/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}\.(png|ico|svg|json|css|txt|webmanifest)$`)
	reWebApp    = regexp.MustCompile(`^/_app/[A-Za-z0-9_.~/-]+$`)
	reWebShare  = regexp.MustCompile(`^/share/` + shareKeyPat + webShareTail)
	reWebSlug   = regexp.MustCompile(`^/s/` + slugPat + webShareTail)
)

// The web app's service worker, which SvelteKit registers on every page. It
// merges and cancels thumbnail requests. It is the only script outside /_app.
const webServiceWorker = "/service-worker.js"

func webPathAllowed(path string, allowSlugs bool) bool {
	switch {
	case path == webServiceWorker, reWebStatic.MatchString(path), reWebApp.MatchString(path), reWebShare.MatchString(path):
		return true
	case allowSlugs && reWebSlug.MatchString(path):
		return true
	}
	return false
}
