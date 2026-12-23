// Validation and re-encoding of the request bodies the share page sends
// (share password login and download requests). A body is decoded with
// exact field names and encoded again, so Immich only parses what the proxy
// produced.

package proxy

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const maxAssetIDs = 100_000

var errTooManyIDs = fmt.Errorf("more than %d asset IDs", maxAssetIDs)

// maxFormPairs is more than any form has, and small enough to parse.
const maxFormPairs = 16

const (
	maxPassword = 1024
	// JSON can escape each byte of a password as six.
	maxLoginBody = 6*maxPassword + 1024
)

const (
	typeJSON = "application/json"
	typeForm = "application/x-www-form-urlencoded"
)

// bodyPolicy records the decision for every field of a request body: allowed
// fields come from the canonical struct, denied fields carry a reason. The
// drift check compares both against Immich's spec.
type bodyPolicy struct {
	allowed []string
	deny    map[string]string
}

// fieldError reports a body field that isn't allowed, or one that is missing
// or misplaced. An empty reason means the web UI may have caused it, which
// suggests an Immich API change.
type fieldError struct {
	field, reason string
	problem       string // without a reason: what is wrong, "unknown" if empty
}

func (e *fieldError) Error() string {
	if e.reason == "" {
		return cmp.Or(e.problem, "unknown") + " field " + strconv.Quote(truncate(e.field, 40))
	}
	return "field " + strconv.Quote(e.field) + " not allowed: " + e.reason
}

// isFieldDrift reports whether a body error suggests an Immich API change.
func isFieldDrift(err error) bool {
	var fe *fieldError
	return errors.As(err, &fe) && fe.reason == ""
}

// rejectBody returns the verdict for a body that failed validation.
func rejectBody(what string, err error) verdict {
	v := reject(bodyErrorStatus(err), "invalid "+what+": "+err.Error())
	v.drift = isFieldDrift(err)
	return v
}

// bodyErrorStatus returns the response status for an error from reading or
// validating a request body.
func bodyErrorStatus(err error) int {
	switch {
	case errors.Is(err, errUploadTooLarge):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, os.ErrDeadlineExceeded):
		return http.StatusRequestTimeout
	}
	return http.StatusBadRequest
}

func (p *bodyPolicy) check(field string) error {
	if slices.Contains(p.allowed, field) {
		return nil
	}
	return &fieldError{field: field, reason: p.deny[field]}
}

// jsonFields returns the JSON field names of a struct.
func jsonFields(v any) []string {
	t := reflect.TypeOf(v)
	var names []string
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			names = append(names, name)
		}
	}
	return names
}

// Canonical request bodies. Field names must match Immich's DTOs exactly.

type loginBody struct {
	Password *string `json:"password"`
}

type downloadInfoBody struct {
	AlbumID     *string  `json:"albumId,omitempty"`
	AssetIDs    []string `json:"assetIds,omitempty"`
	ArchiveSize *int64   `json:"archiveSize,omitempty"`
}

type downloadArchiveBody struct {
	AssetIDs    []string `json:"assetIds"`
	ArchiveName *string  `json:"archiveName,omitempty"`
	Edited      *bool    `json:"edited,omitempty"`
}

var (
	loginPolicy        = bodyPolicy{allowed: jsonFields(loginBody{})}
	downloadInfoPolicy = bodyPolicy{
		allowed: jsonFields(downloadInfoBody{}),
		deny:    map[string]string{"userId": "share keys can't download other users' assets"},
	}
	downloadArchivePolicy = bodyPolicy{allowed: jsonFields(downloadArchiveBody{})}
)

func mediaType(contentType string) string {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return ""
	}
	return mt
}

// scanBody checks a JSON object token by token, before it is decoded. Decoding
// many small values takes many times the size of the body, so this stops at the
// first field the policy doesn't allow, and at too many list elements. Field
// names must match exactly. Go's own decoding would ignore case.
func scanBody(raw []byte, policy *bodyPolicy) error {
	errNotObject := errors.New("body must be a JSON object")
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errNotObject
	}
	elements := 0
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return errNotObject
		}
		if err := policy.check(key.(string)); err != nil {
			return err
		}
		tok, err := dec.Token()
		if err != nil {
			return errNotObject
		}
		switch tok {
		case json.Delim('{'):
			return fmt.Errorf("field %q must not be an object", key)
		case json.Delim('['):
			for dec.More() {
				if elements++; elements > maxAssetIDs {
					return errTooManyIDs
				}
				tok, err := dec.Token()
				if err != nil {
					return errNotObject
				}
				if _, nested := tok.(json.Delim); nested {
					return fmt.Errorf("nested value in field %q", key)
				}
			}
			if _, err := dec.Token(); err != nil { // the closing bracket
				return errNotObject
			}
		}
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return errNotObject
	}
	return nil
}

// decodeChecked decodes a JSON object into v. The object must pass scanBody,
// and there must be no trailing data.
func decodeChecked(raw []byte, policy *bodyPolicy, v any) error {
	if err := scanBody(raw, policy); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// canonUUIDs validates asset IDs and returns them in lower case, without
// repeats. Immich adds a file to a zip archive each time its ID is listed, so
// repeats could make a huge archive from a single photo.
func canonUUIDs(ids []string) ([]string, error) {
	if len(ids) > maxAssetIDs {
		return nil, errTooManyIDs
	}
	var out []string
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !vUUID(id) {
			return nil, fmt.Errorf("invalid asset ID %q", truncate(id, 40))
		}
		if id = strings.ToLower(id); !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

// canonJSON returns a bodyFn for a JSON body with T's fields. validate checks
// the decoded values, and may replace them with canonical ones.
func canonJSON[T any](policy *bodyPolicy, validate func(*T) error) bodyFn {
	return func(raw []byte, contentType string) ([]byte, string, error) {
		if mediaType(contentType) != typeJSON {
			return nil, "", fmt.Errorf("content type %q, want %s", contentType, typeJSON)
		}
		var b T
		if err := decodeChecked(raw, policy, &b); err != nil {
			return nil, "", err
		}
		if err := validate(&b); err != nil {
			return nil, "", err
		}
		out, err := json.Marshal(b)
		return out, typeJSON, err
	}
}

var (
	canonLogin        = canonJSON(&loginPolicy, (*loginBody).validate)               // POST shared-links/login
	canonDownloadInfo = canonJSON(&downloadInfoPolicy, (*downloadInfoBody).validate) // POST download/info
	canonArchiveJSON  = canonJSON(&downloadArchivePolicy, (*downloadArchiveBody).validate)
)

func (b *loginBody) validate() error {
	if b.Password == nil || *b.Password == "" || len(*b.Password) > maxPassword {
		return errors.New("password missing or too long")
	}
	return nil
}

func (b *downloadInfoBody) validate() (err error) {
	if b.AlbumID == nil && len(b.AssetIDs) == 0 {
		return errors.New("need albumId or assetIds")
	}
	if b.AlbumID != nil && !vUUID(*b.AlbumID) {
		return errors.New("invalid albumId")
	}
	if b.AssetIDs, err = canonUUIDs(b.AssetIDs); err != nil {
		return err
	}
	if b.ArchiveSize != nil && *b.ArchiveSize < 1 {
		return errors.New("invalid archiveSize")
	}
	return nil
}

func (b *downloadArchiveBody) validate() (err error) {
	if len(b.AssetIDs) == 0 {
		return errors.New("assetIds missing")
	}
	if b.AssetIDs, err = canonUUIDs(b.AssetIDs); err != nil {
		return err
	}
	if b.ArchiveName != nil {
		return checkArchiveName(*b.ArchiveName)
	}
	return nil
}

func checkArchiveName(name string) error {
	if len(name) > 512 {
		return errors.New("archiveName too long")
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == '/' || r == '\\' {
			return errors.New("invalid character in archiveName")
		}
	}
	return nil
}

// POST download/archive. The web UI submits an HTML form. Immich also accepts
// JSON, which is what its spec documents. The body is re-encoded in the
// format it arrived in.
func canonDownloadArchive(raw []byte, contentType string) ([]byte, string, error) {
	switch mediaType(contentType) {
	case typeForm:
		return canonArchiveForm(raw)
	case typeJSON:
		return canonArchiveJSON(raw, contentType)
	}
	return nil, "", fmt.Errorf("unsupported content type %q", contentType)
}

// canonArchiveForm handles the form: assetIds=<comma-separated>, archiveName,
// edited.
func canonArchiveForm(raw []byte) ([]byte, string, error) {
	// As in scanBody, don't let many small values take a lot of memory.
	if bytes.Count(raw, []byte("&")) >= maxFormPairs {
		return nil, "", errors.New("too many form fields")
	}
	vals, err := url.ParseQuery(string(raw))
	if err != nil {
		return nil, "", err
	}
	var b downloadArchiveBody
	for _, k := range sortedKeys(vals) {
		if err := downloadArchivePolicy.check(k); err != nil {
			return nil, "", err
		}
		if len(vals[k]) != 1 {
			return nil, "", fmt.Errorf("repeated form field %q", k)
		}
		v := vals[k][0]
		switch k {
		case "assetIds":
			if strings.Count(v, ",") >= maxAssetIDs {
				return nil, "", errTooManyIDs
			}
			b.AssetIDs = strings.Split(v, ",")
		case "archiveName":
			b.ArchiveName = &v
		case "edited":
			if !vBool(v) {
				return nil, "", errors.New("invalid edited")
			}
			edited := v == "true"
			b.Edited = &edited
		default:
			// A field added to downloadArchiveBody without form handling.
			return nil, "", &fieldError{field: k}
		}
	}
	if err := b.validate(); err != nil {
		return nil, "", err
	}
	out := url.Values{"assetIds": {strings.Join(b.AssetIDs, ",")}}
	if b.ArchiveName != nil {
		out.Set("archiveName", *b.ArchiveName)
	}
	if b.Edited != nil {
		out.Set("edited", strconv.FormatBool(*b.Edited))
	}
	return []byte(out.Encode()), typeForm, nil
}

const (
	// Bodies up to this size aren't counted. It holds about 1600 asset IDs.
	smallBody = 64 << 10
	// Larger bodies that one client may send at once, because each is held in
	// memory until it has been checked.
	maxLargeBodies = 2
)

// clientSlots limits what each client (see clientNetwork) does at the same time.
// It is safe for concurrent use.
type clientSlots struct {
	limit int
	mu    sync.Mutex
	used  map[string]int
}

func newClientSlots(limit int) *clientSlots {
	return &clientSlots{limit: limit, used: map[string]int{}}
}

// acquire takes a slot and reports whether there was one. If so, the caller
// must release it.
func (c *clientSlots) acquire(ip string) bool {
	client := clientNetwork(ip)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.used[client] >= c.limit {
		return false
	}
	c.used[client]++
	return true
}

func (c *clientSlots) release(ip string) {
	client := clientNetwork(ip)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.used[client]--; c.used[client] <= 0 {
		delete(c.used, client)
	}
}

// checkBody validates the request's body and replaces it with a canonical
// version. If that fails, the original body is restored, so log-only mode can
// forward it. It must run after admit. Otherwise a client without a valid
// share key could make the proxy buffer large bodies. The exception is a login,
// whose body is read before the share check (see ServeHTTP). It is small, and has
// a limit on the total time.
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
		if p.timeouts.large > 0 && !p.cfg.LogOnly {
			// Others with the same address may need the slot.
			info.body.until = time.Now().Add(p.timeouts.large)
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
