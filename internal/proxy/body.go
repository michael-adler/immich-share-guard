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
	"unicode"
)

const maxAssetIDs = 100_000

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

// decodeChecked decodes a JSON object into v. Every top-level field name must
// pass the policy exactly (Go's own decoding would match names
// case-insensitively), and there must be no trailing data.
func decodeChecked(raw []byte, policy *bodyPolicy, v any) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return errors.New("body must be a JSON object")
	}
	for _, k := range sortedKeys(top) {
		if err := policy.check(k); err != nil {
			return err
		}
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
		return nil, fmt.Errorf("too many asset IDs (%d)", len(ids))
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
