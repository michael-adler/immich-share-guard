// Removal of server filesystem paths, user email addresses, and share
// passwords from JSON documents, so share viewers don't learn the server's
// layout, its users' logins, or a share's password. It applies to every JSON
// API response, so fields added in future Immich versions are covered too.
//
//   - originalPath is reduced to its base name. The web UI displays it and
//     reads the file extension from it, so the base name keeps both working.
//   - Any other string field whose name ends in "Path" (for example
//     profileImagePath) is blanked. The UI treats an empty profileImagePath
//     as "no picture" and shows initials, which is right here because the
//     profile image route isn't served.
//   - Any string field named "email" is blanked. Immich includes the email
//     address of every album user and asset owner (the login name for
//     their Immich account). The web UI only shows it in avatar tooltips.
//   - Any string field named "password" is blanked. Immich returns a
//     shared link's password in plain text from shared-links/me once the
//     visitor has logged in, so anyone holding the share cookie could read
//     it. Only the owner's shared-link management pages read it.
//
// A document is rewritten as it is read, because holding a large one in memory
// as Go values takes many times its size.

package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
)

// scrubHead is how much of a scrubbed response is produced before its headers
// are sent. A shorter one gets a Content-Length, and an error in it is
// reported to the client. After an error further on, the response is cut off.
const scrubHead = 64 << 10

var errScrubTooLarge = errors.New("JSON response too large to scrub")

// scrubReader applies the rules at the top of this file to a JSON document.
type scrubReader struct {
	dec    *json.Decoder
	out    bytes.Buffer // scrubbed, not read yet
	enc    *json.Encoder
	levels []jsonLevel // the arrays and objects around the current position
	err    error       // why there is no more, io.EOF at the end
}

type jsonLevel struct {
	object bool
	tokens int    // values so far, and keys in an object
	key    string // the latest one
}

// newScrubReader returns a reader for the scrubbed form of src, which may have
// up to limit bytes.
func newScrubReader(src io.Reader, limit int64) *scrubReader {
	s := &scrubReader{dec: json.NewDecoder(&maxReader{src, limit})}
	s.dec.UseNumber()
	s.enc = json.NewEncoder(&s.out)
	s.enc.SetEscapeHTML(false)
	return s
}

func (s *scrubReader) Read(p []byte) (int, error) {
	s.fill(len(p))
	if s.out.Len() == 0 && len(p) > 0 {
		return 0, s.err
	}
	return s.out.Read(p)
}

// fill continues until n bytes can be read or there is nothing more.
func (s *scrubReader) fill(n int) {
	for s.err == nil && s.out.Len() < n {
		s.err = s.next()
	}
}

// next rewrites one token.
func (s *scrubReader) next() error {
	tok, err := s.dec.Token()
	if err != nil {
		if err == io.EOF && len(s.levels) > 0 {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	if tok == json.Delim('}') || tok == json.Delim(']') {
		s.out.WriteString(tok.(json.Delim).String())
		s.levels = s.levels[:len(s.levels)-1]
		return s.valueDone()
	}

	field := "" // the name, if the token is the value of one
	if len(s.levels) > 0 {
		l := &s.levels[len(s.levels)-1]
		isKey := l.object && l.tokens%2 == 0
		switch {
		case l.object && !isKey:
			s.out.WriteByte(':')
			field = l.key
		case l.tokens > 0:
			s.out.WriteByte(',')
		}
		l.tokens++
		if isKey {
			l.key = tok.(string)
			return s.encode(l.key)
		}
	}
	switch t := tok.(type) {
	case json.Delim:
		s.out.WriteString(t.String())
		s.levels = append(s.levels, jsonLevel{object: t == '{'})
		return nil
	case string:
		tok = scrubField(field, t)
	}
	if err := s.encode(tok); err != nil {
		return err
	}
	return s.valueDone()
}

// valueDone returns io.EOF if the value that just ended was the whole document.
func (s *scrubReader) valueDone() error {
	if len(s.levels) == 0 {
		return io.EOF
	}
	return nil
}

// encode writes a value that isn't an array or object.
func (s *scrubReader) encode(v any) error {
	err := s.enc.Encode(v)
	if err == nil {
		s.out.Truncate(s.out.Len() - 1) // the newline Encode adds
	}
	return err
}

// scrubField returns the value to send for a string field.
func scrubField(name, value string) string {
	switch {
	case name == "originalPath":
		return baseName(value)
	case strings.HasSuffix(name, "Path"), name == "email", name == "password":
		return ""
	}
	return value
}

// maxReader fails if there are more than left bytes.
type maxReader struct {
	r    io.Reader
	left int64
}

func (m *maxReader) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if m.left -= int64(n); m.left < 0 {
		return 0, errScrubTooLarge
	}
	return n, err
}

func baseName(p string) string {
	if p == "" {
		return p
	}
	// Handle Windows-style paths from external libraries as well.
	return path.Base(strings.ReplaceAll(p, `\`, "/"))
}
