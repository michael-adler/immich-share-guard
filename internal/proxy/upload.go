// Validation and re-encoding of uploads (POST assets). The fields come before
// the file, as the web UI sends them, so they are checked before anything is
// forwarded. The file is then streamed through, up to the size limit if one is
// set.

package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"net/http"
	"unicode"
	"unicode/utf8"
)

const (
	uploadFile = "assetData"
	// Limit for everything before the file's contents.
	maxUploadFields = 64 << 10
)

var errUploadTooLarge = errors.New("upload too large")

// uploadFields validates the form fields. The web UI sends all of them.
var uploadFields = map[string]validator{
	"fileCreatedAt":  vDateTime,
	"fileModifiedAt": vDateTime,
	"isFavorite":     oneOf("false"),
}

var uploadPolicy = bodyPolicy{
	allowed: append(sortedKeys(uploadFields), uploadFile),
	deny: map[string]string{
		"duration":         "not sent by the share page",
		"filename":         "would override the file's own name",
		"livePhotoVideoId": "not sent by the share page",
		"metadata":         "not sent by the share page",
		"sidecarData":      "a sidecar can override the file's metadata",
		"visibility":       "would hide the upload from the owner's timeline",
	},
}

// canonUpload checks the form up to the start of the file and replaces the
// body with a re-encoded one. In log-only mode the original is forwarded.
func (p *Proxy) canonUpload(r *http.Request, info *reqInfo) verdict {
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" {
		return reject(http.StatusUnsupportedMediaType, "content type must be multipart/form-data")
	}
	if r.Header.Get("Content-Encoding") != "" {
		return reject(http.StatusUnsupportedMediaType, "encoded request body")
	}
	if p.cfg.MaxUpload > 0 && r.ContentLength-maxUploadFields > p.cfg.MaxUpload {
		return reject(http.StatusRequestEntityTooLarge, errUploadTooLarge.Error())
	}
	if r.Body == nil {
		r.Body = http.NoBody
	}

	orig := r.Body
	head := &headReader{r: orig, recording: true}
	body, contentType, err := p.uploadBody(multipart.NewReader(head, params["boundary"]), info)
	head.recording = false
	if err != nil || p.cfg.LogOnly {
		r.Body = readCloser{io.MultiReader(bytes.NewReader(head.buf.Bytes()), orig), orig}
	}
	if err != nil {
		var fe *fieldError
		if errors.As(err, &fe) && fe.reason == "" {
			return drifted(http.StatusBadRequest, "invalid upload: "+err.Error())
		}
		return reject(http.StatusBadRequest, "invalid upload: "+err.Error())
	}
	if !p.cfg.LogOnly {
		r.Body = readCloser{body, orig}
		r.ContentLength = -1
		r.TransferEncoding = nil
		r.Header.Del("Content-Length")
		r.Header.Set("Content-Type", contentType)
	}
	return allow
}

// uploadBody reads the fields and returns the re-encoded form.
func (p *Proxy) uploadBody(mr *multipart.Reader, info *reqInfo) (io.Reader, string, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	seen := map[string]bool{}
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			return nil, "", errors.New(uploadFile + " missing")
		}
		if err != nil {
			return nil, "", err
		}
		name := part.FormName()
		if err := uploadPolicy.check(name); err != nil {
			return nil, "", err
		}
		if name == uploadFile {
			for _, f := range sortedKeys(uploadFields) {
				if !seen[f] {
					return nil, "", fmt.Errorf("%s missing before %s", f, uploadFile)
				}
			}
			if err := checkUploadName(part.FileName()); err != nil {
				return nil, "", err
			}
			if _, err := mw.CreateFormFile(uploadFile, part.FileName()); err != nil {
				return nil, "", err
			}
			n := buf.Len()
			if err := mw.Close(); err != nil {
				return nil, "", err
			}
			file := &uploadReader{mr: mr, file: part, left: math.MaxInt64, info: info}
			if p.cfg.MaxUpload > 0 {
				file.left = p.cfg.MaxUpload
			}
			return io.MultiReader(bytes.NewReader(buf.Bytes()[:n]), file, bytes.NewReader(buf.Bytes()[n:])),
				mw.FormDataContentType(), nil
		}
		if seen[name] {
			return nil, "", fmt.Errorf("repeated field %q", name)
		}
		seen[name] = true
		val, err := io.ReadAll(part)
		if err != nil {
			return nil, "", err
		}
		if !uploadFields[name](string(val)) {
			return nil, "", fmt.Errorf("invalid value for field %q", name)
		}
		if err := mw.WriteField(name, string(val)); err != nil {
			return nil, "", err
		}
	}
}

func checkUploadName(name string) error {
	if name == "" || len(name) > 255 || !utf8.ValidString(name) {
		return errors.New("file name missing, too long, or not UTF-8")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return errors.New("invalid character in file name")
		}
	}
	return nil
}

// headReader keeps a copy of what is read while recording, so the original
// body can be restored, and limits it to maxUploadFields.
type headReader struct {
	r         io.Reader
	buf       bytes.Buffer
	recording bool
}

func (h *headReader) Read(b []byte) (int, error) {
	if !h.recording {
		return h.r.Read(b)
	}
	room := maxUploadFields - h.buf.Len()
	if room <= 0 {
		return 0, errors.New("form fields too large")
	}
	n, err := h.r.Read(b[:min(len(b), room)])
	h.buf.Write(b[:n])
	return n, err
}

// uploadReader reads the file, and fails if it is too large, cut short, or
// not the last part. A failure aborts the request to Immich, which then
// deletes the partial file.
type uploadReader struct {
	mr   *multipart.Reader
	file io.Reader
	left int64
	info *reqInfo
}

func (u *uploadReader) Read(b []byte) (int, error) {
	n, err := u.file.Read(b)
	u.left -= int64(n)
	switch {
	case u.left < 0:
		n, err = 0, errUploadTooLarge
	case errors.Is(err, io.EOF):
		if _, next := u.mr.NextPart(); next == nil {
			err = errors.New("unexpected part after " + uploadFile)
		} else if next != io.EOF {
			err = next
		}
	}
	if err != nil && err != io.EOF {
		u.info.uploadErr.CompareAndSwap(nil, &err)
	}
	return n, err
}
