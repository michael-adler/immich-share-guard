// Rewriting of Immich's responses, and responses to requests that failed.

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
)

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
	if info != nil && info.answerTimer != nil {
		info.answerTimer.Stop()
	}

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
	info := r.Context().Value(ctxKey{}).(*reqInfo) // always set by ServeHTTP
	// The server cancels the request when reading its body fails, so one that
	// timed out would look as if the client had gone away.
	if info.body != nil && info.body.timedOut.Load() {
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
		attrs := append([]any{"status", status, "reason", truncate(ue.Error(), maxLogReason)}, requestAttrs(r, info.ip)...)
		if isFieldDrift(ue) {
			p.logLimited(p.driftLogs, slog.LevelWarn, driftMsg+": request body cut off", info.ip, attrs...)
		} else {
			p.logLimited(p.refuseLogs, slog.LevelInfo, "request body cut off", info.ip, attrs...)
		}
		// The rest of the body may still arrive, and must not be read as another
		// request. Servers built with Go 1.25 or earlier don't ensure that by
		// themselves, because checkBody replaced the request's body.
		w.Header().Set("Connection", "close")
		writeError(w, status)
		return
	}
	p.logLimited(p.errorLogs, slog.LevelError, "upstream error", info.ip, append(requestAttrs(r, info.ip), "err", err)...)
	writeError(w, http.StatusBadGateway)
}

func writeError(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"message": http.StatusText(status), "statusCode": status})
}
