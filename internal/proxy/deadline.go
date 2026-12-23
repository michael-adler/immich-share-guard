// Time limits for reading request bodies and writing responses. The server has
// no overall timeouts, because uploads and downloads can take a long time.
// Without these limits, a client that stops sending or receiving would keep its
// connection, the one to Immich, and whatever has been buffered, forever.

package proxy

import (
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// timeouts are the limits. Tests shorten them.
type timeouts struct {
	idle   time.Duration // waiting for more of a body
	login  time.Duration // receiving all of a login's body (0: no limit)
	large  time.Duration // receiving the rest of a large body (0: no limit)
	refuse time.Duration // what the server may spend on the rest of a refused body
	answer time.Duration // waiting for Immich to answer a login (0: no limit)
	write  time.Duration // waiting for the client to take one write of a response
}

// maxAnswer is how long Immich may take to answer a question about a share or a
// login. Others can be waiting for the turn that it holds.
const maxAnswer = 15 * time.Second

var defaultTimeouts = timeouts{idle: time.Minute, login: 10 * time.Second, large: time.Minute,
	refuse: 5 * time.Second, answer: maxAnswer, write: 5 * time.Minute}

// setReadDeadline limits reads from the client to d from now, or removes the
// limit if d is 0. The only error is that w doesn't support deadlines, which
// happens in tests that use a ResponseRecorder.
func setReadDeadline(w http.ResponseWriter, d time.Duration) {
	var t time.Time
	if d > 0 {
		t = time.Now().Add(d)
	}
	_ = http.NewResponseController(w).SetReadDeadline(t)
}

// idleBody is a request body whose reads each fail after a time limit. Unless
// until is set, there is no limit on the total, so a slow client that keeps
// sending isn't cut off.
type idleBody struct {
	io.ReadCloser
	w     http.ResponseWriter
	limit time.Duration
	until time.Time // when the whole body must have arrived, if set

	timedOut atomic.Bool // a read failed because of the limit

	mu     sync.Mutex
	closed bool
}

func (b *idleBody) Read(p []byte) (int, error) {
	b.setDeadline(b.limit)
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		// The server now watches the connection for a disconnect, and would
		// take a timeout for one while Immich is processing the request.
		b.setDeadline(0)
	} else if errors.Is(err, os.ErrDeadlineExceeded) {
		b.timedOut.Store(true)
	}
	return n, err
}

// setDeadline does nothing once the body is closed. The transport can still
// be reading then, and the connection may be serving its next request.
func (b *idleBody) setDeadline(d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d > 0 && !b.until.IsZero() {
		d = max(min(d, time.Until(b.until)), 1)
	}
	if !b.closed {
		setReadDeadline(b.w, d)
	}
}

func (b *idleBody) Close() error {
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	return b.ReadCloser.Close()
}

// idleWriter fails a response if the client stops taking it. There is no limit
// on the total, or on the time spent waiting for Immich between writes.
type idleWriter struct {
	http.ResponseWriter
	limit time.Duration
}

// extend restarts the time limit. The error is ignored as in setReadDeadline.
func (w *idleWriter) extend() {
	if w.limit > 0 {
		_ = http.NewResponseController(w.ResponseWriter).SetWriteDeadline(time.Now().Add(w.limit))
	}
}

func (w *idleWriter) WriteHeader(status int) {
	w.extend() // an informational response is sent at once
	w.ResponseWriter.WriteHeader(status)
}

func (w *idleWriter) Write(p []byte) (int, error) {
	w.extend()
	return w.ResponseWriter.Write(p)
}

// FlushError and Unwrap are used by http.ResponseController.
func (w *idleWriter) FlushError() error {
	w.extend()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *idleWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
