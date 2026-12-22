// Time limits for reading request bodies. The server has no overall read
// timeout, because uploads can take a long time. Without these limits, a
// client that stops sending would keep its connection, and whatever has been
// buffered from it, forever.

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

// timeouts are the limits for request bodies. Tests shorten them.
type timeouts struct {
	idle   time.Duration // waiting for more of a body
	refuse time.Duration // what the server may spend on the rest of a refused body
}

var defaultTimeouts = timeouts{idle: time.Minute, refuse: 5 * time.Second}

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

// idleBody is a request body whose reads each fail after a time limit. There is
// no limit on the total, so a slow client that keeps sending isn't cut off.
type idleBody struct {
	io.ReadCloser
	w     http.ResponseWriter
	limit time.Duration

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
