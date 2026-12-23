package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// rawRequest sends head and the start of a body over its own connection, and
// returns the response. The body is never finished. It fails if there is no
// response within 5 seconds, or if the server then keeps the connection.
func rawRequest(t *testing.T, srv *httptest.Server, head, body string) *http.Response {
	t.Helper()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, head+"\r\n\r\n"+body); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("no response to a stalled body: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	if _, err := br.ReadByte(); err == nil {
		t.Error("unexpected data after the response")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Error("connection left open")
	}
	return resp
}

func postHead(path, contentType string, length int) string {
	return fmt.Sprintf("POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: %s\r\nContent-Length: %d",
		path, contentType, length)
}

const testBoundary = "XXXX"

func uploadStart() string {
	var b strings.Builder
	for _, f := range uploadRequired {
		fmt.Fprintf(&b, "--%s\r\nContent-Disposition: form-data; name=%q\r\n\r\n2026-01-02T03:04:05.000Z\r\n", testBoundary, f)
	}
	fmt.Fprintf(&b, "--%s\r\nContent-Disposition: form-data; name=%q; filename=\"a.jpg\"\r\n\r\ndata", testBoundary, uploadFile)
	return b.String()
}

func TestStalledBodies(t *testing.T) {
	const multi = "multipart/form-data; boundary=" + testBoundary
	short, long := 200*time.Millisecond, time.Hour
	for _, tc := range []struct {
		name, path, contentType, body string
		length                        int
		denied                        bool
		timeouts                      timeouts
		want                          int
	}{
		// With a denied share, the body isn't waited for at all.
		{"denied download", "/api/download/info", typeJSON, `{"assetIds":[`, 1000, true, timeouts{idle: long, refuse: short}, 401},
		{"denied upload", "/api/assets", multi, "--" + testBoundary, 1000, true, timeouts{idle: long, refuse: short}, 401},
		{"download", "/api/download/info", typeJSON, `{"assetIds":[`, 1000, false, timeouts{idle: short, refuse: short}, 408},
		{"login", "/api/shared-links/login", typeJSON, `{"password":`, 1000, false, timeouts{idle: short, refuse: short}, 408},
		{"upload fields", "/api/assets", multi, "--" + testBoundary, 1000, false, timeouts{idle: short, refuse: short}, 408},
		{"upload file", "/api/assets", multi, uploadStart(), 100_000, false, timeouts{idle: short, refuse: short}, 408},
		// Rejected while being forwarded, with more left than the server would
		// read to reuse the connection.
		{"upload bad field", "/api/assets", multi, uploadStart() + "\r\n--" + testBoundary +
			"\r\nContent-Disposition: form-data; name=\"bogus\"\r\n\r\nx", 1_000_000, false, timeouts{idle: short, refuse: short}, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			up := newUpstream(t)
			if tc.denied {
				up.respond = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }
			}
			p := newTestProxy(t, up, func(c *Config) { c.AllowUpload = true })
			p.timeouts = tc.timeouts
			srv := httptest.NewServer(p)
			defer srv.Close()
			resp := rawRequest(t, srv, postHead(tc.path+"?key="+testKey, tc.contentType, tc.length), tc.body)
			if resp.StatusCode != tc.want {
				t.Errorf("status %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

// The limits must not outlast the body: Immich may take longer to answer.
func TestBodyDeadlineCleared(t *testing.T) {
	upload := uploadStart() + "\r\n--" + testBoundary + "--\r\n"
	for _, tc := range []struct{ name, path, contentType, body string }{
		{"download", "/api/download/info", typeJSON, `{"assetIds":["` + testAsset + `"]}`},
		{"upload", "/api/assets", "multipart/form-data; boundary=" + testBoundary, upload},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			up := newUpstream(t)
			up.respond = func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					time.Sleep(600 * time.Millisecond)
				}
			}
			p := newTestProxy(t, up, func(c *Config) { c.AllowUpload = true })
			p.timeouts = timeouts{idle: 200 * time.Millisecond, refuse: 200 * time.Millisecond}
			srv := httptest.NewServer(p)
			defer srv.Close()
			for range 2 { // the second reuses the connection
				resp, err := srv.Client().Post(srv.URL+tc.path+"?key="+testKey, tc.contentType, strings.NewReader(tc.body))
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 200 {
					t.Errorf("status %d", resp.StatusCode)
				}
			}
		})
	}
}

// A slow client that keeps sending isn't cut off, even if the whole body takes
// longer than the limit.
func TestSlowBody(t *testing.T) {
	var list []string
	for i := range 10 {
		list = append(list, fmt.Sprintf(`"%s%d"`, testAsset[:len(testAsset)-1], i))
	}
	ids := strings.Join(list, ",")
	for _, tc := range []struct{ name, path, contentType, start, end string }{
		{"download", "/api/download/info", typeJSON, `{"assetIds":[` + ids, `]}`},
		{"upload", "/api/assets", "multipart/form-data; boundary=" + testBoundary,
			uploadStart(), "\r\n--" + testBoundary + "--\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			up := newUpstream(t)
			p := newTestProxy(t, up, func(c *Config) { c.AllowUpload = true })
			p.timeouts.idle = 500 * time.Millisecond
			srv := httptest.NewServer(p)
			defer srv.Close()
			pr, pw := io.Pipe()
			go func() {
				_, _ = io.WriteString(pw, tc.start)
				for range 10 {
					time.Sleep(100 * time.Millisecond)
					_, _ = io.WriteString(pw, "  ")
				}
				_, _ = io.WriteString(pw, tc.end)
				pw.Close()
			}()
			resp, err := srv.Client().Post(srv.URL+tc.path+"?key="+testKey, tc.contentType, pr)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Errorf("status %d", resp.StatusCode)
			}
			got := up.last(t)
			if got.path != tc.path {
				t.Fatalf("last request to Immich was %s", got.path)
			}
			want := "data" + strings.Repeat("  ", 10)
			if tc.contentType == typeJSON {
				want = `{"assetIds":[` + ids + `]}`
			}
			if !strings.Contains(got.body, want) {
				t.Errorf("body incomplete: %q", got.body)
			}
		})
	}
}

func TestLoginBodyLimit(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, nil)
	login := func(password string) int {
		return do(p, post("/api/shared-links/login?key="+testKey, typeJSON, `{"password":"`+password+`"}`)).Code
	}
	if got := login(strings.Repeat(`\u0061`, maxPassword)); got != 200 {
		t.Errorf("longest password, escaped: status %d", got)
	}
	if got := login(strings.Repeat("a", maxLoginBody)); got != 413 {
		t.Errorf("large body: status %d, want 413", got)
	}
}

// A client that stops reading is disconnected, but a pause by Immich that is
// longer than the limit is not held against the client.
func TestStalledReader(t *testing.T) {
	const limit = 200 * time.Millisecond
	canceled := make(chan struct{})
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/thumbnail") {
			for range 2 {
				_, _ = io.WriteString(w, "part")
				_ = http.NewResponseController(w).Flush()
				time.Sleep(2 * limit)
			}
			return
		}
		if strings.HasSuffix(r.URL.Path, "/original") {
			defer close(canceled)
			chunk := make([]byte, 1<<20)
			for {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		}
	}
	p := newTestProxy(t, up, nil)
	p.timeouts.write = limit
	srv := httptest.NewServer(p)
	defer srv.Close()

	target := srv.URL + "/api/assets/" + testAsset
	for range 2 { // the second time on the same connection
		resp, err := http.Get(target + "/thumbnail?key=" + testKey)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(b) != "partpart" {
			t.Errorf("slow response: got %q, %v", b, err)
		}
	}

	resp, err := http.Get(target + "/original?key=" + testKey)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	select {
	case <-canceled:
	case <-time.After(10 * time.Second):
		t.Error("a client that doesn't read is still served")
		resp.Body.Close()
	}
}

// Logins whose bodies arrive slowly are cut off, and meanwhile don't take the
// turns of others who log in to the same share.
func TestSlowLogins(t *testing.T) {
	up := newUpstream(t)
	p := newTestProxy(t, up, nil)
	p.timeouts = timeouts{idle: time.Hour, login: time.Second, refuse: 100 * time.Millisecond}
	srv := httptest.NewServer(p)
	defer srv.Close()
	start := time.Now()
	var conns []net.Conn
	for range 2 * guessPace.attempts {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(start.Add(10 * time.Second))
		_, _ = io.WriteString(c, postHead("/api/shared-links/login?key="+testKey, typeJSON, 7000)+"\r\n\r\n{")
		conns = append(conns, c)
		go func() { // keep sending
			for {
				time.Sleep(50 * time.Millisecond)
				if _, err := io.WriteString(c, " "); err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(200 * time.Millisecond)
	resp, err := srv.Client().Post(srv.URL+"/api/shared-links/login?key="+testKey, typeJSON, strings.NewReader(`{"password":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("login during slow ones: got %d, want 200", resp.StatusCode)
	}
	for _, c := range conns {
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusRequestTimeout {
			t.Errorf("slow login: got %d, want 408", resp.StatusCode)
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("slow logins lasted %v", d)
	}
}

// Large bodies that arrive slowly lose their slots, which others with the same
// address may need.
func TestSlowLargeBodies(t *testing.T) {
	p := newTestProxy(t, newUpstream(t), nil)
	p.timeouts = timeouts{idle: time.Hour, large: time.Second, refuse: 100 * time.Millisecond}
	srv := httptest.NewServer(p)
	defer srv.Close()
	path := "/api/download/info?key=" + testKey
	large := `{"albumId":"` + testAlbum + `"}` + strings.Repeat(" ", 2*smallBody)
	send := func() int {
		t.Helper()
		resp, err := srv.Client().Post(srv.URL+path, typeJSON, strings.NewReader(large))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	var conns []net.Conn
	for range maxLargeBodies {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(c, postHead(path, typeJSON, len(large))+"\r\n\r\n"+large[:smallBody+2])
		conns = append(conns, c)
		go func() { // keep sending
			for {
				time.Sleep(50 * time.Millisecond)
				if _, err := io.WriteString(c, " "); err != nil {
					return
				}
			}
		}()
	}
	waitFor(t, "the slots to be taken", func() bool {
		p.largeBodies.mu.Lock()
		defer p.largeBodies.mu.Unlock()
		return p.largeBodies.used["127.0.0.1"] == maxLargeBodies
	})
	for _, c := range conns {
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusRequestTimeout {
			t.Errorf("slow body: got %d, want 408", resp.StatusCode)
		}
	}
	if got := send(); got != http.StatusOK {
		t.Errorf("large body afterwards: got %d, want 200", got)
	}
}

// After a body times out, the server cancels everything else on the connection.
// It must be closed, or a front end would reuse it for other visitors, who would
// get empty responses.
func TestTimedOutConnectionClosed(t *testing.T) {
	const length = 1000
	for path, tm := range map[string]timeouts{
		"/api/shared-links/login": {idle: time.Hour, login: 200 * time.Millisecond, refuse: 5 * time.Second},
		"/api/download/info":      {idle: 200 * time.Millisecond, refuse: 5 * time.Second},
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			p := newTestProxy(t, newUpstream(t), nil)
			p.timeouts = tm
			srv := httptest.NewServer(p)
			defer srv.Close()
			c, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			_, _ = io.WriteString(c, postHead(path+"?key="+testKey, typeJSON, length)+"\r\n\r\n{")
			time.Sleep(400 * time.Millisecond)
			// The rest arrives after all, so the connection looks reusable.
			_, _ = io.WriteString(c, strings.Repeat(" ", length-1))
			br := bufio.NewReader(c)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			if resp.StatusCode != http.StatusRequestTimeout || !resp.Close {
				t.Errorf("got %d, close %v, want 408 and close", resp.StatusCode, resp.Close)
			}
			_, _ = io.WriteString(c, "GET /api/server/config HTTP/1.1\r\nHost: x\r\n\r\n")
			if resp, err := http.ReadResponse(br, nil); err == nil {
				b, _ := io.ReadAll(resp.Body)
				t.Errorf("next visitor on the connection got %d with %q", resp.StatusCode, b)
			}
		})
	}
}

// A canceled request must never look like an empty success.
func TestCanceledRequestNotEmptySuccess(t *testing.T) {
	p := newTestProxy(t, newUpstream(t), nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := do(p, get("/api/server/config").WithContext(ctx))
	if w.Code != http.StatusBadGateway || w.Header().Get("Connection") != "close" {
		t.Errorf("got %d, Connection %q, want 502, close", w.Code, w.Header().Get("Connection"))
	}
}
