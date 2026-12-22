package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
)

func scrubString(s string) (string, error) {
	// One byte at a time, to split tokens everywhere.
	b, err := io.ReadAll(newScrubReader(iotest.OneByteReader(strings.NewReader(s)), 1<<20))
	return string(b), err
}

func TestScrub(t *testing.T) {
	for in, want := range map[string]string{
		"":      "",
		" \n ":  "",
		`"x"`:   `"x"`,
		`12`:    `12`,
		`null`:  `null`,
		`[]`:    `[]`,
		` { } `: `{}`,
		`[1, -2.50e+3, 12345678901234567890, true, null, "a", [], {}, [[2], {"b": {}}]]`:  `[1,-2.50e+3,12345678901234567890,true,null,"a",[],{},[[2],{"b":{}}]]`,
		`{"b": 1, "a": ["<&>", "\u00e9\n\""]}`:                                            `{"b":1,"a":["<&>","é\n\""]}`,
		`{"originalPath":"/a/b.jpg","xPath":"/a","email":"e","password":"p","Email":"E"}`: `{"originalPath":"b.jpg","xPath":"","email":"","password":"","Email":"E"}`,
		// Names written with escapes, and repeated ones.
		`{"\u0065mail":"e","email":"f"}`: `{"email":"","email":""}`,
		// Only strings are blanked, and only as the field's own value.
		`{"email":true,"password":null,"xPath":["/a"],"email":{"a":"b","email":"c"},"z":"email"}`: `{"email":true,"password":null,"xPath":["/a"],"email":{"a":"b","email":""},"z":"email"}`,
		`["email","x",{"a":["password","y"]}]`:                                                    `["email","x",{"a":["password","y"]}]`,
	} {
		if got, err := scrubString(in); err != nil || got != want {
			t.Errorf("%s:\n got %s, %v\nwant %s", in, got, err, want)
		}
	}
	for _, in := range []string{`{`, `[1,`, `[1`, `{"a"`, `{"a":`, `{"a":1`, `{"a" 1}`, `[1 2]`, `[1,]`, `{1:2}`, `}`, `"a`, `nul`, `<html>`} {
		if got, err := scrubString(in); err == nil {
			t.Errorf("%s: got %s, want an error", in, got)
		}
	}
}

func TestScrubKeepsOtherValues(t *testing.T) {
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(newScrubReader(strings.NewReader(string(raw)), int64(len(raw))))
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(raw, &want)
	if !reflect.DeepEqual(got, want) {
		t.Error("the spec, which has nothing to scrub, was changed")
	}
	if _, err := io.ReadAll(newScrubReader(strings.NewReader(string(raw)), int64(len(raw))/2)); !errors.Is(err, errScrubTooLarge) {
		t.Errorf("over the limit: got %v", err)
	}
}

// Large responses are scrubbed without being held in memory.
func TestScrubLargeResponse(t *testing.T) {
	const items = 15_000
	item := fmt.Sprintf(`{"email":"a@example.com","description":"%s"},`, strings.Repeat("x", 1000))
	broken := false
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/shared-links/me" {
			_, _ = io.WriteString(w, "{}")
			return
		}
		_, _ = io.WriteString(w, "[")
		for range items {
			_, _ = io.WriteString(w, item)
		}
		if !broken {
			_, _ = io.WriteString(w, "1]")
		}
	}
	srv := httptest.NewServer(newTestProxy(t, up, nil))
	defer srv.Close()
	fetch := func() (n int64, start string, heap uint64, err error) {
		resp, err := http.Get(srv.URL + "/api/albums/" + testAlbum + "?key=" + testKey)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b := make([]byte, 100)
		_, _ = io.ReadFull(resp.Body, b)
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		n, err = io.Copy(io.Discard, resp.Body)
		return n + int64(len(b)), string(b), m.HeapAlloc, err
	}

	n, start, heap, err := fetch()
	want := int64(items*(len(item)-len("a@example.com")) + len("[1]"))
	if err != nil || n != want || !strings.Contains(start, `"email":"",`) {
		t.Errorf("got %d bytes, %v, want %d: %s", n, err, want, start)
	}
	if size := uint64(items * len(item)); heap > size/2 {
		t.Errorf("%d bytes in use for a response of %d", heap, size)
	}

	broken = true
	if _, _, _, err := fetch(); err == nil {
		t.Error("a cut off response looks complete to the client")
	}
}
