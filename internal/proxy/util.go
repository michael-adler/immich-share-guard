// Small helpers shared by the rest of the package.

package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"math"
	"net"
	"slices"
)

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// encodeJSON encodes v compactly, without escaping HTML characters. Map keys
// are sorted.
func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// readLimited reads all of r. If that is more than limit bytes, it stops
// early and tooLarge is true. data then holds what was read.
func readLimited(r io.Reader, limit int64) (data []byte, tooLarge bool, err error) {
	n := limit
	if n < math.MaxInt64 {
		n++
	}
	data, err = io.ReadAll(io.LimitReader(r, n))
	return data, int64(len(data)) > limit, err
}

// clientNetwork returns what identifies a client when requests are shared out
// fairly or counted: its IPv4 address, or its IPv6 /56, which many ISPs assign to
// one home. Some people have a whole /48, and so count as up to 256 clients, but
// a /48 can also hold many customers of an ISP. Many people can be behind an
// IPv4 address too, so nobody is refused lastingly because of this.
func clientNetwork(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() != nil {
		return ip
	}
	mask := net.CIDRMask(56, 128)
	return (&net.IPNet{IP: parsed.Mask(mask), Mask: mask}).String()
}
