// Cookies that prove what a visitor has already shown to know.
//
// Immich's share cookie holds a token for each password share the visitor has
// unlocked. A token is a plain hash of the share's ID and password, so someone
// who knows the ID could guess the password with made-up cookies. The proxy
// therefore signs the cookie when Immich sets it, and removes any without a
// valid signature. That leaves the login as the only way to guess.
//
// A slug cookie proves that the visitor has opened a slug that exists, so their
// later requests don't wait behind those that guess slugs.
//
// The signing key is random and only kept in memory. After a restart, visitors
// have to enter share passwords again.

package proxy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
)

const (
	sharedLinkCookie = "immich_shared_link_token"
	slugCookiePrefix = "share_guard_slug_"
	slugCookieMaxAge = 24 * 60 * 60 // seconds, the same as Immich's share cookie
)

type signer struct{ key [32]byte }

func newSigner() *signer {
	s := &signer{}
	_, _ = rand.Read(s.key[:]) // never fails
	return s
}

// sign returns a signature of value. It is only valid for the same purpose.
func (s *signer) sign(purpose, value string) string {
	h := hmac.New(sha256.New, s.key[:])
	h.Write([]byte(purpose + "\x00" + value))
	return hex.EncodeToString(h.Sum(nil))
}

func (s *signer) valid(purpose, value, signature string) bool {
	return hmac.Equal([]byte(signature), []byte(s.sign(purpose, value)))
}

// signSetCookies drops every Set-Cookie from Immich except the share cookie,
// whose value it signs.
func (s *signer) signSetCookies(h http.Header) {
	vals := h.Values("Set-Cookie")
	h.Del("Set-Cookie")
	for _, v := range vals {
		pair, attrs, _ := strings.Cut(v, ";")
		name, value, _ := strings.Cut(pair, "=")
		if strings.TrimSpace(name) != sharedLinkCookie {
			continue
		}
		value = strings.TrimSpace(value)
		h.Add("Set-Cookie", sharedLinkCookie+"="+value+"."+s.sign(sharedLinkCookie, value)+";"+attrs)
	}
}

// openShareCookie returns the value Immich set, from a cookie signed by
// signSetCookies. It reports false if the signature isn't valid.
func (s *signer) openShareCookie(signed string) (string, bool) {
	i := strings.LastIndexByte(signed, '.')
	if i < 0 || !s.valid(sharedLinkCookie, signed[:i], signed[i+1:]) {
		return "", false
	}
	return signed[:i], true
}

// slugCookieName has a hash of the slug, because a slug may have characters
// that a cookie's name can't.
func slugCookieName(slug string) string {
	sum := sha256.Sum256([]byte(slug))
	return slugCookiePrefix + hex.EncodeToString(sum[:8])
}

// slugCookie returns the cookie that proves that the visitor knows slug.
func (s *signer) slugCookie(slug string, secure bool) *http.Cookie {
	return &http.Cookie{
		Name: slugCookieName(slug), Value: s.sign(slugCookiePrefix, slug),
		Path: "/", MaxAge: slugCookieMaxAge, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	}
}

// knowsSlug reports whether the Cookie header lines contain that cookie.
func (s *signer) knowsSlug(cookies []string, slug string) bool {
	r := http.Request{Header: http.Header{"Cookie": cookies}}
	for _, c := range r.CookiesNamed(slugCookieName(slug)) {
		if s.valid(slugCookiePrefix, slug, c.Value) {
			return true
		}
	}
	return false
}
