// Package sign implements Ed25519 request signing with a replay window.
//
// A signed request carries four headers: the signer's key fingerprint, the
// signing time, a random nonce and the signature. The signature covers the
// method, the request target, the time, the nonce, the body digest and the
// fingerprint of the server the request is meant for, so a captured request
// is useless against another server, another body or after the window.
package sign

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Window is the accepted clock difference between client and server, in each
// direction. A nonce is remembered for twice this long, which covers every
// instant at which its request could still pass the time check.
const Window = 2 * time.Minute

// Request headers.
const (
	HeaderKey   = "Credenza-Key"
	HeaderTime  = "Credenza-Time"
	HeaderNonce = "Credenza-Nonce"
	HeaderSig   = "Credenza-Signature"
)

const (
	canonicalPrefix = "credenza-v1\n"
	nonceSize       = 16
)

var (
	// ErrMalformed reports a missing or unparseable signature header. It is
	// returned before any signature check.
	ErrMalformed = errors.New("malformed signature headers")
	// ErrUnknownKey reports a fingerprint the server has no key for.
	ErrUnknownKey = errors.New("unknown key")
	// ErrBadSignature reports a signature that does not verify.
	ErrBadSignature = errors.New("bad signature")
	// ErrReplay reports a nonce already seen inside the replay window.
	ErrReplay = errors.New("replayed request")
	// ErrBusy reports a nonce cache full of live entries: the request may
	// be genuine and can be retried.
	ErrBusy = errors.New("nonce cache full")
)

var fingerprintRE = regexp.MustCompile(`^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$`)

// SkewError reports a request whose time is outside Window of the server clock.
type SkewError struct {
	Server, Client time.Time
}

func (e *SkewError) Error() string {
	return "clock skew: server " + e.Server.UTC().Format(time.RFC3339) +
		", request " + e.Client.UTC().Format(time.RFC3339)
}

// Fingerprint returns the display form of a public key: the first 10 bytes
// of its SHA-256, base32 without padding, in four groups of four characters.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:10])
	return s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
}

// Canonical returns the byte string that is signed. requestURI is
// r.URL.RequestURI(): the path with its query.
func Canonical(method, requestURI string, unix int64, nonce string, body []byte, serverFP string) []byte {
	sum := sha256.Sum256(body)
	return []byte(canonicalPrefix + method + "\n" + requestURI + "\n" +
		strconv.FormatInt(unix, 10) + "\n" + nonce + "\n" +
		hex.EncodeToString(sum[:]) + "\n" + serverFP)
}

// Sign sets the four signature headers on r. body must be the exact bytes
// that will be sent (nil or empty for no body).
func Sign(r *http.Request, body []byte, key ed25519.PrivateKey, serverFP string, now time.Time) error {
	raw := make([]byte, nonceSize)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Errorf("nonce: %w", err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(raw)
	unix := now.Unix()
	msg := Canonical(r.Method, r.URL.RequestURI(), unix, nonce, body, serverFP)
	sig := ed25519.Sign(key, msg)
	r.Header.Set(HeaderKey, Fingerprint(key.Public().(ed25519.PublicKey)))
	r.Header.Set(HeaderTime, strconv.FormatInt(unix, 10))
	r.Header.Set(HeaderNonce, nonce)
	r.Header.Set(HeaderSig, base64.StdEncoding.EncodeToString(sig))
	return nil
}

// Verify checks the signature headers of r and returns the signer's
// fingerprint. The order is fixed: header format, time window, key lookup,
// signature, and only then the nonce, so a request that fails any earlier
// step never consumes a nonce. nonces must not be nil.
func Verify(r *http.Request, body []byte, key func(fp string) (ed25519.PublicKey, bool), serverFP string, now time.Time, nonces *NonceCache) (fp string, err error) {
	if nonces == nil {
		return "", errors.New("sign: nil nonce cache")
	}
	fp = r.Header.Get(HeaderKey)
	if !fingerprintRE.MatchString(fp) {
		return "", fmt.Errorf("%w: %s", ErrMalformed, HeaderKey)
	}
	unix, err := strconv.ParseInt(r.Header.Get(HeaderTime), 10, 64)
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrMalformed, HeaderTime)
	}
	nonce := r.Header.Get(HeaderNonce)
	if raw, err := base64.RawURLEncoding.DecodeString(nonce); err != nil || len(raw) != nonceSize {
		return "", fmt.Errorf("%w: %s", ErrMalformed, HeaderNonce)
	}
	sig, err := base64.StdEncoding.DecodeString(r.Header.Get(HeaderSig))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", fmt.Errorf("%w: %s", ErrMalformed, HeaderSig)
	}

	at := time.Unix(unix, 0)
	if d := now.Sub(at); d > Window || d < -Window {
		return "", &SkewError{Server: now, Client: at}
	}

	pub, ok := key(fp)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return "", ErrUnknownKey
	}
	msg := Canonical(r.Method, r.URL.RequestURI(), unix, nonce, body, serverFP)
	if !ed25519.Verify(pub, msg, sig) {
		return "", ErrBadSignature
	}
	if err := nonces.Take(fp, nonce, now); err != nil {
		return "", err
	}
	return fp, nil
}

// PerKeyQuota is the most live nonces a NonceCache holds for one key, so
// one key that sends requests fast blocks only itself.
const PerKeyQuota = 256

// NonceCache remembers recently used nonces per key, at most PerKeyQuota
// live ones for each key. It is safe for concurrent use.
type NonceCache struct {
	mu    sync.Mutex
	max   int
	seen  map[string]time.Time
	perFP map[string]int // live entries of seen by fingerprint
}

// NewNonceCache returns a cache that holds at most n live nonces. An n
// below 1 is taken as 1.
func NewNonceCache(n int) *NonceCache {
	return &NonceCache{max: max(n, 1), seen: make(map[string]time.Time), perFP: make(map[string]int)}
}

// Use records the nonce and reports true, or reports false if the same
// (fp, nonce) was already seen within 2*Window or the cache is full (see
// Take).
func (c *NonceCache) Use(fp, nonce string, now time.Time) bool {
	return c.Take(fp, nonce, now) == nil
}

func nonceKey(fp, nonce string) string { return fp + "\x00" + nonce }

// Seen reports whether (fp, nonce) was recorded within 2*Window, without
// recording it.
func (c *NonceCache) Seen(fp, nonce string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	at, ok := c.seen[nonceKey(fp, nonce)]
	return ok && now.Sub(at) <= 2*Window
}

// Take records the nonce. It returns ErrReplay if the same (fp, nonce)
// was already seen within 2*Window. When the cache is full, or fp holds
// PerKeyQuota live nonces, it drops expired entries first and, if there
// is still no room, returns ErrBusy.
func (c *NonceCache) Take(fp, nonce string, now time.Time) error {
	k := nonceKey(fp, nonce)
	c.mu.Lock()
	defer c.mu.Unlock()
	at, ok := c.seen[k]
	if ok && now.Sub(at) <= 2*Window {
		return ErrReplay
	}
	if !ok && (len(c.seen) >= c.max || c.perFP[fp] >= PerKeyQuota) {
		c.dropExpired(now)
		if len(c.seen) >= c.max || c.perFP[fp] >= PerKeyQuota {
			return ErrBusy
		}
	}
	if _, ok := c.seen[k]; !ok {
		c.perFP[fp]++
	}
	c.seen[k] = now
	return nil
}

// dropExpired forgets the entries older than 2*Window. c.mu must be held.
func (c *NonceCache) dropExpired(now time.Time) {
	for key, at := range c.seen {
		if now.Sub(at) <= 2*Window {
			continue
		}
		delete(c.seen, key)
		fp, _, _ := strings.Cut(key, "\x00")
		if c.perFP[fp]--; c.perFP[fp] <= 0 {
			delete(c.perFP, fp)
		}
	}
}
