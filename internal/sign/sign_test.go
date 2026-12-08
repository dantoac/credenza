package sign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

const serverFP = "AAAA-BBBB-CCCC-DDDD"

var t0 = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func lookup(pub ed25519.PublicKey) func(string) (ed25519.PublicKey, bool) {
	fp := Fingerprint(pub)
	return func(got string) (ed25519.PublicKey, bool) {
		if got == fp {
			return pub, true
		}
		return nil, false
	}
}

func signed(t *testing.T, priv ed25519.PrivateKey, body []byte, now time.Time) *http.Request {
	t.Helper()
	r := httptest.NewRequest("POST", "https://credenza-host.example.com/v1/tokens?scope=pool%2Fa", bytes.NewReader(body))
	if err := Sign(r, body, priv, serverFP, now); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFingerprintFormat(t *testing.T) {
	pub, _ := newKey(t)
	fp := Fingerprint(pub)
	if !regexp.MustCompile(`^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$`).MatchString(fp) {
		t.Fatalf("bad fingerprint %q", fp)
	}
	if Fingerprint(pub) != fp {
		t.Fatal("fingerprint not deterministic")
	}
}

func TestCanonicalFormat(t *testing.T) {
	body := []byte("hello")
	sum := sha256.Sum256(body)
	want := "credenza-v1\nPOST\n/v1/x?a=b\n1790000000\nNONCE\n" + hex.EncodeToString(sum[:]) + "\n" + serverFP
	got := string(Canonical("POST", "/v1/x?a=b", 1790000000, "NONCE", body, serverFP))
	if got != want {
		t.Fatalf("canonical mismatch:\n got %q\nwant %q", got, want)
	}
}

func TestSignHeaderFormats(t *testing.T) {
	pub, priv := newKey(t)
	r := signed(t, priv, []byte("x"), t0)
	if r.Header.Get(HeaderKey) != Fingerprint(pub) {
		t.Fatal("key header is not the signer fingerprint")
	}
	if r.Header.Get(HeaderTime) != "1796385600" {
		t.Fatalf("time header %q", r.Header.Get(HeaderTime))
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`).MatchString(r.Header.Get(HeaderNonce)) {
		t.Fatalf("nonce header %q", r.Header.Get(HeaderNonce))
	}
	if !regexp.MustCompile(`^[A-Za-z0-9+/]{86}==$`).MatchString(r.Header.Get(HeaderSig)) {
		t.Fatalf("signature header %q", r.Header.Get(HeaderSig))
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv := newKey(t)
	body := []byte(`{"scope":"pool/a"}`)
	r := signed(t, priv, body, t0)
	fp, err := Verify(r, body, lookup(pub), serverFP, t0, NewNonceCache(8))
	if err != nil {
		t.Fatal(err)
	}
	if fp != Fingerprint(pub) {
		t.Fatalf("fp %q, want %q", fp, Fingerprint(pub))
	}
}

func TestVerifyBodyTampered(t *testing.T) {
	pub, priv := newKey(t)
	r := signed(t, priv, []byte("one"), t0)
	_, err := Verify(r, []byte("two"), lookup(pub), serverFP, t0, NewNonceCache(8))
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
}

func TestVerifyTamperedTarget(t *testing.T) {
	pub, priv := newKey(t)
	r := signed(t, priv, nil, t0)
	r.URL.RawQuery = "scope=other"
	_, err := Verify(r, nil, lookup(pub), serverFP, t0, NewNonceCache(8))
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
}

func TestVerifyOtherServer(t *testing.T) {
	pub, priv := newKey(t)
	r := signed(t, priv, nil, t0)
	_, err := Verify(r, nil, lookup(pub), "ZZZZ-YYYY-XXXX-WWWW", t0, NewNonceCache(8))
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
}

func TestVerifyUnknownKey(t *testing.T) {
	_, priv := newKey(t)
	other, _ := newKey(t)
	r := signed(t, priv, nil, t0)
	_, err := Verify(r, nil, lookup(other), serverFP, t0, NewNonceCache(8))
	if !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("got %v, want ErrUnknownKey", err)
	}
}

func TestVerifyReplay(t *testing.T) {
	pub, priv := newKey(t)
	r := signed(t, priv, nil, t0)
	nonces := NewNonceCache(8)
	if _, err := Verify(r, nil, lookup(pub), serverFP, t0, nonces); err != nil {
		t.Fatal(err)
	}
	_, err := Verify(r, nil, lookup(pub), serverFP, t0.Add(time.Second), nonces)
	if !errors.Is(err, ErrReplay) {
		t.Fatalf("got %v, want ErrReplay", err)
	}
}

func TestVerifySkew(t *testing.T) {
	pub, priv := newKey(t)
	r := signed(t, priv, nil, t0)
	now := t0.Add(3 * time.Minute)
	_, err := Verify(r, nil, lookup(pub), serverFP, now, NewNonceCache(8))
	var skew *SkewError
	if !errors.As(err, &skew) {
		t.Fatalf("got %v, want *SkewError", err)
	}
	for _, want := range []string{now.UTC().Format(time.RFC3339), t0.UTC().Format(time.RFC3339)} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%q does not name %s", err.Error(), want)
		}
	}
	if want := "clock skew: server " + now.UTC().Format(time.RFC3339) + ", request " + t0.UTC().Format(time.RFC3339); err.Error() != want {
		t.Fatalf("got %q, want %q", err.Error(), want)
	}
}

func TestVerifyWindowEdges(t *testing.T) {
	pub, priv := newKey(t)
	for _, d := range []time.Duration{Window, -Window} {
		r := signed(t, priv, nil, t0)
		if _, err := Verify(r, nil, lookup(pub), serverFP, t0.Add(d), NewNonceCache(8)); err != nil {
			t.Fatalf("offset %v: %v", d, err)
		}
	}
	for _, d := range []time.Duration{Window + time.Second, -Window - time.Second} {
		r := signed(t, priv, nil, t0)
		_, err := Verify(r, nil, lookup(pub), serverFP, t0.Add(d), NewNonceCache(8))
		var skew *SkewError
		if !errors.As(err, &skew) {
			t.Fatalf("offset %v: got %v, want *SkewError", d, err)
		}
	}
}

func TestVerifySkewDoesNotConsumeNonce(t *testing.T) {
	pub, priv := newKey(t)
	r := signed(t, priv, nil, t0)
	nonces := NewNonceCache(8)
	if _, err := Verify(r, nil, lookup(pub), serverFP, t0.Add(3*time.Minute), nonces); err == nil {
		t.Fatal("expected skew error")
	}
	if _, err := Verify(r, nil, lookup(pub), serverFP, t0, nonces); err != nil {
		t.Fatalf("nonce was consumed by the skewed attempt: %v", err)
	}
}

func TestVerifyBadSignatureDoesNotConsumeNonce(t *testing.T) {
	pub, priv := newKey(t)
	r := signed(t, priv, []byte("one"), t0)
	nonces := NewNonceCache(8)
	if _, err := Verify(r, []byte("two"), lookup(pub), serverFP, t0, nonces); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v", err)
	}
	if _, err := Verify(r, []byte("one"), lookup(pub), serverFP, t0, nonces); err != nil {
		t.Fatalf("nonce was consumed by the forged attempt: %v", err)
	}
}

func TestVerifyMalformedHeaders(t *testing.T) {
	pub, priv := newKey(t)
	cases := map[string]func(h http.Header){
		"missing key":       func(h http.Header) { h.Del(HeaderKey) },
		"missing time":      func(h http.Header) { h.Del(HeaderTime) },
		"missing nonce":     func(h http.Header) { h.Del(HeaderNonce) },
		"missing signature": func(h http.Header) { h.Del(HeaderSig) },
		"time not decimal":  func(h http.Header) { h.Set(HeaderTime, "12:00") },
		"nonce wrong size":  func(h http.Header) { h.Set(HeaderNonce, "AAAA") },
		"nonce padded":      func(h http.Header) { h.Set(HeaderNonce, "AAAAAAAAAAAAAAAAAAAAAA==") },
		"sig not base64":    func(h http.Header) { h.Set(HeaderSig, "!!!") },
		"sig wrong size":    func(h http.Header) { h.Set(HeaderSig, "AAAA") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := signed(t, priv, nil, t0)
			mutate(r.Header)
			_, err := Verify(r, nil, lookup(pub), serverFP, t0, NewNonceCache(8))
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %v, want ErrMalformed", err)
			}
			if errors.Is(err, ErrBadSignature) || errors.Is(err, ErrUnknownKey) {
				t.Fatal("malformed must be distinct from signature and key errors")
			}
		})
	}
}

func TestVerifyMalformedBeforeSkew(t *testing.T) {
	pub, priv := newKey(t)
	r := signed(t, priv, nil, t0)
	r.Header.Del(HeaderSig)
	_, err := Verify(r, nil, lookup(pub), serverFP, t0.Add(time.Hour), NewNonceCache(8))
	if !errors.Is(err, ErrMalformed) {
		t.Fatalf("got %v, want ErrMalformed", err)
	}
}

func TestNonceCache(t *testing.T) {
	c := NewNonceCache(2)
	if !c.Use("k", "a", t0) {
		t.Fatal("first use rejected")
	}
	if c.Use("k", "a", t0.Add(Window)) {
		t.Fatal("repeat inside 2*Window accepted")
	}
	if !c.Use("other", "a", t0) {
		t.Fatal("same nonce for another key must be independent")
	}
	if c.Use("k", "a", t0.Add(2*Window)) {
		t.Fatal("repeat at exactly 2*Window accepted")
	}
	if !c.Use("k", "a", t0.Add(2*Window+time.Second)) {
		t.Fatal("expired nonce rejected")
	}
}

// A request signed at T passes the time check at T-Window and at T+Window, so
// its replay must still be refused when the two uses are exactly 2*Window apart.
func TestVerifyReplayAtWindowBoundary(t *testing.T) {
	pub, priv := newKey(t)
	r := signed(t, priv, nil, t0)
	nonces := NewNonceCache(8)
	if _, err := Verify(r, nil, lookup(pub), serverFP, t0.Add(-Window), nonces); err != nil {
		t.Fatal(err)
	}
	_, err := Verify(r, nil, lookup(pub), serverFP, t0.Add(Window), nonces)
	if !errors.Is(err, ErrReplay) {
		t.Fatalf("got %v, want ErrReplay", err)
	}
}

func TestNonceCacheFull(t *testing.T) {
	c := NewNonceCache(2)
	c.Use("k", "a", t0)
	c.Use("k", "b", t0.Add(time.Minute))
	if c.Use("k", "c", t0.Add(time.Minute+time.Second)) {
		t.Fatal("full cache with live entries must reject")
	}
	// After "a" expires, space is reclaimed.
	if !c.Use("k", "c", t0.Add(2*Window+time.Second)) {
		t.Fatal("full cache must drop expired entries before rejecting")
	}
	if c.Use("k", "b", t0.Add(2*Window+2*time.Second)) {
		t.Fatal("live entry forgotten after purge")
	}
}

func TestVerifyFullCacheIsBusyNotReplay(t *testing.T) {
	pub, priv := newKey(t)
	nonces := NewNonceCache(1)
	first := signed(t, priv, nil, t0)
	if _, err := Verify(first, nil, lookup(pub), serverFP, t0, nonces); err != nil {
		t.Fatal(err)
	}
	second := signed(t, priv, nil, t0)
	_, err := Verify(second, nil, lookup(pub), serverFP, t0, nonces)
	if !errors.Is(err, ErrBusy) || errors.Is(err, ErrReplay) {
		t.Fatalf("full cache: got %v, want ErrBusy only", err)
	}
	_, err = Verify(first, nil, lookup(pub), serverFP, t0, nonces)
	if !errors.Is(err, ErrReplay) {
		t.Fatalf("replay into a full cache: got %v, want ErrReplay", err)
	}
}

func TestNonceCacheTake(t *testing.T) {
	c := NewNonceCache(1)
	if err := c.Take("k", "a", t0); err != nil {
		t.Fatal(err)
	}
	if err := c.Take("k", "a", t0); !errors.Is(err, ErrReplay) {
		t.Fatalf("got %v, want ErrReplay", err)
	}
	if err := c.Take("k", "b", t0); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v, want ErrBusy", err)
	}
}

func TestNewNonceCacheClampsMax(t *testing.T) {
	for _, max := range []int{0, -3} {
		c := NewNonceCache(max)
		if !c.Use("k", "a", t0) {
			t.Fatalf("max %d: first nonce rejected", max)
		}
		if c.Use("k", "b", t0) {
			t.Fatalf("max %d: capacity is not 1", max)
		}
	}
}

func TestNonceCachePerKeyQuota(t *testing.T) {
	c := NewNonceCache(4 * PerKeyQuota)
	for i := range PerKeyQuota {
		if err := c.Take("a", fmt.Sprint(i), t0); err != nil {
			t.Fatalf("nonce %d: %v", i, err)
		}
	}
	if err := c.Take("a", "over", t0); !errors.Is(err, ErrBusy) {
		t.Fatalf("over the quota: got %v, want ErrBusy", err)
	}
	if err := c.Take("b", "x", t0); err != nil {
		t.Fatalf("another key: %v", err)
	}
	if err := c.Take("a", "0", t0); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay at quota: got %v, want ErrReplay", err)
	}
	if err := c.Take("a", "over", t0.Add(2*Window+time.Second)); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
}

func TestNonceCacheSeen(t *testing.T) {
	c := NewNonceCache(4)
	if c.Seen("k", "a", t0) {
		t.Fatal("unknown nonce seen")
	}
	c.Take("k", "a", t0)
	if !c.Seen("k", "a", t0.Add(2*Window)) {
		t.Fatal("live nonce not seen")
	}
	if c.Seen("k", "a", t0.Add(2*Window+time.Second)) {
		t.Fatal("expired nonce seen")
	}
	if c.Seen("other", "a", t0) {
		t.Fatal("nonce seen under another key")
	}
}
