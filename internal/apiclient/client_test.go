// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package apiclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/client/wire"
	"github.com/dantoac/credenza/v4/internal/api"
	"github.com/dantoac/credenza/v4/internal/sign"
)

// captured is what a fake server saw of one request.
type captured struct {
	method, uri string
	headers     []string // header names, sorted
	body        string
	verified    error
}

// parityServer is a TLS server that verifies every signature as serve
// does and records what it saw.
func parityServer(t *testing.T, identity ed25519.PrivateKey, clientPub ed25519.PublicKey) (string, func() []captured) {
	t.Helper()
	cert, err := api.Certificate(identity, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fp := sign.Fingerprint(identity.Public().(ed25519.PublicKey))
	nonces := sign.NewNonceCache(16)
	var mu sync.Mutex
	var seen []captured
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, verr := sign.Verify(r, body, func(string) (ed25519.PublicKey, bool) { return clientPub, true }, fp, time.Now(), nonces)
		var names []string
		for k := range r.Header {
			names = append(names, k)
		}
		sort.Strings(names)
		mu.Lock()
		seen = append(seen, captured{r.Method, r.URL.RequestURI(), names, string(body), verr})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"name":"laptop","perms":["mint"]}`)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL, func() []captured {
		mu.Lock()
		defer mu.Unlock()
		return append([]captured(nil), seen...)
	}
}

// TestPublicClientParityWithCredenzaClient checks that the client the
// credenza command uses and the public client are the same code: one
// configuration type, and the same signed request on the wire.
func TestPublicClientParityWithCredenzaClient(t *testing.T) {
	if reflect.TypeOf(Config{}) != reflect.TypeOf(wire.Config{}) || reflect.TypeOf(Client{}) != reflect.TypeOf(wire.Client{}) ||
		reflect.TypeOf(APIError{}) != reflect.TypeOf(wire.APIError{}) {
		t.Fatal("apiclient and client/wire define different types")
	}
	if DefaultUnlockHint != wire.DefaultUnlockHint || ErrServerKeyChanged != wire.ErrServerKeyChanged {
		t.Fatal("apiclient and client/wire define different values")
	}

	_, identity, _ := ed25519.GenerateKey(rand.Reader)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	url, seen := parityServer(t, identity, key.Public().(ed25519.PublicKey))
	cfg := &Config{
		URL:       url,
		ServerKey: base64.StdEncoding.EncodeToString(identity.Public().(ed25519.PublicKey)),
		Key:       base64.StdEncoding.EncodeToString(key.Seed()),
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w, err := wire.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	in := map[string]string{"scope": "laptop-dev"}
	for _, do := range []func(context.Context, string, string, any, any) error{a.Do, w.Do} {
		if err := do(ctx, "POST", "/v1/leases?x=1", in, nil); err != nil {
			t.Fatal(err)
		}
	}
	got := seen()
	if len(got) != 2 {
		t.Fatalf("%d requests, want 2", len(got))
	}
	for _, c := range got {
		if c.verified != nil {
			t.Fatalf("signature of %+v: %v", c, c.verified)
		}
	}
	if !reflect.DeepEqual(got[0], got[1]) {
		t.Fatalf("requests differ:\n%+v\n%+v", got[0], got[1])
	}
	// The canonical string that is signed is fixed: a change of it breaks
	// every deployed client and server.
	golden, err := os.ReadFile("testdata/canonical.golden")
	if err != nil {
		t.Fatal(err)
	}
	canon := sign.Canonical("POST", "/v1/leases?x=1", 1700000000, "EXAMPLE-NONCE", []byte(`{"scope":"laptop-dev"}`), "AAAA-BBBB-CCCC-DDDD")
	if string(canon) != strings.TrimSuffix(string(golden), "\n") {
		t.Fatalf("canonical request %q, golden %q", canon, golden)
	}
}
