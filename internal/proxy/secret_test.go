// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dantoac/credenza/internal/audit"
	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/refresh"
	"github.com/dantoac/credenza/internal/store"
	"github.com/dantoac/credenza/internal/token"
)

const (
	renewableName = "codex"
	renewableHost = "chatgpt.com"
	renewableURL  = "https://chatgpt.com/backend-api/codex/responses"
)

// mapSource is a SecretSource of static secrets.
type mapSource map[string]string

func (m mapSource) Value(_ context.Context, name string) (string, string, bool, error) {
	v, ok := m[name]
	if !ok || v == "" {
		return "", "", false, refresh.ErrNoSecret
	}
	return v, "", false, nil
}

func (mapSource) Stale(string, string) {}

// fakeSource is a SecretSource whose answer a test sets, and that records
// every Stale call.
type fakeSource struct {
	mu        sync.Mutex
	value     string
	scheme    string
	renewable bool
	err       error
	stale     [][2]string
}

func (f *fakeSource) Value(context.Context, string) (string, string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.value, f.scheme, f.renewable, f.err
}

func (f *fakeSource) Stale(name, used string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stale = append(f.stale, [2]string{name, used})
}

func (f *fakeSource) set(value string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.value, f.err = value, err
}

func (f *fakeSource) staleCalls() [][2]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][2]string(nil), f.stale...)
}

func withSource(src SecretSource) func(*Config) {
	return func(c *Config) { c.Secret = src }
}

// mintRenewable mints a lease of laptop with one grant, CODEX_TOKEN, for
// the secret codex bound to chatgpt.com in Authorization.
func (h *harness) mintRenewable() string {
	h.t.Helper()
	g := policy.Grant{Env: "CODEX_TOKEN", Secret: renewableName, TTL: time.Hour,
		Allow: []policy.Rule{{Host: renewableHost, Methods: []string{"GET", "POST"}, Paths: []string{"/backend-api/codex/"}}}}
	_, _, issued, err := h.tokens.Mint(token.MintSpec{
		Owner: "laptop", Scope: "example/codex", Presenters: []string{"laptop"},
		Grants:   []policy.Grant{g},
		Bindings: map[string]policy.Binding{renewableName: {Hosts: []string{renewableHost}, Header: "Authorization"}},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return issued[0].Token
}

func renewableSource() *fakeSource {
	return &fakeSource{value: "EXAMPLE-ACCESS-1", scheme: "Bearer", renewable: true}
}

func TestRenewableInjectsCurrentValue(t *testing.T) {
	src := renewableSource()
	h := newHarness(t, withSource(src))
	tok := h.mintRenewable()
	for i, want := range []string{"Bearer EXAMPLE-ACCESS-1", "Bearer EXAMPLE-ACCESS-2"} {
		if i == 1 {
			src.set("EXAMPLE-ACCESS-2", nil)
		}
		resp, body := h.do(newRequest(t, "POST", renewableURL, "Bearer "+tok))
		if resp.StatusCode != http.StatusOK || body != "ok" {
			t.Fatalf("request %d: status %d, body %q", i, resp.StatusCode, body)
		}
		got, hits := h.upstream()
		if hits != i+1 || got.Authorization != want {
			t.Fatalf("request %d: upstream Authorization %q (hits %d), want %q", i, got.Authorization, hits, want)
		}
	}
}

func TestRenewableSchemeFromSource(t *testing.T) {
	src := renewableSource()
	src.scheme = "Token"
	h := newHarness(t, withSource(src))
	tok := h.mintRenewable()
	resp, body := h.do(newRequest(t, "POST", renewableURL, "Bearer "+tok))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, body %q", resp.StatusCode, body)
	}
	if got, _ := h.upstream(); got.Authorization != "Token EXAMPLE-ACCESS-1" {
		t.Fatalf("upstream Authorization %q, want Token EXAMPLE-ACCESS-1", got.Authorization)
	}
}

// want503 checks a 503 with body, a deny audit event with reason and no
// upstream hit.
func (h *harness) want503(resp *http.Response, body, wantBody, reason string) {
	h.t.Helper()
	if resp.StatusCode != http.StatusServiceUnavailable {
		h.t.Fatalf("status %d, body %q, want 503", resp.StatusCode, body)
	}
	if got := strings.TrimSpace(body); got != wantBody {
		h.t.Errorf("body %q, want %q", got, wantBody)
	}
	if n := h.hitCount(); n != 0 {
		h.t.Errorf("upstream hit %d times", n)
	}
	if e := h.lastAudit(); e.Decision != "deny" || e.Reason != reason || e.Secret != renewableName {
		h.t.Errorf("audit %+v, want deny %s for %s", e, reason, renewableName)
	}
}

func TestNeedsLogin503(t *testing.T) {
	src := renewableSource()
	src.set("", refresh.ErrNeedsLogin)
	h := newHarness(t, withSource(src))
	tok := h.mintRenewable()
	resp, body := h.do(newRequest(t, "POST", renewableURL, "Bearer "+tok))
	h.want503(resp, body, "credenza: secret codex needs a new login", "needs-login")
}

func TestRefreshUnavailable503(t *testing.T) {
	src := renewableSource()
	src.set("", refresh.ErrUnavailable)
	h := newHarness(t, withSource(src))
	tok := h.mintRenewable()
	resp, body := h.do(newRequest(t, "POST", renewableURL, "Bearer "+tok))
	h.want503(resp, body, "credenza: secret codex could not be renewed; try again", "refresh")
}

func TestUpstream401MarksStale(t *testing.T) {
	src := renewableSource()
	h := newHarness(t, withSource(src))
	tok := h.mintRenewable()
	h.setRespond(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "expired", http.StatusUnauthorized)
	})
	resp, body := h.do(newRequest(t, "POST", renewableURL, "Bearer "+tok))
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "expired" {
		t.Fatalf("status %d, body %q, want the upstream 401", resp.StatusCode, body)
	}
	if n := h.hitCount(); n != 1 {
		t.Fatalf("upstream hit %d times, want 1", n)
	}
	calls := src.staleCalls()
	if len(calls) != 1 || calls[0] != [2]string{renewableName, "EXAMPLE-ACCESS-1"} {
		t.Fatalf("Stale calls %v, want one for codex with EXAMPLE-ACCESS-1", calls)
	}
}

func TestUpstream401StaticNotStale(t *testing.T) {
	src := &fakeSource{value: keySecret}
	h := newHarness(t, withSource(src))
	tok := h.mintBound(policy.Binding{Header: "Authorization"})
	h.setRespond(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "refused", http.StatusUnauthorized)
	})
	resp, body := h.do(newRequest(t, "GET", "https://api.example.com/", "Bearer "+tok))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d, body %q, want 401", resp.StatusCode, body)
	}
	if got, _ := h.upstream(); got.Authorization != "Bearer "+keySecret {
		t.Fatalf("upstream Authorization %q", got.Authorization)
	}
	if calls := src.staleCalls(); len(calls) != 0 {
		t.Fatalf("Stale calls %v, want none for a static secret", calls)
	}
}

func TestRenewableConcurrentRequests(t *testing.T) {
	d := &store.Data{Secrets: map[string]store.Secret{renewableName: {
		Type: store.TypeRefresh, RefreshToken: "EXAMPLE-REFRESH-1", Profile: "chatgpt-codex",
		Binding: policy.Binding{Hosts: []string{renewableHost}, Header: "Authorization"},
	}}}
	var mu sync.Mutex
	exchanges := 0
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	m := refresh.New(refresh.Config{
		Secrets: func() map[string]refresh.Entry { return refresh.Entries(d) },
		Secret:  func(name string) (refresh.Entry, bool) { return refresh.EntryOf(d, name) },
		Rotate:  func(string, string, string) error { return nil },
		Audit:   func(audit.Event) {},
		Exchange: func(ctx context.Context, _ policy.Profile, _ string, now time.Time) (refresh.Result, error) {
			mu.Lock()
			exchanges++
			mu.Unlock()
			started <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
				return refresh.Result{}, ctx.Err()
			}
			return refresh.Result{AccessToken: "EXAMPLE-ACCESS-1", Expires: now.Add(time.Hour), Source: "expires_in"}, nil
		},
	})
	src := &refresh.Source{View: func() *store.Data { return d }, Manager: m}
	h := newHarness(t, withSource(src))
	tok := h.mintRenewable()

	var amu sync.Mutex
	var auths []string
	h.setRespond(func(w http.ResponseWriter, r *http.Request) {
		amu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		amu.Unlock()
		io.WriteString(w, "ok")
	})

	const n = 10
	var wg sync.WaitGroup
	errs := make(chan string, n)
	for range n {
		c := h.clientAs("laptop") // its own transport: one tunnel per request
		wg.Go(func() {
			resp, err := c.Do(newRequest(t, "POST", renewableURL, "Bearer "+tok))
			if err != nil {
				errs <- err.Error()
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK {
				errs <- resp.Status + " " + string(body)
			}
		})
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("Exchange never called")
	}
	// Give the other requests time to reach the Manager and wait on the
	// renewal in flight; any that arrive later find the token cached.
	time.Sleep(200 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	mu.Lock()
	defer mu.Unlock()
	if exchanges != 1 {
		t.Fatalf("Exchange calls %d, want 1", exchanges)
	}
	amu.Lock()
	defer amu.Unlock()
	if len(auths) != n {
		t.Fatalf("upstream got %d requests, want %d", len(auths), n)
	}
	for _, a := range auths {
		if a != "Bearer EXAMPLE-ACCESS-1" {
			t.Fatalf("upstream Authorization %q, want Bearer EXAMPLE-ACCESS-1", a)
		}
	}
}

func TestIdentityHeaderPassesThrough(t *testing.T) {
	h := newHarness(t, withSource(renewableSource()))
	tok := h.mintRenewable()
	req := newRequest(t, "POST", renewableURL, "Bearer "+tok)
	req.Header.Set("Chatgpt-Account-Id", "acct-example")
	resp, body := h.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, body %q", resp.StatusCode, body)
	}
	got, _ := h.upstream()
	if v := got.Header.Get("Chatgpt-Account-Id"); v != "acct-example" {
		t.Fatalf("upstream Chatgpt-Account-Id %q, want acct-example", v)
	}
	if got.Authorization != "Bearer EXAMPLE-ACCESS-1" {
		t.Fatalf("upstream Authorization %q", got.Authorization)
	}
}

func TestAccessTokenEchoScrubbed(t *testing.T) {
	h := newHarness(t, withSource(renewableSource()))
	tok := h.mintRenewable()
	h.setRespond(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo", r.Header.Get("Authorization"))
		w.Header().Set("X-Token", "EXAMPLE-ACCESS-1")
		w.Header().Set("X-Other", "kept")
		io.WriteString(w, "ok")
	})
	resp, body := h.do(newRequest(t, "POST", renewableURL, "Bearer "+tok))
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("status %d, body %q", resp.StatusCode, body)
	}
	for _, name := range []string{"X-Echo", "X-Token"} {
		if v := resp.Header.Get(name); v != "" {
			t.Errorf("%s reached the agent: %q", name, v)
		}
	}
	if resp.Header.Get("X-Other") != "kept" {
		t.Errorf("X-Other dropped")
	}
}
