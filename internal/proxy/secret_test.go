// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/refresh"
	"github.com/dantoac/credenza/v4/internal/store"
	"github.com/dantoac/credenza/v4/internal/token"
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
		req := newRequest(t, "POST", renewableURL, "Bearer "+tok)
		reused := false
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
		}))
		resp, body := h.do(req)
		if resp.StatusCode != http.StatusOK || body != "ok" {
			t.Fatalf("request %d: status %d, body %q", i, resp.StatusCode, body)
		}
		if i == 1 && !reused {
			t.Fatal("the second request opened another tunnel")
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
	const n = 10
	var mu sync.Mutex
	exchanges, arrivals := 0, 0
	arrived := make(chan struct{})
	release := make(chan struct{})
	m := refresh.New(refresh.Config{
		Secrets: func() map[string]refresh.Entry { return refresh.Entries(d) },
		// Called once per Token, under the Manager's lock: it counts the
		// requests that reached the Manager.
		Secret: func(name string) (refresh.Entry, bool) {
			mu.Lock()
			if arrivals++; arrivals == n {
				close(arrived)
			}
			mu.Unlock()
			return refresh.EntryOf(d, name)
		},
		Rotate: func(string, string, string) error { return nil },
		Audit:  func(audit.Event) {},
		Exchange: func(ctx context.Context, _ policy.Profile, _ string, now time.Time) (refresh.Result, error) {
			mu.Lock()
			exchanges++
			mu.Unlock()
			select {
			case <-release:
			case <-ctx.Done():
				return refresh.Result{}, ctx.Err()
			}
			return refresh.Result{AccessToken: "EXAMPLE-ACCESS-1", Expires: now.Add(time.Hour), Source: "expires_in"}, nil
		},
	})
	src := &refresh.Source{View: func() *store.Data { return d }, Manager: m}
	// Ten clients from one address authenticate at once.
	h := newHarness(t, withSource(src), func(c *Config) { c.MaxUnauthPerIP = 2 * n })
	tok := h.mintRenewable()

	var amu sync.Mutex
	var auths []string
	h.setRespond(func(w http.ResponseWriter, r *http.Request) {
		amu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		amu.Unlock()
		io.WriteString(w, "ok")
	})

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
	// Every request is in the Manager before the renewal ends: all but the
	// first wait on it.
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the requests never all reached the Manager")
	}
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
	for _, name := range []string{"X-Echo", "X-Token"} {
		if strings.Contains(h.errLog.String(), name) {
			t.Errorf("ErrorLog names the remote header %s", name)
		}
	}
}

// blockingSource is a renewable SecretSource whose Value waits for release
// or for its context to end.
type blockingSource struct {
	fakeSource
	arrived chan struct{}
	release chan struct{}
}

func newBlockingSource() *blockingSource {
	return &blockingSource{
		fakeSource: fakeSource{value: "EXAMPLE-ACCESS-1", scheme: "Bearer", renewable: true},
		arrived:    make(chan struct{}, 1),
		release:    make(chan struct{}),
	}
}

func (b *blockingSource) Value(ctx context.Context, name string) (string, string, bool, error) {
	b.arrived <- struct{}{}
	select {
	case <-b.release:
	case <-ctx.Done():
		return "", "", true, ctx.Err()
	}
	return b.fakeSource.Value(ctx, name)
}

// renewalRace sends a request whose renewal blocks, runs during while it
// waits, and checks the request was denied with reason token, audited, and
// never forwarded.
func renewalRace(t *testing.T, during func(h *harness, src *blockingSource)) {
	src := newBlockingSource()
	h := newHarness(t, withSource(src))
	tok := h.mintRenewable()
	type result struct {
		resp *http.Response
		body string
	}
	done := make(chan result, 1)
	go func() {
		resp, err := h.client.Do(newRequest(t, "POST", renewableURL, "Bearer "+tok))
		if err != nil {
			done <- result{}
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		done <- result{resp, string(b)}
	}()
	select {
	case <-src.arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never asked for the value")
	}
	during(h, src)
	var r result
	select {
	case r = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the request did not end")
	}
	if r.resp == nil {
		t.Fatal("request failed")
	}
	h.wantDenied(r.resp, r.body, reasonToken)
	for _, e := range h.auditEvents() {
		if e.Decision == "allow" {
			t.Fatalf("allow audited: %+v", e)
		}
	}
}

func TestRevokeDuringRenewal(t *testing.T) {
	renewalRace(t, func(h *harness, _ *blockingSource) {
		// The wait ends on revoke without the value being released.
		if n := h.tokens.RevokeSecret(renewableName); n != 1 {
			t.Fatalf("RevokeSecret = %d, want 1", n)
		}
	})
}

func TestExpiryDuringRenewal(t *testing.T) {
	renewalRace(t, func(h *harness, src *blockingSource) {
		h.clock.Advance(2 * time.Hour)
		close(src.release)
	})
}

func TestInterimHeadersScrubbed(t *testing.T) {
	h := newHarness(t, withSource(renewableSource()))
	tok := h.mintRenewable()
	h.setRespond(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Hint", r.Header.Get("Authorization"))
		w.Header().Set("X-Hint-Token", "EXAMPLE-ACCESS-1")
		w.Header().Set("Link", "</style.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("X-Hint")
		w.Header().Del("X-Hint-Token")
		w.Header().Del("Link")
		w.Header().Set("X-Echo", r.Header.Get("Authorization"))
		io.WriteString(w, "ok")
	})
	var mu sync.Mutex
	var interim []http.Header
	req := newRequest(t, "POST", renewableURL, "Bearer "+tok)
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		Got1xxResponse: func(code int, hdr textproto.MIMEHeader) error {
			mu.Lock()
			defer mu.Unlock()
			interim = append(interim, http.Header(hdr).Clone())
			return nil
		},
	}))
	resp, body := h.do(req)
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("status %d, body %q", resp.StatusCode, body)
	}
	if v := resp.Header.Get("X-Echo"); v != "" {
		t.Errorf("final X-Echo reached the agent: %q", v)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(interim) != 1 {
		t.Fatalf("interim responses %d, want the 103", len(interim))
	}
	for name, vals := range interim[0] {
		for _, v := range vals {
			if strings.Contains(v, "EXAMPLE-ACCESS-1") {
				t.Errorf("interim header %s carries the access token", name)
			}
		}
	}
	if interim[0].Get("Link") == "" {
		t.Errorf("unrelated interim header dropped: %v", interim[0])
	}
}

func TestUpstreamErrorLogFixed(t *testing.T) {
	h := newHarness(t, withSource(renewableSource()))
	tok := h.mintRenewable()
	h.setRespond(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		// A malformed header line: the parser's error quotes it.
		io.WriteString(brw, "HTTP/1.1 200 OK\r\nBroken line "+r.Header.Get("Authorization")+"\r\n\r\n")
		brw.Flush()
	})
	resp, body := h.do(newRequest(t, "POST", renewableURL, "Bearer "+tok))
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, body %q, want 502", resp.StatusCode, body)
	}
	log := h.errLog.String()
	if strings.Contains(log, "EXAMPLE-ACCESS-1") || strings.Contains(log, "Broken") {
		t.Fatalf("ErrorLog carries remote text: %q", log)
	}
	if !strings.Contains(log, "credenza: proxy: upstream error (lease ") {
		t.Fatalf("ErrorLog %q has no upstream error line", log)
	}
}

func TestWebSocketReasonPhraseNormalized(t *testing.T) {
	h := newHarness(t, withSource(renewableSource()))
	tok := h.mintRenewable()
	h.setRespond(func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Sec-WebSocket-Key")
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(brw, "HTTP/1.1 101 Switching "+r.Header.Get("Authorization")+"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: "+wsAccept(key)+"\r\n\r\n")
		brw.Flush()
	})
	tc, err := h.tunnelAs("laptop", renewableHost)
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	io.WriteString(tc, "GET /backend-api/codex/responses HTTP/1.1\r\nHost: "+renewableHost+"\r\nAuthorization: Bearer "+tok+"\r\n"+
		"Sec-WebSocket-Key: "+base64.StdEncoding.EncodeToString([]byte("EXAMPLE-NONCE-16"))+"\r\nSec-WebSocket-Version: 13\r\n"+wsUpgrade+"\r\n")
	line, err := bufio.NewReader(tc).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if line != "HTTP/1.1 101 Switching Protocols\r\n" {
		t.Fatalf("status line %q, want the standard 101 text", line)
	}
}
