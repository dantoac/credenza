// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/token"
)

const (
	refreshHostName = "auth.example.com"
	refreshURL      = "https://auth.example.com/oauth/token"
	otherRenewable  = "other-renewable"
)

// stubProfile is the profile of the renewable test secret codex.
func stubProfile() policy.Profile {
	return policy.Profile{
		TokenURL: refreshURL, ClientID: "example-client", Encoding: "json", Scheme: "Bearer",
		Lifetime: []string{"expires_in"}, AgentRefresh: "stub", AgentRefreshPath: "/oauth/token",
	}
}

// withProfiles sets Config.Profile to the profiles in m, by secret name.
func withProfiles(m map[string]policy.Profile) func(*Config) {
	return func(c *Config) {
		c.Profile = func(secret string) (policy.Profile, bool) {
			p, ok := m[secret]
			return p, ok
		}
	}
}

// refreshHarness is a harness whose secret codex has profile p and whose
// secret other-renewable has a stub profile on another host.
func refreshHarness(t *testing.T, p policy.Profile, opts ...func(*Config)) *harness {
	t.Helper()
	other := stubProfile()
	other.TokenURL = "https://login.example.com/oauth/token"
	opts = append([]func(*Config){withProfiles(map[string]policy.Profile{renewableName: p, otherRenewable: other})}, opts...)
	return newHarness(t, opts...)
}

// mintRenewableFor mints a lease of owner presented by presenter with one
// grant for secret, bound to chatgpt.com in Authorization.
func (h *harness) mintRenewableFor(owner, presenter, secret string) (lease, tok string) {
	h.t.Helper()
	g := policy.Grant{Env: "CODEX_TOKEN", Secret: secret, TTL: time.Hour,
		Allow: []policy.Rule{{Host: renewableHost, Methods: []string{"GET", "POST"}, Paths: []string{"/backend-api/codex/"}}}}
	lease, _, issued, err := h.tokens.Mint(token.MintSpec{
		Owner: owner, Scope: "example/codex", Presenters: []string{presenter},
		Grants:   []policy.Grant{g},
		Bindings: map[string]policy.Binding{secret: {Hosts: []string{renewableHost}, Header: "Authorization"}},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return lease, issued[0].Token
}

// postRefresh posts body to the refresh URL with contentType.
func (h *harness) postRefresh(contentType, body string) (*http.Response, string) {
	h.t.Helper()
	req, err := http.NewRequest(http.MethodPost, refreshURL, strings.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	return h.do(req)
}

func refreshJSON(tok string) string {
	return `{"grant_type":"refresh_token","client_id":"x","refresh_token":"` + tok + `"}`
}

// wantStubAnswer checks a 200 whose body is exactly {"access_token": tok},
// no upstream hit and an allow agent-refresh audit event for the lease.
func (h *harness) wantStubAnswer(resp *http.Response, body, tok string) {
	h.t.Helper()
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("status %d, body %q, want 200", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		h.t.Errorf("Content-Type %q, want application/json", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		h.t.Errorf("Cache-Control %q, want no-store", cc)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		h.t.Fatalf("body does not decode: %v", err)
	}
	if len(got) != 1 || got["access_token"] != tok {
		h.t.Fatalf("body has members %d, access_token equal to the token %t; want exactly access_token", len(got), got["access_token"] == tok)
	}
	if n := h.hitCount(); n != 0 {
		h.t.Errorf("upstream hit %d times", n)
	}
	scope, _ := h.tokens.Lookup(tok)
	e := h.lastAudit()
	if e.Event != "proxy" || e.Decision != "allow" || e.Reason != "agent-refresh" ||
		e.Lease != scope.Lease || e.Scope != scope.ScopeName || e.Secret != renewableName || e.Host != refreshHostName {
		h.t.Errorf("audit %+v, want proxy allow agent-refresh for the lease", e)
	}
}

func TestStubEchoesCredenzaToken(t *testing.T) {
	h := refreshHarness(t, stubProfile())
	tok := h.mintRenewable()
	resp, body := h.postRefresh("application/json", refreshJSON(tok))
	h.wantStubAnswer(resp, body, tok)
}

func TestStubFormEncoding(t *testing.T) {
	p := stubProfile()
	p.Encoding = "form"
	h := refreshHarness(t, p)
	tok := h.mintRenewable()
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"x"}, "refresh_token": {tok}}
	resp, body := h.postRefresh("application/x-www-form-urlencoded", form.Encode())
	h.wantStubAnswer(resp, body, tok)
}

// wantRefreshDenied checks status, a body without any token text, a deny
// agent-refresh audit event and no upstream hit.
func (h *harness) wantRefreshDenied(resp *http.Response, body string, status int, tokens ...string) {
	h.t.Helper()
	if resp.StatusCode != status {
		h.t.Fatalf("status %d, body %q, want %d", resp.StatusCode, body, status)
	}
	if body != "credenza: denied (agent-refresh)\n" {
		h.t.Errorf("body %q, want the agent-refresh denial", body)
	}
	for _, tok := range tokens {
		if tok != "" && strings.Contains(body, tok) {
			h.t.Error("the body carries a token")
		}
	}
	if n := h.hitCount(); n != 0 {
		h.t.Errorf("upstream hit %d times", n)
	}
	if e := h.lastAudit(); e.Decision != "deny" || e.Reason != "agent-refresh" || e.Host != refreshHostName {
		h.t.Errorf("audit %+v, want deny agent-refresh", e)
	}
}

func TestStubRejectsForeignToken(t *testing.T) {
	h := refreshHarness(t, stubProfile())
	own := h.mintRenewable() // makes auth.example.com a refresh host for laptop
	_, forWorker := h.mintRenewableFor("laptop", "worker-1", renewableName)
	_, otherHost := h.mintRenewableFor("laptop", "laptop", otherRenewable)
	revokedLease, revoked := h.mintRenewableFor("laptop", "laptop", renewableName)
	if _, err := h.tokens.Revoke(revokedLease, "laptop"); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, body string }{
		{"lease for worker-1", refreshJSON(forWorker)},
		{"static secret", refreshJSON(h.ghTok)},
		{"profile with another host", refreshJSON(otherHost)},
		{"revoked", refreshJSON(revoked)},
		{"not a token", refreshJSON("canary-9-EXAMPLE-NOT-A-SECRET")},
		{"no refresh_token", `{"grant_type":"refresh_token","client_id":"x"}`},
		{"malformed JSON", `{"refresh_token":"` + own},
		{"duplicate refresh_token", `{"refresh_token":"canary-9-EXAMPLE-NOT-A-SECRET","refresh_token":"` + own + `"}`},
	}
	all := []string{own, forWorker, otherHost, revoked, h.ghTok}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := h.postRefresh("application/json", tc.body)
			h.wantRefreshDenied(resp, body, http.StatusUnauthorized, all...)
		})
	}
}

func TestStubBodyCap(t *testing.T) {
	h := refreshHarness(t, stubProfile())
	tok := h.mintRenewable()
	head := `{"grant_type":"refresh_token","refresh_token":"` + tok + `","pad":"`
	tail := `"}`
	exact := head + strings.Repeat("a", maxAgentRefreshBody-len(head)-len(tail)) + tail
	if len(exact) != 16<<10 {
		t.Fatalf("body is %d bytes, want 16 KiB", len(exact))
	}
	resp, body := h.postRefresh("application/json", exact)
	h.wantStubAnswer(resp, body, tok)

	over := head + strings.Repeat("a", maxAgentRefreshBody-len(head)-len(tail)+1) + tail
	resp, body = h.postRefresh("application/json", over)
	h.wantRefreshDenied(resp, body, http.StatusUnauthorized, tok)
}

func TestAgentRefreshDeny(t *testing.T) {
	p := stubProfile()
	p.AgentRefresh = "deny"
	h := refreshHarness(t, p)
	tok := h.mintRenewable()
	resp, body := h.postRefresh("application/json", refreshJSON(tok))
	h.wantRefreshDenied(resp, body, http.StatusForbidden, tok)
}

func TestRefreshHostOtherPaths403(t *testing.T) {
	h := refreshHarness(t, stubProfile())
	tok := h.mintRenewable()
	cases := []struct{ method, url string }{
		{http.MethodGet, refreshURL},
		{http.MethodPost, "https://auth.example.com/other"},
		{http.MethodPost, "https://auth.example.com/oauth/token/"},
		{http.MethodPost, "https://auth.example.com/OAuth/Token"},
		{http.MethodPost, "https://auth.example.com/oauth%2Ftoken"},
		{http.MethodPost, "https://auth.example.com/oauth/token/x"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.url, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, tc.url, strings.NewReader(refreshJSON(tok)))
			if err != nil {
				t.Fatal(err)
			}
			resp, body := h.do(req)
			h.wantDenied(resp, body, "refresh-host")
		})
	}
}

// TestRefreshHostSharedWithScope: on a refresh host that a token scope
// also allows, other paths follow the normal order, but no variant of the
// refresh path is forwarded.
func TestRefreshHostSharedWithScope(t *testing.T) {
	h := refreshHarness(t, stubProfile())
	tok := h.mintRenewable()
	g := policy.Grant{Env: "EXAMPLE_KEY", Secret: "example-key", TTL: time.Hour,
		Allow: []policy.Rule{{Host: refreshHostName, Methods: []string{"GET", "POST"}, Paths: []string{"/"}}}}
	_, _, issued, err := h.tokens.Mint(token.MintSpec{
		Owner: "laptop", Scope: "example/key", Presenters: []string{"laptop"}, Grants: []policy.Grant{g},
		Bindings: map[string]policy.Binding{"example-key": {Hosts: []string{refreshHostName}, Header: "Authorization"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	keyTok := issued[0].Token

	resp, body := h.do(newRequest(t, http.MethodPost, "https://auth.example.com/other", "Bearer "+keyTok))
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("POST /other: status %d, body %q, want the upstream answer", resp.StatusCode, body)
	}
	if got, hits := h.upstream(); hits != 1 || got.Authorization != "Bearer "+keySecret {
		t.Fatalf("upstream hits %d, rewritten %t", hits, got.Authorization == "Bearer "+keySecret)
	}
	for _, u := range []string{"https://auth.example.com/OAuth/Token", "https://auth.example.com/oauth/token/"} {
		resp, body = h.do(newRequest(t, http.MethodPost, u, "Bearer "+keyTok))
		if resp.StatusCode != http.StatusForbidden || body != "credenza: denied (refresh-host)\n" {
			t.Fatalf("POST %s: status %d, body %q, want 403 refresh-host", u, resp.StatusCode, body)
		}
	}
	if n := h.hitCount(); n != 1 {
		t.Fatalf("upstream hit %d times, want 1", n)
	}
	resp, body = h.postRefresh("application/json", refreshJSON(tok))
	if resp.StatusCode != http.StatusOK || h.hitCount() != 1 {
		t.Fatalf("refresh: status %d, upstream hits %d", resp.StatusCode, h.hitCount())
	}
}

// directSpy records direct dials and gives each a pipe the test closes.
type directSpy struct{ dials chan netip.AddrPort }

func (d *directSpy) option(t *testing.T) func(*Config) {
	return func(cfg *Config) {
		cfg.Resolver = resolveTestPublicAddr
		cfg.DialDirect = func(_ context.Context, addr netip.AddrPort) (net.Conn, error) {
			upstream, peer := net.Pipe()
			t.Cleanup(func() {
				upstream.Close()
				peer.Close()
			})
			d.dials <- addr
			return upstream, nil
		}
	}
}

func TestRefreshHostBeatsDirect(t *testing.T) {
	spy := &directSpy{dials: make(chan netip.AddrPort, 4)}
	h := refreshHarness(t, stubProfile(), spy.option(t))
	enableDirect(h)
	lease, tok := h.mintRenewableFor("laptop", "laptop", renewableName)

	// Intercepted: the TLS handshake gets a leaf of the credenza CA, and
	// the stub answers.
	resp, body := h.postRefresh("application/json", refreshJSON(tok))
	h.wantStubAnswer(resp, body, tok)
	select {
	case addr := <-spy.dials:
		t.Fatalf("direct dial to %s while the lease is live", addr)
	default:
	}

	if _, err := h.tokens.Revoke(lease, "laptop"); err != nil {
		t.Fatal(err)
	}
	conn, br, cresp := h.rawConnect(refreshHostName+":443", "")
	defer conn.Close()
	if cresp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT after revoke = %d, want 200", cresp.StatusCode)
	}
	select {
	case addr := <-spy.dials:
		if addr != netip.AddrPortFrom(testPublicV4, 443) {
			t.Fatalf("direct dial to %s", addr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the CONNECT after revoke did not go direct")
	}
	if br.Buffered() != 0 {
		t.Fatal("bytes after the CONNECT response")
	}
	if e := h.lastAudit(); e.Decision != "allow" || e.Host != refreshHostName || !strings.HasPrefix(e.Reason, "target=") {
		t.Errorf("audit %+v, want a direct allow for %s", e, refreshHostName)
	}
}

func TestRefreshHostNeedsLiveLease(t *testing.T) {
	h := refreshHarness(t, stubProfile(), forbidDirectIO(t))
	wantConnectDenied(h, refreshHostName+":443", "host", http.StatusForbidden)
}
