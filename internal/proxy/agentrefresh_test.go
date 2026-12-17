// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/token"
)

const (
	refreshHostName  = "auth.example.com"
	refreshURL       = "https://auth.example.com/oauth/token"
	otherRenewable   = "other-renewable"
	altPathRenewable = "alt-path-renewable"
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

// refreshHarness is a harness whose secret codex has profile p, whose
// secret other-renewable has a stub profile on another host and whose
// secret alt-path-renewable has a stub profile on the same host with
// another refresh path.
func refreshHarness(t *testing.T, p policy.Profile, opts ...func(*Config)) *harness {
	t.Helper()
	other := stubProfile()
	other.TokenURL = "https://login.example.com/oauth/token"
	alt := stubProfile()
	alt.TokenURL = "https://auth.example.com/oauth/alt"
	alt.AgentRefreshPath = "/oauth/alt"
	profiles := map[string]policy.Profile{renewableName: p, otherRenewable: other, altPathRenewable: alt}
	opts = append([]func(*Config){withProfiles(profiles)}, opts...)
	return newHarness(t, opts...)
}

// mintRenewableFor mints a lease of owner presented by presenter with one
// grant for secret, bound to chatgpt.com in Authorization.
func (h *harness) mintRenewableFor(owner, presenter, secret string) (lease, tok string) {
	h.t.Helper()
	return h.mintRenewableTTL(owner, presenter, secret, time.Hour)
}

// mintRenewableTTL is mintRenewableFor with a grant of ttl.
func (h *harness) mintRenewableTTL(owner, presenter, secret string, ttl time.Duration) (lease, tok string) {
	h.t.Helper()
	g := policy.Grant{Env: "CODEX_TOKEN", Secret: secret, TTL: ttl,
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
// no upstream hit, an allow agent-refresh audit event for the lease, and
// that neither the audit log nor the error log holds the token.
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
	raw, err := os.ReadFile(h.auditPath)
	if err != nil {
		h.t.Fatal(err)
	}
	if strings.Contains(string(raw), tok) {
		h.t.Error("the audit log carries the token")
	}
	if strings.Contains(h.errLog.String(), tok) {
		h.t.Error("the error log carries the token")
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
	_, expired := h.mintRenewableTTL("laptop", "laptop", renewableName, time.Minute)
	h.clock.Advance(2 * time.Minute)
	_, altPath := h.mintRenewableFor("laptop", "laptop", altPathRenewable)
	form := url.Values{"refresh_token": {own}}.Encode()
	cases := []struct{ name, body string }{
		{"lease for worker-1", refreshJSON(forWorker)},
		{"static secret", refreshJSON(h.ghTok)},
		{"profile with another host", refreshJSON(otherHost)},
		{"revoked", refreshJSON(revoked)},
		{"expired", refreshJSON(expired)},
		{"profile with another refresh path on the same host", refreshJSON(altPath)},
		{"form body under a JSON profile", form},
		{"not a token", refreshJSON("canary-9-EXAMPLE-NOT-A-SECRET")},
		{"no refresh_token", `{"grant_type":"refresh_token","client_id":"x"}`},
		{"malformed JSON", `{"refresh_token":"` + own},
		{"duplicate refresh_token", `{"refresh_token":"canary-9-EXAMPLE-NOT-A-SECRET","refresh_token":"` + own + `"}`},
	}
	all := []string{own, forWorker, otherHost, revoked, expired, altPath, h.ghTok}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := h.postRefresh("application/json", tc.body)
			h.wantRefreshDenied(resp, body, http.StatusUnauthorized, all...)
		})
	}
}

// TestStubFormRejects: under a form profile, a duplicated refresh_token
// and a JSON body are refused.
func TestStubFormRejects(t *testing.T) {
	p := stubProfile()
	p.Encoding = "form"
	h := refreshHarness(t, p)
	tok := h.mintRenewable()
	dup := url.Values{"refresh_token": {"canary-9-EXAMPLE-NOT-A-SECRET", tok}}.Encode()
	for name, body := range map[string]string{"duplicate refresh_token": dup, "JSON body": refreshJSON(tok)} {
		t.Run(name, func(t *testing.T) {
			resp, got := h.postRefresh("application/x-www-form-urlencoded", body)
			h.wantRefreshDenied(resp, got, http.StatusUnauthorized, tok)
		})
	}
}

// TestStubNeedsAccept: the stub answers for a lease of another owner only
// while the tunnel's client accepts that owner.
func TestStubNeedsAccept(t *testing.T) {
	h := refreshHarness(t, stubProfile())
	_, tok := h.mintRenewableFor("worker-1", "laptop", renewableName)
	resp, body := h.postRefresh("application/json", refreshJSON(tok))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("while laptop accepts worker-1: status %d, want 200", resp.StatusCode)
	}
	h.setClient("laptop", func(c *client.Client) { c.Accept = nil })
	resp, body = h.postRefresh("application/json", refreshJSON(tok))
	h.wantRefreshDenied(resp, body, http.StatusUnauthorized, tok)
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
	upgrade := map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}
	websocket := map[string]string{"Connection": "Upgrade", "Upgrade": "websocket",
		"Sec-WebSocket-Key": base64.StdEncoding.EncodeToString([]byte("EXAMPLE-NONCE-16")), "Sec-WebSocket-Version": "13"}
	cases := []struct {
		name, method, url string
		header            map[string]string
	}{
		{"GET refresh path", http.MethodGet, refreshURL, nil},
		{"POST other", http.MethodPost, "https://auth.example.com/other", nil},
		{"trailing slash", http.MethodPost, "https://auth.example.com/oauth/token/", nil},
		{"case variant", http.MethodPost, "https://auth.example.com/OAuth/Token", nil},
		{"encoded slash", http.MethodPost, "https://auth.example.com/oauth%2Ftoken", nil},
		{"subtree", http.MethodPost, "https://auth.example.com/oauth/token/x", nil},
		{"POST refresh path with Upgrade", http.MethodPost, refreshURL, upgrade},
		{"WebSocket GET refresh path", http.MethodGet, refreshURL, websocket},
		{"WebSocket GET other", http.MethodGet, "https://auth.example.com/other", websocket},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, tc.url, strings.NewReader(refreshJSON(tok)))
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range tc.header {
				req.Header.Set(k, v)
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
	for _, tc := range []struct{ method, url string }{
		{http.MethodPost, "https://auth.example.com/OAuth/Token"},
		{http.MethodPost, "https://auth.example.com/oauth/token/"},
		{http.MethodGet, refreshURL},
	} {
		resp, body = h.do(newRequest(t, tc.method, tc.url, "Bearer "+keyTok))
		if resp.StatusCode != http.StatusForbidden || body != "credenza: denied (refresh-host)\n" {
			t.Fatalf("%s %s: status %d, body %q, want 403 refresh-host", tc.method, tc.url, resp.StatusCode, body)
		}
	}
	// An encoded variant is not a clean path, so it follows the normal
	// order, which denies it before any forward.
	resp, body = h.do(newRequest(t, http.MethodPost, "https://auth.example.com/oauth%2Ftoken", "Bearer "+keyTok))
	if resp.StatusCode != http.StatusForbidden || body != "credenza: denied (path)\n" {
		t.Fatalf("POST encoded refresh path: status %d, body %q, want 403 path", resp.StatusCode, body)
	}
	if n := h.hitCount(); n != 1 {
		t.Fatalf("upstream hit %d times, want 1", n)
	}
	resp, body = h.postRefresh("application/json", refreshJSON(tok))
	if resp.StatusCode != http.StatusOK || h.hitCount() != 1 {
		t.Fatalf("refresh: status %d, upstream hits %d", resp.StatusCode, h.hitCount())
	}
}

// TestAgentRefreshDeniesCloseTunnel: agent-refresh and refresh-host
// denials count in the tunnel's deny limit; the last one closes it.
func TestAgentRefreshDeniesCloseTunnel(t *testing.T) {
	h := refreshHarness(t, stubProfile())
	h.mintRenewable()
	tc, err := h.tunnel(refreshHostName, refreshHostName)
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	br := bufio.NewReader(tc)
	bad := refreshJSON("canary-9-EXAMPLE-NOT-A-SECRET")
	for i := 1; i <= maxTunnelDenies; i++ {
		want := http.StatusUnauthorized
		raw := fmt.Sprintf("POST /oauth/token HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
			refreshHostName, len(bad), bad)
		if i%2 == 0 {
			want = http.StatusForbidden
			raw = "GET /other HTTP/1.1\r\nHost: " + refreshHostName + "\r\n\r\n"
		}
		if _, err := io.WriteString(tc, raw); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("request %d: status %d, want %d", i, resp.StatusCode, want)
		}
		if resp.Close != (i == maxTunnelDenies) {
			t.Fatalf("request %d: Connection close %v", i, resp.Close)
		}
	}
	tc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("read after the last deny: %v, want EOF", err)
	}
	if n := h.hitCount(); n != 0 {
		t.Errorf("upstream hit %d times", n)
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
