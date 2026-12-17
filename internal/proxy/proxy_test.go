// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/ca"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/token"
)

const (
	ghSecret = "canary-1-EXAMPLE-NOT-A-SECRET"
	clSecret = "canary-2-EXAMPLE-NOT-A-SECRET"
	// keySecret is the secret of the bound-secret tests (mintBound).
	keySecret = "canary-3-EXAMPLE-NOT-A-SECRET"
)

// testScope is the scope example/app of the harness tokens.
const testScope = `{"grants": [
  {"env": "GH_TOKEN", "secret": "github-app", "ttl": "8h",
   "allow": [
     {"host": "repo.example.com", "methods": ["GET"], "paths": ["/repos/example/app/", "/repos/example/app"]},
     {"host": "repo.example.com", "methods": ["POST"], "paths": ["/graphql"]},
     {"host": "code.example.com", "methods": ["GET"], "paths": ["/repos/example/app/", "/repos/example/app"]},
     {"host": "git.example.com", "methods": ["GET", "POST"],
      "paths": ["/example/app.git/info/refs", "/example/app.git/git-upload-pack", "/example/app.git/git-receive-pack",
                "/example/app/info/refs", "/example/app/git-upload-pack", "/example/app/git-receive-pack"]}]},
  {"env": "CLAUDE_CODE_OAUTH_TOKEN", "secret": "claude-oauth", "ttl": "8h", "token_prefix": "ex_",
   "allow": [
     {"host": "llm.example.com", "methods": ["GET", "HEAD", "POST"],
      "paths": ["/v1/messages", "/v1/messages/count_tokens", "/api/hello", "/api/oauth/", "/api/event_logging/"]}]}
]}`

// lockedBuffer is a bytes.Buffer safe for concurrent writes and reads.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestMain fails the run when anything reached the standard log package,
// which is where a nil ErrorLog on a server or ReverseProxy would write.
func TestMain(m *testing.M) {
	trap := &lockedBuffer{}
	log.SetOutput(trap)
	code := m.Run()
	if s := trap.String(); s != "" {
		fmt.Fprintf(os.Stderr, "the standard log package was written to:\n%s", s)
		code = 1
	}
	os.Exit(code)
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type upstreamRequest struct {
	Method, Host, Path, RawQuery string
	Authorization, AnthropicBeta string
	Header                       http.Header
	BodySum                      [sha256.Size]byte
}

type harness struct {
	t         *testing.T
	clock     *fakeClock
	tokens    *token.Registry
	grants    []policy.Grant
	audit     *audit.Log
	auditPath string
	errLog    *lockedBuffer
	caPool    *x509.CertPool
	proxyPool *x509.CertPool // the proxy CA alone
	proxyPEM  []byte         // the proxy CA
	broker    *httptest.Server
	client    *http.Client
	handler   *Handler
	ghTok     string
	clTok     string

	clientsMu sync.Mutex
	clients   map[string]client.Client

	mu      sync.Mutex
	last    upstreamRequest
	hits    int
	respond http.HandlerFunc
}

func newCA(t *testing.T) (*ca.CA, *x509.CertPool) {
	t.Helper()
	certPEM, keyPEM, err := ca.New(ca.DefaultName, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.Load(certPEM, keyPEM, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("cannot add CA to pool")
	}
	return c, pool
}

func newHarness(t *testing.T, opts ...func(*Config)) *harness {
	t.Helper()
	h := &harness{t: t, clock: &fakeClock{t: time.Now()}, errLog: &lockedBuffer{}}
	errLog := log.New(h.errLog, "", 0)

	testCA, testPool := newCA(t)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(h.serveUpstream))
	upstream.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return testCA.Leaf(hello.ServerName)
	}}
	upstream.Config.ErrorLog = errLog
	upstream.StartTLS()
	t.Cleanup(upstream.Close)
	upstreamAddr := upstream.Listener.Addr().String()
	upstreamTransport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upstreamAddr)
		},
		TLSClientConfig: &tls.Config{RootCAs: testPool},
	}
	t.Cleanup(upstreamTransport.CloseIdleConnections)

	scope, err := policy.ParseScope([]byte(testScope))
	if err != nil {
		t.Fatal(err)
	}
	h.grants = scope.Grants
	h.tokens = token.NewRegistry(h.clock.Now)
	h.ghTok, h.clTok = h.mint("laptop")

	// laptop presents the tokens of worker-1 and worker-1 those of laptop.
	h.clients = map[string]client.Client{}
	for name, accept := range map[string]string{"laptop": "worker-1", "worker-1": "laptop"} {
		secret, err := client.NewProxySecret()
		if err != nil {
			t.Fatal(err)
		}
		h.clients[name] = client.Client{ProxySecret: secret, Perms: []client.Perm{client.Proxy}, Accept: []string{accept}}
	}

	h.auditPath = filepath.Join(t.TempDir(), "audit.log")
	h.audit, err = audit.Open(h.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.audit.Close() })

	authority, caPool := newCA(t)
	h.caPool = caPool
	proxyCA, proxyPEM := newProxyCA(t)
	h.proxyPEM = proxyPEM
	h.proxyPool = x509.NewCertPool()
	h.proxyPool.AppendCertsFromPEM(proxyPEM)
	secrets := map[string]string{"github-app": ghSecret, "claude-oauth": clSecret, "example-key": keySecret}
	cfg := Config{
		CA:       ca.NewLive(authority),
		Tokens:   h.tokens,
		Secret:   mapSource(secrets),
		Audit:    h.audit,
		Client:   h.lookupClient,
		Upstream: upstreamTransport,
		ErrorLog: errLog,
		Now:      h.clock.Now,
		Certificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return proxyCA.ServerLeaf([]string{proxyHost})
		},
	}
	for _, o := range opts {
		o(&cfg)
	}
	h.handler = New(cfg)
	h.broker = httptest.NewUnstartedServer(h.handler)
	h.broker.Listener = h.handler.Listener(h.broker.Listener)
	ref := NewServer("", h.handler, errLog)
	h.broker.Config.ReadHeaderTimeout = ref.ReadHeaderTimeout
	h.broker.Config.MaxHeaderBytes = ref.MaxHeaderBytes
	h.broker.Config.ErrorLog = ref.ErrorLog
	h.broker.Config.IdleTimeout = ref.IdleTimeout
	h.broker.Config.ConnContext = ref.ConnContext
	h.broker.Start()
	t.Cleanup(h.broker.Close)

	h.client = h.clientAs("laptop")
	return h
}

// proxyHost is the name of the broker's TLS listener in the tests.
const proxyHost = "localhost"

// newProxyCA returns a proxy CA for proxyHost and its certificate.
func newProxyCA(t *testing.T) (*ca.CA, []byte) {
	t.Helper()
	certPEM, keyPEM, err := ca.NewProxy([]string{proxyHost}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.Load(certPEM, keyPEM, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return c, certPEM
}

// clientAs returns an HTTP client that goes through the broker as the
// named proxy client.
func (h *harness) clientAs(name string) *http.Client {
	h.t.Helper()
	u := h.proxyURL()
	u.User = url.UserPassword(name, h.proxySecret(name))
	return &http.Client{Transport: h.transport(u)}
}

// proxyURL is the broker's https URL by its name, proxyHost.
func (h *harness) proxyURL() *url.URL {
	_, port, _ := net.SplitHostPort(h.broker.Listener.Addr().String())
	return &url.URL{Scheme: "https", Host: net.JoinHostPort(proxyHost, port)}
}

// transport goes through the broker at proxy. Go verifies the proxy and
// the tunnel's host with the same TLSClientConfig, so its pool holds the
// proxy CA and the credenza CA; every dial goes to the broker's address.
func (h *harness) transport(proxy *url.URL) *http.Transport {
	h.t.Helper()
	pool := h.caPool.Clone()
	if !pool.AppendCertsFromPEM(h.proxyPEM) {
		h.t.Fatal("cannot add the proxy CA to the pool")
	}
	addr := h.broker.Listener.Addr().String()
	tr := &http.Transport{
		Proxy: http.ProxyURL(proxy),
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}
	h.t.Cleanup(tr.CloseIdleConnections)
	return tr
}

// dialBroker opens a TLS connection to the broker that verifies its
// certificate for proxyHost against the proxy CA.
func (h *harness) dialBroker() (net.Conn, error) {
	return tls.Dial("tcp", h.broker.Listener.Addr().String(),
		&tls.Config{ServerName: proxyHost, RootCAs: h.proxyPool, NextProtos: []string{"http/1.1"}})
}

func (h *harness) lookupClient(name string) (client.Client, bool) {
	h.clientsMu.Lock()
	defer h.clientsMu.Unlock()
	c, ok := h.clients[name]
	return c, ok
}

// setClient changes the stored record of name.
func (h *harness) setClient(name string, change func(*client.Client)) {
	h.clientsMu.Lock()
	defer h.clientsMu.Unlock()
	c := h.clients[name]
	change(&c)
	h.clients[name] = c
}

func (h *harness) proxySecret(name string) string {
	c, _ := h.lookupClient(name)
	return c.ProxySecret
}

// proxyAuthLine is the Proxy-Authorization header line of name.
func (h *harness) proxyAuthLine(name string) string {
	return "Proxy-Authorization: " + basic(name, h.proxySecret(name)) + "\r\n"
}

// mintSpec is a lease of owner for scope example/app with grants,
// presented by presenters (owner when none); each secret is bound to the
// hosts of its grant's rules.
func mintSpec(owner string, grants []policy.Grant, presenters ...string) token.MintSpec {
	if len(presenters) == 0 {
		presenters = []string{owner}
	}
	bindings := map[string]policy.Binding{}
	for _, g := range grants {
		b := bindings[g.Secret]
		b.Header = "Authorization"
		for _, r := range g.Allow {
			if !slices.Contains(b.Hosts, r.Host) {
				b.Hosts = append(b.Hosts, r.Host)
			}
		}
		bindings[g.Secret] = b
	}
	return token.MintSpec{
		Owner: owner, Scope: "example/app", Presenters: presenters,
		Grants: grants, Bindings: bindings,
	}
}

// mint returns the GH_TOKEN and CLAUDE_CODE_OAUTH_TOKEN tokens of a new
// lease owned and presented by owner.
func (h *harness) mint(owner string) (gh, cl string) {
	h.t.Helper()
	return h.mintFor(owner, owner)
}

// mintFor is mint for a lease of owner presented by presenter.
func (h *harness) mintFor(owner, presenter string) (gh, cl string) {
	h.t.Helper()
	_, _, issued, err := h.tokens.Mint(mintSpec(owner, h.grants, presenter))
	if err != nil {
		h.t.Fatal(err)
	}
	for _, is := range issued {
		switch is.Env {
		case "GH_TOKEN":
			gh = is.Token
		case "CLAUDE_CODE_OAUTH_TOKEN":
			cl = is.Token
		}
	}
	return gh, cl
}

func (h *harness) serveUpstream(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	h.hits++
	h.last = upstreamRequest{
		Method: r.Method, Host: r.Host, Path: r.URL.Path, RawQuery: r.URL.RawQuery,
		Authorization: r.Header.Get("Authorization"), AnthropicBeta: r.Header.Get("anthropic-beta"),
		Header:  r.Header.Clone(),
		BodySum: sha256.Sum256(body),
	}
	respond := h.respond
	h.mu.Unlock()
	if respond != nil {
		respond(w, r)
		return
	}
	io.WriteString(w, "ok")
}

func (h *harness) setRespond(f http.HandlerFunc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.respond = f
}

func (h *harness) upstream() (upstreamRequest, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.last, h.hits
}

func (h *harness) hitCount() int {
	_, n := h.upstream()
	return n
}

// do sends req through the broker and returns the response with its body.
func (h *harness) do(req *http.Request) (*http.Response, string) {
	h.t.Helper()
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp, string(body)
}

func newRequest(t *testing.T, method, rawURL, auth string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	return req
}

func (h *harness) auditEvents() []audit.Event {
	h.t.Helper()
	b, err := os.ReadFile(h.auditPath)
	if err != nil {
		h.t.Fatal(err)
	}
	var events []audit.Event
	for line := range strings.SplitSeq(strings.TrimSuffix(string(b), "\n"), "\n") {
		if line == "" {
			continue
		}
		var e audit.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			h.t.Fatalf("audit line %q: %v", line, err)
		}
		events = append(events, e)
	}
	return events
}

// waitAudit waits up to 2s for at least n audit events and returns them.
func (h *harness) waitAudit(n int) []audit.Event {
	h.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		events := h.auditEvents()
		if len(events) >= n {
			return events
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("audit log has %d events, want at least %d", len(events), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (h *harness) lastAudit() audit.Event {
	h.t.Helper()
	events := h.auditEvents()
	if len(events) == 0 {
		h.t.Fatal("audit log is empty")
	}
	return events[len(events)-1]
}

// rawConnect writes a CONNECT for target as laptop with extra header lines
// and returns the conn, its reader and the broker's response.
func (h *harness) rawConnect(target, extra string) (net.Conn, *bufio.Reader, *http.Response) {
	h.t.Helper()
	return h.rawConnectAs("laptop", target, extra)
}

// rawConnectAs is rawConnect as the named client; an empty name sends no
// Proxy-Authorization.
func (h *harness) rawConnectAs(name, target, extra string) (net.Conn, *bufio.Reader, *http.Response) {
	h.t.Helper()
	conn, err := h.dialBroker()
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { conn.Close() })
	if name != "" {
		extra = h.proxyAuthLine(name) + extra
	}
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, extra)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		h.t.Fatal(err)
	}
	return conn, br, resp
}

// tunnel opens a CONNECT tunnel to host:443 and runs a TLS handshake with sni.
func (h *harness) tunnel(host, sni string) (*tls.Conn, error) {
	h.t.Helper()
	return h.tunnelConfig(host, &tls.Config{ServerName: sni, RootCAs: h.caPool})
}

// tunnelAs is tunnel as the named client, with SNI host.
func (h *harness) tunnelAs(name, host string) (*tls.Conn, error) {
	h.t.Helper()
	return h.tunnelConfigAs(name, host, &tls.Config{ServerName: host, RootCAs: h.caPool})
}

func (h *harness) tunnelConfig(host string, cfg *tls.Config) (*tls.Conn, error) {
	h.t.Helper()
	return h.tunnelConfigAs("laptop", host, cfg)
}

func (h *harness) tunnelConfigAs(name, host string, cfg *tls.Config) (*tls.Conn, error) {
	h.t.Helper()
	conn, br, resp := h.rawConnectAs(name, host+":443", "")
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("CONNECT %s: status %d", host, resp.StatusCode)
	}
	if br.Buffered() != 0 {
		h.t.Fatal("bytes after the CONNECT response")
	}
	tc := tls.Client(conn, cfg)
	return tc, tc.Handshake()
}

// rawRequest writes raw into a TLS tunnel to host and reads the response.
func (h *harness) rawRequest(host, raw string) *http.Response {
	h.t.Helper()
	tc, err := h.tunnel(host, host)
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := io.WriteString(tc, raw); err != nil {
		h.t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		h.t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

// TestHandshakeLogPlainHTTPNotCounted: a plain HTTP request on the TLS
// port is answered by Go with a 400 and must not be counted as a failed
// TLS handshake.
func TestHandshakeLogPlainHTTPNotCounted(t *testing.T) {
	h := newHarness(t)
	lg := handshakeLog{h: h.handler, next: log.New(h.errLog, "", 0)}
	if _, err := lg.Write([]byte("http: TLS handshake error from 192.0.2.1:1: " + plainHTTPServer + "\n")); err != nil {
		t.Fatal(err)
	}
	if lines := h.unauditedLines(); len(lines) != 0 {
		t.Fatalf("plain HTTP request counted as a handshake: %q", lines)
	}
	if got := h.errLog.String(); strings.Contains(got, plainHTTPServer) {
		t.Fatalf("plain HTTP request text logged: %q", got)
	}
	if _, err := lg.Write([]byte("http: TLS handshake error from 192.0.2.1:2: EOF\n")); err != nil {
		t.Fatal(err)
	}
	if lines := h.unauditedLines(); len(lines) != 1 || !strings.Contains(lines[0], "tls-handshake 1") {
		t.Fatalf("failed handshake not counted: %q", lines)
	}
}

func (h *harness) unauditedLines() []string {
	var out []string
	for line := range strings.SplitSeq(h.errLog.String(), "\n") {
		if strings.Contains(line, "unaudited denials") {
			out = append(out, line)
		}
	}
	return out
}

func basic(user, pass string) string {
	return "Basic " + b64(user+":"+pass)
}

func TestProxySubstitutesToken(t *testing.T) {
	cases := []struct {
		name, method, url  string
		auth               func(h *harness) string
		beta               string
		wantAuth           string
		secret, host, path string
	}{
		{"gh", "GET", "https://repo.example.com/repos/example/app/pulls",
			func(h *harness) string { return "token " + h.ghTok }, "",
			"token " + ghSecret, "github-app", "repo.example.com", "/repos/example/app/pulls"},
		{"graphql", "POST", "https://repo.example.com/graphql",
			func(h *harness) string { return "token " + h.ghTok }, "",
			"token " + ghSecret, "github-app", "repo.example.com", "/graphql"},
		{"claude", "POST", "https://llm.example.com/v1/messages?beta=true",
			func(h *harness) string { return "Bearer " + h.clTok }, "oauth-2025-04-20",
			"Bearer " + clSecret, "claude-oauth", "llm.example.com", "/v1/messages"},
		{"git", "GET", "https://git.example.com/example/app.git/info/refs?service=git-upload-pack",
			func(h *harness) string { return basic("x-access-token", h.ghTok) }, "",
			basic("x-access-token", ghSecret), "github-app", "git.example.com", "/example/app.git/info/refs"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			req := newRequest(t, c.method, c.url, c.auth(h))
			if c.beta != "" {
				req.Header.Set("anthropic-beta", c.beta)
			}
			resp, body := h.do(req)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d, body %q", resp.StatusCode, body)
			}
			if strings.Contains(body, "EXAMPLE-NOT-A-SECRET") {
				t.Errorf("response body carries a secret: %q", body)
			}
			got, hits := h.upstream()
			if hits != 1 {
				t.Errorf("upstream hits %d, want 1", hits)
			}
			u, _ := url.Parse(c.url)
			if got.Authorization != c.wantAuth || got.Method != c.method || got.Host != c.host ||
				got.Path != c.path || got.RawQuery != u.RawQuery || got.AnthropicBeta != c.beta {
				t.Errorf("upstream got %+v", got)
			}
			e := h.lastAudit()
			if e.Event != "proxy" || e.Scope != "example/app" || e.Secret != c.secret || e.Host != c.host ||
				e.Method != c.method || e.Path != c.path || e.Decision != "allow" || e.Reason != "" {
				t.Errorf("audit %+v", e)
			}
		})
	}
}

func TestProxyDenies(t *testing.T) {
	gh := func(h *harness) string { return "token " + h.ghTok }
	cases := []struct {
		name, method, url string
		opaque            string // sent as URL.Opaque, so the client does not clean it
		auth              func(h *harness) string
		header            http.Header
		reason            string
	}{
		{"merge PR", "PUT", "https://repo.example.com/repos/example/app/pulls/1/merge", "", gh, nil, "scope"},
		{"delete repo", "DELETE", "https://repo.example.com/repos/example/app", "", gh, nil, "scope"},
		{"merge async", "PUT", "https://repo.example.com/repos/example/app/pulls/1/merge-async", "", gh, nil, "scope"},
		{"REST POST", "POST", "https://repo.example.com/repos/example/app/merges", "", gh, nil, "scope"},
		{"sibling repo", "GET", "https://repo.example.com/repos/example/app-evil/pulls", "", gh, nil, "scope"},
		{"dot dot", "GET", "https://repo.example.com/", "/repos/example/app/../app-evil/pulls", gh, nil, "path"},
		{"encoded slash", "GET", "https://repo.example.com/repos/example%2Fapp/pulls", "", gh, nil, "path"},
		{"git settings", "GET", "https://git.example.com/example/app/settings", "",
			func(h *harness) string { return basic("x-access-token", h.ghTok) }, nil, "scope"},
		{"claude bridge", "POST", "https://llm.example.com/v1/environments/bridge", "",
			func(h *harness) string { return "Bearer " + h.clTok }, nil, "scope"},
		{"claude token on github", "GET", "https://repo.example.com/repos/example/app/pulls", "",
			func(h *harness) string { return "Bearer " + h.clTok }, nil, "scope"},
		{"unknown token", "GET", "https://repo.example.com/repos/example/app/pulls", "",
			func(h *harness) string { return "token crz_nope" }, nil, "token"},
		{"revoked token", "GET", "https://repo.example.com/repos/example/app/pulls", "",
			func(h *harness) string {
				tok, _ := h.mint("worker-1")
				h.tokens.RevokeOwner("worker-1")
				return "token " + tok
			}, nil, "token"},
		{"expired token", "GET", "https://repo.example.com/repos/example/app/pulls", "",
			func(h *harness) string {
				old := h.ghTok
				h.clock.Advance(9 * time.Hour)
				h.mint("laptop") // keeps a live token for the host
				return "token " + old
			}, nil, "token"},
		{"two Authorization headers", "GET", "https://repo.example.com/repos/example/app/pulls", "", nil,
			nil, "token"},
		{"unparsable", "GET", "https://repo.example.com/repos/example/app/pulls", "",
			func(h *harness) string { return "Digest " + h.ghTok }, nil, "token"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			req := newRequest(t, c.method, c.url, "")
			if c.opaque != "" {
				req.URL.Opaque = c.opaque
			}
			if c.auth != nil {
				req.Header.Set("Authorization", c.auth(h))
			} else {
				req.Header["Authorization"] = []string{"token " + h.ghTok, "token " + h.ghTok}
			}
			resp, body := h.do(req)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status %d, want 403", resp.StatusCode)
			}
			if want := "credenza: denied (" + c.reason + ")\n"; body != want {
				t.Errorf("body %q, want %q", body, want)
			}
			if n := h.hitCount(); n != 0 {
				t.Errorf("upstream hit %d times", n)
			}
			if e := h.lastAudit(); e.Decision != "deny" || e.Reason != c.reason || e.Event != "proxy" {
				t.Errorf("audit %+v, want deny %s", e, c.reason)
			}
		})
	}
}

func TestProxyNoAuthorizationGets401(t *testing.T) {
	h := newHarness(t)
	resp, _ := h.do(newRequest(t, "GET", "https://repo.example.com/repos/example/app/pulls", ""))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", resp.StatusCode)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != `Basic realm="credenza"` {
		t.Errorf("WWW-Authenticate %q", got)
	}
	if n := h.hitCount(); n != 0 {
		t.Errorf("upstream hit %d times", n)
	}
	if e := h.lastAudit(); e.Decision != "deny" || e.Reason != "no-token" {
		t.Errorf("audit %+v", e)
	}
}

func TestProxyConnectRules(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		reason string // audit reason; empty means no new audit line
		errLog string // expected in ErrorLog when reason is empty
	}{
		{"port 80", "CONNECT repo.example.com:80 HTTP/1.1\r\nHost: repo.example.com:80\r\n\r\n", "port", ""},
		{"no token for host", "CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n", "host", ""},
		{"IP literal", "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n", "port", ""},
		{"absolute URI",
			"POST https://llm.example.com/v1/messages HTTP/1.1\r\nHost: llm.example.com\r\nContent-Length: 0\r\n\r\n",
			"", "not-connect 1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			conn, err := h.dialBroker()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			io.WriteString(conn, withProxyAuth(h, c.raw))
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status %d, want 403", resp.StatusCode)
			}
			events := h.auditEvents()
			if c.reason == "" {
				if len(events) != 0 {
					t.Errorf("audit events %+v, want none", events)
				}
				if lines := h.unauditedLines(); len(lines) != 1 || !strings.Contains(lines[0], c.errLog) {
					t.Errorf("ErrorLog %q, want one line with %q", h.errLog.String(), c.errLog)
				}
				return
			}
			if len(events) != 1 || events[0].Reason != c.reason || events[0].Decision != "deny" {
				t.Errorf("audit events %+v, want one deny %s", events, c.reason)
			}
		})
	}
}

// TestProxyOuterDenyClosesConn: a deny before the tunnel closes the
// connection, so a peer cannot keep idle keep-alive connections open.
func TestProxyOuterDenyClosesConn(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"not-connect", "GET http://llm.example.com/ HTTP/1.1\r\nHost: llm.example.com\r\n\r\n"},
		{"port", "CONNECT repo.example.com:80 HTTP/1.1\r\nHost: repo.example.com:80\r\n\r\n"},
		{"host", "CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			conn, err := h.dialBroker()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			io.WriteString(conn, withProxyAuth(h, c.raw))
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden || !resp.Close {
				t.Fatalf("status %d close %v, want 403 and Connection: close", resp.StatusCode, resp.Close)
			}
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := br.ReadByte(); err != io.EOF {
				t.Errorf("read after the deny: %v, want EOF", err)
			}
		})
	}
}

func TestNewServerTimeouts(t *testing.T) {
	srv := NewServer(":8888", http.NotFoundHandler(), log.New(io.Discard, "", 0))
	if srv.ReadHeaderTimeout != 10*time.Second || srv.MaxHeaderBytes != 32<<10 || srv.ErrorLog == nil ||
		srv.IdleTimeout <= 0 || srv.WriteTimeout != 0 || srv.ReadTimeout != 0 {
		t.Errorf("server %+v", srv)
	}
}

// withProxyAuth adds laptop's Proxy-Authorization to a raw request head.
func withProxyAuth(h *harness, raw string) string {
	head, body, _ := strings.Cut(raw, "\r\n\r\n")
	return head + "\r\n" + h.proxyAuthLine("laptop") + "\r\n" + body
}

func TestRemoteAddr(t *testing.T) {
	cases := []struct {
		in   string
		want string // empty: not parsed
	}{
		{"[::ffff:127.0.0.1]:5000", "127.0.0.1"},
		{"127.0.0.1:5000", "127.0.0.1"},
		{"[::1]:5000", "::1"},
		{"[fe80::1%en0]:5000", "fe80::1"},
		{"garbage", ""},
	}
	for _, c := range cases {
		got, ok := remoteAddr(c.in)
		if c.want == "" {
			if ok {
				t.Errorf("remoteAddr(%q) = %v, want no address", c.in, got)
			}
			continue
		}
		if !ok || got != netip.MustParseAddr(c.want) {
			t.Errorf("remoteAddr(%q) = %v, %v; want %s", c.in, got, ok, c.want)
		}
	}
}

func TestProxyUnauditedDeniesRateLimited(t *testing.T) {
	h := newHarness(t)
	// A plain-HTTP target makes the client send absolute-URI requests.
	client := &http.Client{Transport: h.transport(h.proxyURL())}
	defer client.CloseIdleConnections()
	send := func() {
		t.Helper()
		resp, err := client.Post("http://llm.example.com/v1/messages", "text/plain", strings.NewReader("x"))
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %d, want 403", resp.StatusCode)
		}
	}
	for range 100 {
		send()
	}
	if events := h.auditEvents(); len(events) != 0 {
		t.Fatalf("audit log gained %d events", len(events))
	}
	if lines := h.unauditedLines(); len(lines) != 1 || !strings.Contains(lines[0], "1 unaudited denials (client 0, not-connect 1, conn-limit 0, rate-limited 0, tls-handshake 0)") {
		t.Fatalf("ErrorLog lines %q", lines)
	}
	h.clock.Advance(61 * time.Second)
	send()
	lines := h.unauditedLines()
	if len(lines) != 2 || !strings.Contains(lines[1], "100 unaudited denials (client 0, not-connect 100, conn-limit 0, rate-limited 0, tls-handshake 0) since ") {
		t.Fatalf("ErrorLog lines %q", lines)
	}
	if !strings.HasPrefix(lines[1], "credenza: proxy: ") || strings.Contains(lines[1], "llm.example") {
		t.Errorf("ErrorLog line %q", lines[1])
	}
}

func TestProxySNIMismatch(t *testing.T) {
	h := newHarness(t)
	// The client skips verification, so only the broker can fail this handshake.
	_, err := h.tunnelConfig("repo.example.com", &tls.Config{ServerName: "git.example.com", InsecureSkipVerify: true})
	if err == nil {
		t.Fatal("handshake with SNI git.example.com in a tunnel to repo.example.com succeeded")
	}
	events := h.waitAudit(1)
	if e := events[0]; e.Reason != "tls" || e.Decision != "deny" || e.Host != "repo.example.com" {
		t.Errorf("audit %+v", e)
	}
	tc, err := h.tunnel("repo.example.com", "REPO.Example.com")
	if err != nil {
		t.Fatalf("handshake with SNI REPO.Example.com: %v", err)
	}
	tc.Close()
}

// connectThenTLS is a client conn that sends the CONNECT request and the
// ClientHello in one write, so both reach the broker before its 200; its
// first Read consumes the CONNECT response.
type connectThenTLS struct {
	net.Conn
	connect []byte // sent with the first Write
	br      *bufio.Reader
	resp    *http.Response
	err     error
}

func (c *connectThenTLS) Write(p []byte) (int, error) {
	if c.connect == nil {
		return c.Conn.Write(p)
	}
	b := append(c.connect, p...)
	c.connect = nil
	n, err := c.Conn.Write(b)
	return max(0, n-(len(b)-len(p))), err
}

func (c *connectThenTLS) Read(p []byte) (int, error) {
	if c.resp == nil && c.err == nil {
		c.resp, c.err = http.ReadResponse(c.br, &http.Request{Method: http.MethodConnect})
		if c.err == nil && c.resp.StatusCode != http.StatusOK {
			c.err = fmt.Errorf("CONNECT status %d", c.resp.StatusCode)
		}
	}
	if c.err != nil {
		return 0, c.err
	}
	return c.br.Read(p)
}

func TestProxyClientHelloWithConnect(t *testing.T) {
	h := newHarness(t)
	conn, err := h.dialBroker()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tc := tls.Client(&connectThenTLS{
		Conn:    conn,
		connect: []byte(withProxyAuth(h, "CONNECT repo.example.com:443 HTTP/1.1\r\nHost: repo.example.com:443\r\n\r\n")),
		br:      bufio.NewReader(conn),
	},
		&tls.Config{ServerName: "repo.example.com", RootCAs: h.caPool})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake with the ClientHello sent behind the CONNECT: %v", err)
	}
}

func TestProxyHandshakeTimeout(t *testing.T) {
	h := newHarness(t, func(cfg *Config) { cfg.HandshakeTimeout = 200 * time.Millisecond })
	conn, br, resp := h.rawConnect("repo.example.com:443", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := br.ReadByte()
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read error %v, want the broker to close the conn", err)
	}
	events := h.waitAudit(1)
	if e := events[0]; e.Reason != "tls" || e.Decision != "deny" {
		t.Errorf("audit %+v", e)
	}
}

func TestProxyHostMismatch(t *testing.T) {
	h := newHarness(t)
	req := newRequest(t, "GET", "https://repo.example.com/repos/example/app/pulls", "token "+h.ghTok)
	req.Host = "git.example.com"
	resp, body := h.do(req)
	if resp.StatusCode != http.StatusForbidden || body != "credenza: denied (host-mismatch)\n" {
		t.Fatalf("status %d body %q, want 403 host-mismatch", resp.StatusCode, body)
	}
	if n := h.hitCount(); n != 0 {
		t.Errorf("upstream hit %d times", n)
	}
	if e := h.lastAudit(); e.Reason != "host-mismatch" {
		t.Errorf("audit %+v", e)
	}

	req = newRequest(t, "GET", "https://repo.example.com/repos/example/app/pulls", "token "+h.ghTok)
	req.Host = "REPO.EXAMPLE.COM"
	resp, _ = h.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d with Host REPO.EXAMPLE.COM, want 200", resp.StatusCode)
	}
	if got, _ := h.upstream(); got.Host != "repo.example.com" {
		t.Errorf("upstream Host %q", got.Host)
	}
}

func TestProxyScrubsEchoedCredential(t *testing.T) {
	cases := []struct {
		name, url string
		auth      func(h *harness) string
		rewritten string
	}{
		{"gh token", "https://repo.example.com/repos/example/app/pulls",
			func(h *harness) string { return "token " + h.ghTok }, "token " + ghSecret},
		{"git basic", "https://git.example.com/example/app.git/info/refs?service=git-upload-pack",
			func(h *harness) string { return basic("x-access-token", h.ghTok) }, basic("x-access-token", ghSecret)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.setRespond(func(w http.ResponseWriter, r *http.Request) {
				auth := r.Header.Get("Authorization")
				_, cred, _ := strings.Cut(auth, " ")
				w.Header().Set("Trailer", "X-Echo-Trailer, X-Other-Trailer")
				w.Header().Set("X-Echo", auth)
				w.Header().Set("X-Echo-Cred", cred) // the credential without its scheme
				w.Header().Set("X-Other", "fine")
				io.WriteString(w, "ok")
				w.Header().Set("X-Echo-Trailer", auth)
				w.Header().Set("X-Other-Trailer", "fine")
			})
			resp, _ := h.do(newRequest(t, "GET", c.url, c.auth(h)))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d", resp.StatusCode)
			}
			_, rewrittenCred, _ := strings.Cut(c.rewritten, " ")
			for kind, hdr := range map[string]http.Header{"header": resp.Header, "trailer": resp.Trailer} {
				for name, vals := range hdr {
					for _, v := range vals {
						if strings.Contains(v, ghSecret) || strings.Contains(v, rewrittenCred) {
							t.Errorf("response %s %s carries the credential", kind, name)
						}
					}
				}
			}
			if resp.Header.Get("X-Other") != "fine" || resp.Trailer.Get("X-Other-Trailer") != "fine" {
				t.Errorf("unrelated header or trailer dropped: %v %v", resp.Header, resp.Trailer)
			}
			if n := strings.Count(h.errLog.String(), dropLine); n != 3 {
				t.Errorf("ErrorLog %q has %d drop lines, want 3", h.errLog.String(), n)
			}
			for _, name := range []string{"X-Echo", "X-Echo-Cred", "X-Echo-Trailer"} {
				if strings.Contains(h.errLog.String(), name) {
					t.Errorf("ErrorLog %q names the remote header %s", h.errLog.String(), name)
				}
			}
			if strings.Contains(h.errLog.String(), ghSecret) {
				t.Error("ErrorLog carries the secret")
			}
		})
	}
}

func TestProxyHeaderLimit(t *testing.T) {
	h := newHarness(t)
	big := strings.Repeat("a", 40<<10)
	req := newRequest(t, "GET", "https://repo.example.com/repos/example/app/pulls", "token "+h.ghTok)
	req.Header.Set("X-Big", big)
	resp, _ := h.do(req)
	if resp.StatusCode < 400 {
		t.Errorf("inner request with a 40 KiB header: status %d", resp.StatusCode)
	}
	if n := h.hitCount(); n != 0 {
		t.Errorf("upstream hit %d times", n)
	}
	_, _, resp = h.rawConnect("repo.example.com:443", "X-Big: "+big+"\r\n")
	if resp.StatusCode < 400 {
		t.Errorf("CONNECT with a 40 KiB header: status %d", resp.StatusCode)
	}
}

func TestProxyStreamsSSE(t *testing.T) {
	h := newHarness(t)
	release := make(chan struct{})
	h.setRespond(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: ping\n\n")
		http.NewResponseController(w).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	got := make(chan string, 1)
	go func() {
		req := newRequest(t, "POST", "https://llm.example.com/v1/messages", "Bearer "+h.clTok)
		resp, err := h.client.Do(req)
		if err != nil {
			got <- "error: " + err.Error()
			return
		}
		defer resp.Body.Close()
		line, err := bufio.NewReader(resp.Body).ReadString('\n')
		if err != nil {
			got <- "error: " + err.Error()
			return
		}
		got <- line
	}()
	select {
	case line := <-got:
		if line != "event: ping\n" {
			t.Fatalf("first line %q", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first SSE event did not arrive within 2s")
	}
}

func TestProxyChunkedPost(t *testing.T) {
	h := newHarness(t)
	payload := make([]byte, 1<<20)
	rand.Read(payload)
	pr, pw := io.Pipe()
	go func() {
		pw.Write(payload)
		pw.Close()
	}()
	req, err := http.NewRequest("POST", "https://git.example.com/example/app.git/git-receive-pack", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	req.Header.Set("Authorization", basic("x-access-token", h.ghTok))
	resp, _ := h.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got, _ := h.upstream(); got.BodySum != sha256.Sum256(payload) {
		t.Error("upstream body differs from the sent body")
	}
}

func TestProxyAuditFailureFailsClosed(t *testing.T) {
	h := newHarness(t)
	h.audit.Close()
	resp, body := h.do(newRequest(t, "GET", "https://repo.example.com/repos/example/app/pulls", "token "+h.ghTok))
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", resp.StatusCode)
	}
	if strings.Contains(body, "EXAMPLE-NOT-A-SECRET") {
		t.Errorf("body %q", body)
	}
	if n := h.hitCount(); n != 0 {
		t.Errorf("upstream hit %d times", n)
	}
	if !strings.Contains(h.errLog.String(), "audit") {
		t.Errorf("ErrorLog %q has no audit failure line", h.errLog.String())
	}
}

// mintBound mints a lease of laptop with one grant, EXAMPLE_KEY, for the
// secret example-key bound by b (hosts default to api.example.com). The
// grant allows GET and POST on api.example.com for paths, "/" when none.
func (h *harness) mintBound(b policy.Binding, paths ...string) string {
	h.t.Helper()
	if len(paths) == 0 {
		paths = []string{"/"}
	}
	if len(b.Hosts) == 0 {
		b.Hosts = []string{"api.example.com"}
	}
	g := policy.Grant{Env: "EXAMPLE_KEY", Secret: "example-key", TTL: time.Hour,
		Allow: []policy.Rule{{Host: "api.example.com", Methods: []string{"GET", "POST"}, Paths: paths}}}
	_, _, issued, err := h.tokens.Mint(token.MintSpec{
		Owner: "laptop", Scope: "example/key", Presenters: []string{"laptop"},
		Grants: []policy.Grant{g}, Bindings: map[string]policy.Binding{"example-key": b},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return issued[0].Token
}

// wantDenied checks a 403 with reason, its audit event and no upstream hit.
func (h *harness) wantDenied(resp *http.Response, body, reason string) {
	h.t.Helper()
	if resp.StatusCode != http.StatusForbidden {
		h.t.Fatalf("status %d, body %q, want 403", resp.StatusCode, body)
	}
	if want := "credenza: denied (" + reason + ")\n"; body != want {
		h.t.Errorf("body %q, want %q", body, want)
	}
	if n := h.hitCount(); n != 0 {
		h.t.Errorf("upstream hit %d times", n)
	}
	if e := h.lastAudit(); e.Decision != "deny" || e.Reason != reason {
		h.t.Errorf("audit %+v, want deny %s", e, reason)
	}
}

func TestXApiKeyRewritten(t *testing.T) {
	for _, header := range []string{"X-Api-Key", "X-Auth-Key"} {
		t.Run(header, func(t *testing.T) {
			h := newHarness(t)
			tok := h.mintBound(policy.Binding{Header: header})
			h.setRespond(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Echo", r.Header.Get(header))
				w.Header().Set("X-Other", "kept")
				io.WriteString(w, "ok")
			})
			req := newRequest(t, "POST", "https://api.example.com/v1/items?page=2", "")
			req.Header.Set(header, tok)
			req.Header.Set("X-Auth-Email", "owner@example.com")
			resp, body := h.do(req)
			if resp.StatusCode != http.StatusOK || body != "ok" {
				t.Fatalf("status %d, body %q", resp.StatusCode, body)
			}
			got, hits := h.upstream()
			if hits != 1 {
				t.Errorf("upstream hits %d, want 1", hits)
			}
			if v := got.Header.Values(header); len(v) != 1 || v[0] != keySecret {
				t.Errorf("upstream %s = %q, want the secret", header, v)
			}
			if v := got.Header.Values("Authorization"); len(v) != 0 {
				t.Errorf("upstream Authorization = %q, want none", v)
			}
			if v := got.Header.Values("X-Auth-Email"); len(v) != 1 || v[0] != "owner@example.com" {
				t.Errorf("upstream X-Auth-Email = %q, want it unchanged", v)
			}
			if got.Path != "/v1/items" || got.RawQuery != "page=2" {
				t.Errorf("upstream path %q query %q", got.Path, got.RawQuery)
			}
			if v := resp.Header.Values("X-Echo"); len(v) != 0 {
				t.Errorf("response X-Echo = %q, want it dropped", v)
			}
			if v := resp.Header.Get("X-Other"); v != "kept" {
				t.Errorf("response X-Other = %q, want kept", v)
			}
			if e := h.lastAudit(); e.Decision != "allow" || e.Secret != "example-key" || e.Host != "api.example.com" {
				t.Errorf("audit %+v", e)
			}
		})
	}
}

func TestHeaderMismatchDenied(t *testing.T) {
	h := newHarness(t)
	tok := h.mintBound(policy.Binding{Header: "Authorization"})
	req := newRequest(t, "GET", "https://api.example.com/v1/items", "")
	req.Header.Set("X-Api-Key", tok)
	resp, body := h.do(req)
	h.wantDenied(resp, body, "header")
}

func TestTokenElsewhereDenied(t *testing.T) {
	cases := []struct {
		name   string
		query  func(tok string) string
		header func(tok string) http.Header
		reason string
	}{
		{"custom header", nil, func(tok string) http.Header { return http.Header{"X-Custom": {"v=" + tok}} }, "token-elsewhere"},
		{"cookie", nil, func(tok string) http.Header { return http.Header{"Cookie": {"a=" + tok}} }, "token-elsewhere"},
		{"query", func(tok string) string { return "key=" + tok }, nil, "token-elsewhere"},
		{"encoded query", func(tok string) string { return fmt.Sprintf("key=%%%02x%s", tok[0], tok[1:]) }, nil, "token-elsewhere"},
		// A query that does not decode is denied: the token may hide in it.
		{"encoded query with a bad escape", func(tok string) string { return fmt.Sprintf("key=%%%02x%s&z=%%zz", tok[0], tok[1:]) }, nil, "bad-query"},
		{"bad escape alone", func(string) string { return "z=%zz" }, nil, "bad-query"},
		// Two candidates in credential headers: FindCredential refuses it
		// before the elsewhere check.
		{"x-api-key too", nil, func(tok string) http.Header { return http.Header{"X-Api-Key": {tok}} }, "token"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			tok := h.mintBound(policy.Binding{Header: "Authorization"})
			req := newRequest(t, "GET", "https://api.example.com/v1/items", "Bearer "+tok)
			if c.query != nil {
				req.URL.RawQuery = c.query(tok)
			}
			if c.header != nil {
				for k, v := range c.header(tok) {
					req.Header[k] = v
				}
			}
			resp, body := h.do(req)
			h.wantDenied(resp, body, c.reason)
		})
	}
}

func TestTokenInPathDenied(t *testing.T) {
	cases := []struct {
		name string
		path func(tok string) string // sent as URL.Opaque, as written
	}{
		{"plain", func(tok string) string { return "/v1/" + tok }},
		{"encoded", func(tok string) string { return fmt.Sprintf("/v1/%%%02x%s", tok[0], tok[1:]) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			tok := h.mintBound(policy.Binding{Header: "Authorization"})
			req := newRequest(t, "GET", "https://api.example.com/", "Bearer "+tok)
			req.URL.Opaque = c.path(tok)
			resp, body := h.do(req)
			h.wantDenied(resp, body, "token-elsewhere")
			b, err := os.ReadFile(h.auditPath)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), tok[1:]) {
				t.Errorf("audit log holds the token: %s", b)
			}
		})
	}
}

func TestDuplicatedCredentialHeaderDenied(t *testing.T) {
	for _, header := range []string{"Authorization", "X-Api-Key", "X-Auth-Key"} {
		t.Run(header, func(t *testing.T) {
			h := newHarness(t)
			tok := h.mintBound(policy.Binding{Header: header})
			v := tok
			if header == "Authorization" {
				v = "Bearer " + tok
			}
			req := newRequest(t, "GET", "https://api.example.com/v1/items", "")
			req.Header[header] = []string{v, v}
			resp, body := h.do(req)
			h.wantDenied(resp, body, "token")
		})
	}
}

func TestForbiddenPathDenied(t *testing.T) {
	h := newHarness(t)
	tok := h.mintBound(policy.Binding{Header: "Authorization", DenyPaths: []string{"/tokens/"}}, "/")
	resp, body := h.do(newRequest(t, "GET", "https://api.example.com/tokens/x", "Bearer "+tok))
	h.wantDenied(resp, body, "forbidden-path")
	resp, body = h.do(newRequest(t, "GET", "https://api.example.com/tokensx", "Bearer "+tok))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/tokensx: status %d, body %q", resp.StatusCode, body)
	}
}

func TestBasicGitStillWorks(t *testing.T) {
	cases := []struct {
		name string
		auth func(tok string) string
		want string
	}{
		{"git basic", func(tok string) string { return basic("x-access-token", tok) }, basic("x-access-token", keySecret)},
		{"token scheme", func(tok string) string { return "Token " + tok }, "Token " + keySecret},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			tok := h.mintBound(policy.Binding{Header: "Authorization"})
			resp, body := h.do(newRequest(t, "GET", "https://api.example.com/repo.git/info/refs?service=git-upload-pack", c.auth(tok)))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d, body %q", resp.StatusCode, body)
			}
			if got, _ := h.upstream(); got.Authorization != c.want {
				t.Errorf("upstream Authorization %q, want %q", got.Authorization, c.want)
			}
		})
	}
}

func TestDenyPathExactVsSubtree(t *testing.T) {
	// One table, two semantics: an allow rule path is exact unless it ends
	// in "/" and is case-sensitive; a deny path covers itself, its
	// trailing-slash form and its subtree, case-insensitively.
	cases := []struct {
		entry, path     string
		allowed, denied bool
	}{
		{"/admin", "/admin", true, true},
		{"/admin", "/admin/", false, true},
		{"/admin", "/admin/x", false, true},
		{"/admin", "/Admin", false, true},
		{"/admin", "/Admin/X", false, true},
		{"/admin", "/ADMIN/x", false, true},
		{"/admin", "/administrator", false, false},
		{"/admin/", "/admin", false, true},
		{"/admin/", "/admin/", true, true},
		{"/admin/", "/admin/x", true, true},
		{"/admin/", "/admin/x/y", true, true},
		{"/admin/", "/Admin/X", false, true},
		{"/admin/", "/ADMIN/x", false, true},
		{"/admin/", "/adminx", false, false},
		{"/", "/anything", true, true},
	}
	h := newHarness(t)
	for _, c := range cases {
		t.Run(c.entry+" "+c.path, func(t *testing.T) {
			rule := policy.Rule{Host: "api.example.com", Methods: []string{"GET"}, Paths: []string{c.entry}}
			if got := rule.Allows("api.example.com", "GET", c.path); got != c.allowed {
				t.Errorf("Rule.Allows = %v, want %v", got, c.allowed)
			}
			b := policy.Binding{Header: "Authorization", DenyPaths: []string{c.entry}}
			if got := b.Denies(c.path); got != c.denied {
				t.Errorf("Binding.Denies = %v, want %v", got, c.denied)
			}
			if got := policy.DeniesPath(b.DenyPaths, c.path); got != c.denied {
				t.Errorf("DeniesPath = %v, want %v", got, c.denied)
			}
			tok := h.mintBound(b, "/")
			resp, body := h.do(newRequest(t, "GET", "https://api.example.com"+c.path, "Bearer "+tok))
			want := http.StatusOK
			if c.denied {
				want = http.StatusForbidden
			}
			if resp.StatusCode != want {
				t.Fatalf("status %d, body %q, want %d", resp.StatusCode, body, want)
			}
			if c.denied && body != "credenza: denied (forbidden-path)\n" {
				t.Errorf("body %q", body)
			}
		})
	}
}

// TestAuditPathRedacted: no audit event stores a path holding the token
// text, whatever the deny and wherever it happens.
func TestAuditPathRedacted(t *testing.T) {
	cases := []struct {
		name   string
		send   func(h *harness, tok string) // sends one request with tok in its path
		reason string
	}{
		{"upgrade before the credential", func(h *harness, tok string) {
			h.rawRequest("api.example.com", "GET /v1/"+tok+" HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer "+tok+"\r\nUpgrade: h2c\r\n\r\n")
		}, "upgrade"},
		{"path only, no credential header", func(h *harness, tok string) {
			h.do(newRequest(h.t, "GET", "https://api.example.com/v1/"+tok, ""))
		}, "no-token"},
		{"unparsable authorization", func(h *harness, tok string) {
			h.do(newRequest(h.t, "GET", "https://api.example.com/v1/"+tok, "Digest "+tok))
		}, "token"},
		// A malformed credential holding the token, and the token inside a
		// path segment: no credential is identified, the path is redacted.
		{"malformed credential and token inside a segment", func(h *harness, tok string) {
			h.do(newRequest(h.t, "GET", "https://api.example.com/v1/x"+tok+"y", "Digest "+tok))
		}, "token"},
		{"no credential, token inside a segment", func(h *harness, tok string) {
			h.do(newRequest(h.t, "GET", "https://api.example.com/v1/x"+tok+"y", ""))
		}, "no-token"},
		{"no credential, long token-like run", func(h *harness, tok string) {
			h.do(newRequest(h.t, "GET", "https://api.example.com/v1/"+strings.Repeat("a", 43), ""))
		}, "no-token"},
		{"token elsewhere", func(h *harness, tok string) {
			h.do(newRequest(h.t, "GET", "https://api.example.com/v1/x"+tok+"y", "Bearer "+tok))
		}, "token-elsewhere"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			tok := h.mintBound(policy.Binding{Header: "Authorization"})
			c.send(h, tok)
			if n := h.hitCount(); n != 0 {
				t.Errorf("upstream hit %d times", n)
			}
			e := h.waitAudit(1)[0]
			if e.Reason != c.reason || e.Path != "<redacted>" {
				t.Errorf("audit reason %q path %q, want %s <redacted>", e.Reason, e.Path, c.reason)
			}
			b, err := os.ReadFile(h.auditPath)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), tok) {
				t.Errorf("audit log holds the token: %s", b)
			}
		})
	}
	// Another live token of the client as a path segment: denied, never
	// forwarded with its path hidden.
	t.Run("other live token in the path", func(t *testing.T) {
		h := newHarness(t)
		tok := h.mintBound(policy.Binding{Header: "Authorization"})
		other := h.mintBound(policy.Binding{Header: "Authorization"})
		resp, body := h.do(newRequest(t, "GET", "https://api.example.com/v1/"+other, "Bearer "+tok))
		h.wantDenied(resp, body, "token-elsewhere")
		if e := h.lastAudit(); e.Path != "<redacted>" {
			t.Errorf("audit path %q, want <redacted>", e.Path)
		}
	})
	// Another live token embedded in a longer path segment: denied and
	// redacted like a whole segment.
	t.Run("other live token embedded in the path", func(t *testing.T) {
		h := newHarness(t)
		tok := h.mintBound(policy.Binding{Header: "Authorization"})
		other := h.mintBound(policy.Binding{Header: "Authorization"})
		resp, body := h.do(newRequest(t, "GET", "https://api.example.com/v1/x"+other+"y", "Bearer "+tok))
		h.wantDenied(resp, body, "token-elsewhere")
		if e := h.lastAudit(); e.Path != "<redacted>" {
			t.Errorf("audit path %q, want <redacted>", e.Path)
		}
	})

	// An allowed request always audits its path: a non-live value in
	// another credential header, even one that is a path segment, must
	// not hide it.
	fake := "crz_" + strings.Repeat("A", 43)
	for _, c := range []struct{ extra, path string }{
		{"", "/v1/items"}, {"a", "/v1/items"}, {"/", "/v1/items"}, {"v1", "/v1/items"},
		{fake, "/v1/" + fake}, {"items", "/v1/items"},
	} {
		t.Run("allow with X-Api-Key "+strconv.Quote(c.extra), func(t *testing.T) {
			h := newHarness(t)
			tok := h.mintBound(policy.Binding{Header: "Authorization"})
			req := newRequest(t, "GET", "https://api.example.com"+c.path, "Bearer "+tok)
			if c.extra != "" {
				req.Header.Set("X-Api-Key", c.extra)
			}
			resp, body := h.do(req)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d, body %q", resp.StatusCode, body)
			}
			if got, hits := h.upstream(); hits != 1 || got.Path != c.path || got.Authorization != "Bearer "+keySecret {
				t.Errorf("upstream %d hits, path %q, Authorization %q", hits, got.Path, got.Authorization)
			}
			if e := h.lastAudit(); e.Decision != "allow" || e.Path != c.path {
				t.Errorf("allow audit %+v, want path %s", e, c.path)
			}
		})
	}
	// A failed identification keeps a path that cannot hold a token.
	t.Run("no credential, short path kept", func(t *testing.T) {
		h := newHarness(t)
		h.mintBound(policy.Binding{Header: "Authorization"}) // a lease for the host, so CONNECT passes
		h.do(newRequest(t, "GET", "https://api.example.com/v1/items", ""))
		if e := h.lastAudit(); e.Reason != "no-token" || e.Path != "/v1/items" {
			t.Errorf("audit %+v, want no-token /v1/items", e)
		}
	})
}

// TestTokenRunLen ties tokenRunLen to the tokens the registry mints: each
// holds a run of at least tokenRunLen base64url characters.
func TestTokenRunLen(t *testing.T) {
	h := newHarness(t)
	for _, tok := range []string{h.ghTok, h.clTok, h.mintBound(policy.Binding{Header: "Authorization"})} {
		if !hasTokenRun(tok) {
			t.Errorf("minted token of length %d has no run of %d base64url characters", len(tok), tokenRunLen)
		}
	}
	if hasTokenRun("/v1/" + strings.Repeat("a", tokenRunLen-1) + "/" + strings.Repeat("b", tokenRunLen-1)) {
		t.Error("hasTokenRun: true for runs shorter than tokenRunLen")
	}
}
