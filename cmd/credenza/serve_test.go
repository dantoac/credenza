// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dantoac/credenza/internal/ca"
	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/refresh"
	"github.com/dantoac/credenza/internal/sign"
	"github.com/dantoac/credenza/internal/store"
)

// Placeholder values; none imitates a real credential format.
const (
	staticValue  = "canary-1-EXAMPLE-NOT-A-SECRET"
	refreshFirst = "EXAMPLE-REFRESH-1"
	itemsURL     = "https://api.example.com/v1/items"
)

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

// waitFor polls cond until it holds, failing the test after 10s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for !cond() {
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		case <-tick.C:
		}
	}
}

// tempStateDir returns a new state dir. os.MkdirTemp keeps
// <dir>/run/admin.sock under the 104-byte socket path limit of macOS,
// which t.TempDir() can exceed.
func tempStateDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "crz")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// setupDir creates a state dir with a new store (server identity
// included) and a CA for example.com. Secrets, scopes and clients are
// added through admin.sock once serve runs.
func setupDir(t *testing.T) string {
	t.Helper()
	dir := tempStateDir(t)
	credenza(t, 0, []string{pass, pass}, "init", "-dir", dir)
	credenza(t, 0, []string{pass}, "ca", "init", "-dir", dir, "-domains", "example.com")
	return dir
}

// serveIO is an env for serve whose outputs can be read while it runs.
type serveIO struct {
	env
	out, errb *lockedBuffer
	prompts   atomic.Int32
	pass      string // the passphrase readSecret answers
}

// newServeIO returns an env whose readSecret answers passphrase every time.
func newServeIO(passphrase string, now func() time.Time) *serveIO {
	s := &serveIO{out: &lockedBuffer{}, errb: &lockedBuffer{}, pass: passphrase}
	s.env = env{
		stdout: s.out,
		stderr: s.errb,
		getenv: func(string) string { return "" },
		now:    now,
		readSecret: func(ctx context.Context, prompt string) (string, error) {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			s.prompts.Add(1)
			return passphrase, nil
		},
	}
	return s
}

func serveArgs(dir string) []string {
	return []string{"serve", "-dir", dir, "-proxy-listen", "127.0.0.1:0", "-api-listen", "127.0.0.1:0"}
}

// served is one serve run in a goroutine.
type served struct {
	dir                         string
	proxyAddr, apiAddr, adminSk string
	io                          *serveIO
	stop                        func() int
}

// launch runs serve in a goroutine and waits until it is ready.
func launch(t *testing.T, dir string, sio *serveIO) *served {
	t.Helper()
	return launchArgs(t, serveArgs(dir), sio)
}

// launchArgs is launch with the whole serve command line; the state dir
// is the value after -dir.
func launchArgs(t *testing.T, args []string, sio *serveIO) *served {
	t.Helper()
	dir := ""
	for i, a := range args {
		if a == "-dir" && i+1 < len(args) {
			dir = args[i+1]
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	type addrs struct{ proxy, api, admin string }
	ready := make(chan addrs, 1)
	sio.ready = func(proxyAddr, apiAddr, adminSocket string) { ready <- addrs{proxyAddr, apiAddr, adminSocket} }
	done := make(chan int, 1)
	go func() { done <- run(ctx, args, sio.env) }()
	var once sync.Once
	var code int
	stop := func() int {
		once.Do(func() {
			cancel()
			select {
			case code = <-done:
			case <-time.After(10 * time.Second):
				t.Error("serve did not stop within 10s")
				code = -1
			}
		})
		return code
	}
	t.Cleanup(func() { stop() })
	select {
	case a := <-ready:
		return &served{dir: dir, proxyAddr: a.proxy, apiAddr: a.api, adminSk: a.admin, io: sio, stop: stop}
	case c := <-done:
		once.Do(func() { cancel(); code = c })
		t.Fatalf("serve exited %d before ready; stderr %q", c, sio.errb)
	case <-time.After(30 * time.Second):
		t.Fatal("serve not ready within 30s")
	}
	return nil
}

func startServe(t *testing.T, dir string) *served {
	t.Helper()
	return launch(t, dir, newServeIO(pass, time.Now))
}

func encodeBody(t *testing.T, body any) []byte {
	t.Helper()
	switch b := body.(type) {
	case nil:
		return nil
	case []byte:
		return b
	case string:
		return []byte(b)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func doRequest(t *testing.T, c *http.Client, r *http.Request) (int, []byte) {
	t.Helper()
	resp, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

// admin sends one owner request on admin.sock.
func (s *served) admin(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", s.adminSk)
	}}
	defer tr.CloseIdleConnections()
	r, err := http.NewRequest(method, "http://credenza-host"+path, bytes.NewReader(encodeBody(t, body)))
	if err != nil {
		t.Fatal(err)
	}
	return doRequest(t, &http.Client{Transport: tr}, r)
}

// adminOK is admin that fails the test on a status other than 2xx.
func (s *served) adminOK(t *testing.T, method, path string, body any) []byte {
	t.Helper()
	code, out := s.admin(t, method, path, body)
	if code/100 != 2 {
		t.Fatalf("%s %s: status %d, body %s", method, path, code, out)
	}
	return out
}

// caPEM returns the CA certificate from admin.sock.
func (s *served) caPEM(t *testing.T) []byte {
	t.Helper()
	return s.adminOK(t, "GET", "/v1/admin/ca", nil)
}

// serverKey returns the server's identity key from the store in dir,
// opened with passphrase.
func serverKey(t *testing.T, dir, passphrase string) ed25519.PrivateKey {
	t.Helper()
	d, err := store.Load(filepath.Join(dir, "store.enc"), passphrase)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identityKey(d)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// pinnedTLS trusts only the certificate whose key is pub, as a client
// does with the key saved at enrollment.
func pinnedTLS(pub ed25519.PublicKey) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no certificate")
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			if k, ok := cert.PublicKey.(ed25519.PublicKey); !ok || !k.Equal(pub) {
				return errors.New("server key does not match the pinned key")
			}
			return nil
		},
	}
}

// apiClient is one enrolled client of a served.
type apiClient struct {
	s           *served
	name        string
	key         ed25519.PrivateKey
	serverPub   ed25519.PublicKey
	hc          *http.Client
	proxySecret string
}

// enroll enrolls a new key on the network API, approves it as name with
// spec (the JSON members of a client spec) on admin.sock and fetches its
// proxy secret with a signed GET /v1/self.
func (s *served) enroll(t *testing.T, name string, spec map[string]any) *apiClient {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := serverKey(t, s.dir, s.io.pass).Public().(ed25519.PublicKey)
	tr := &http.Transport{TLSClientConfig: pinnedTLS(pub)}
	t.Cleanup(tr.CloseIdleConnections)
	c := &apiClient{s: s, name: name, key: key, serverPub: pub, hc: &http.Client{Transport: tr}}
	body := encodeBody(t, map[string]string{"key": base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))})
	r, err := http.NewRequest("POST", "https://"+s.apiAddr+"/v1/enroll", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if code, out := doRequest(t, c.hc, r); code != http.StatusAccepted {
		t.Fatalf("enroll: status %d, body %s", code, out)
	}
	approve := map[string]any{"fingerprint": sign.Fingerprint(key.Public().(ed25519.PublicKey))}
	for k, v := range spec {
		approve[k] = v
	}
	s.adminOK(t, "POST", "/v1/admin/clients/"+name+"/approve", approve)
	code, out := c.do(t, "GET", "/v1/self", nil)
	if code != http.StatusOK {
		t.Fatalf("self: status %d, body %s", code, out)
	}
	var self struct {
		ProxySecret string `json:"proxy_secret"`
	}
	// A client without the proxy permission has no proxy secret.
	if err := json.Unmarshal(out, &self); err != nil {
		t.Fatalf("self: %s, %v", out, err)
	}
	c.proxySecret = self.ProxySecret
	return c
}

// signed returns a network API request signed with the client's key.
func (c *apiClient) signed(t *testing.T, method, path string, body any) *http.Request {
	t.Helper()
	raw := encodeBody(t, body)
	r, err := http.NewRequest(method, "https://"+c.s.apiAddr+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := sign.Sign(r, raw, c.key, sign.Fingerprint(c.serverPub), time.Now()); err != nil {
		t.Fatal(err)
	}
	return r
}

func (c *apiClient) do(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	return doRequest(t, c.hc, c.signed(t, method, path, body))
}

// lease mints a lease of scope and returns the tokens by env name.
func (c *apiClient) lease(t *testing.T, scope string) map[string]string {
	t.Helper()
	code, out := c.do(t, "POST", "/v1/leases", map[string]any{"scope": scope})
	if code != http.StatusOK {
		t.Fatalf("lease %s: status %d, body %s", scope, code, out)
	}
	var res struct {
		Tokens []struct {
			Env   string `json:"env"`
			Token string `json:"token"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatal(err)
	}
	toks := map[string]string{}
	for _, tk := range res.Tokens {
		toks[tk.Env] = tk.Token
	}
	if len(toks) == 0 {
		t.Fatalf("lease %s: no tokens in %s", scope, out)
	}
	return toks
}

// proxyAuth is the client's Proxy-Authorization value.
func (c *apiClient) proxyAuth() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(c.name+":"+c.proxySecret))
}

// proxyHTTP returns an HTTP client that tunnels through serve's proxy as
// this client and trusts only caPEM.
func (c *apiClient) proxyHTTP(t *testing.T, caPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("CA is not a PEM certificate")
	}
	tr := &http.Transport{
		Proxy:           http.ProxyURL(&url.URL{Scheme: "http", User: url.UserPassword(c.name, c.proxySecret), Host: c.s.proxyAddr}),
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

// get sends a GET with auth as the Authorization header and returns the
// status and body.
func get(t *testing.T, c *http.Client, rawURL, auth string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", auth)
	code, body := doRequest(t, c, req)
	return code, string(body)
}

// rawConnect sends CONNECT target to the proxy with proxyAuth (none when
// empty) and returns the conn, its reader and the proxy's response.
func rawConnect(t *testing.T, proxyAddr, target, proxyAuth string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if proxyAuth != "" {
		fmt.Fprintf(conn, "Proxy-Authorization: %s\r\n", proxyAuth)
	}
	io.WriteString(conn, "\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	return conn, br, resp
}

// upstream is the fake server behind the proxy for every host. It
// records the Authorization header of every request it gets.
type upstream struct {
	errLog *lockedBuffer

	mu      sync.Mutex
	auths   []string
	respond http.HandlerFunc
}

// newUpstream starts the fake upstream and makes serve forward to it.
func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{errLog: &lockedBuffer{}}
	certPEM, keyPEM, err := ca.New(ca.DefaultName, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	upCA, err := ca.Load(certPEM, keyPEM, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(u.serve))
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return upCA.Leaf(hello.ServerName)
	}}
	srv.Config.ErrorLog = log.New(u.errLog, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}
	t.Cleanup(tr.CloseIdleConnections)
	upstreamForTest = tr
	t.Cleanup(func() { upstreamForTest = nil })
	return u
}

func (u *upstream) serve(w http.ResponseWriter, r *http.Request) {
	io.Copy(io.Discard, r.Body)
	u.mu.Lock()
	u.auths = append(u.auths, r.Header.Get("Authorization"))
	respond := u.respond
	u.mu.Unlock()
	if respond != nil {
		respond(w, r)
		return
	}
	io.WriteString(w, "ok")
}

func (u *upstream) setRespond(f http.HandlerFunc) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.respond = f
}

// lastAuth returns the Authorization header of the last request and the
// number of requests so far.
func (u *upstream) lastAuth() (string, int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.auths) == 0 {
		return "", 0
	}
	return u.auths[len(u.auths)-1], len(u.auths)
}

// fakeExchange stands in for the token endpoint: call n answers access
// token EXAMPLE-ACCESS-<n> and rotates EXAMPLE-REFRESH-<k> to
// EXAMPLE-REFRESH-<k+1>.
type fakeExchange struct {
	mu    sync.Mutex
	calls int
	sent  []string
}

func (f *fakeExchange) exchange(_ context.Context, _ policy.Profile, refreshToken string, now time.Time) (refresh.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.sent = append(f.sent, refreshToken)
	k, err := strconv.Atoi(strings.TrimPrefix(refreshToken, "EXAMPLE-REFRESH-"))
	if err != nil {
		return refresh.Result{}, errors.New("unexpected refresh token")
	}
	return refresh.Result{
		AccessToken:  fmt.Sprintf("EXAMPLE-ACCESS-%d", f.calls),
		RefreshToken: fmt.Sprintf("EXAMPLE-REFRESH-%d", k+1),
		Expires:      now.Add(time.Hour),
		Source:       "expires_in",
	}, nil
}

func (f *fakeExchange) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// Owner fixtures sent on admin.sock.
var (
	staticSecret = map[string]any{"value": staticValue, "hosts": []string{"api.example.com"}, "header": "Authorization"}
	exampleScope = map[string]any{"grants": []map[string]any{{
		"env": "EXAMPLE_TOKEN", "secret": "example-token", "ttl": "1h",
		"allow": []map[string]any{{"host": "api.example.com", "methods": []string{"GET"}, "paths": []string{"/v1/"}}},
	}}}
	oauthProfile = map[string]any{"profile": map[string]any{
		"token_url": "https://auth.example.com/oauth/token", "client_id": "example-client",
		"encoding": "json", "scheme": "Bearer", "lifetime": []string{"expires_in"},
		"agent_refresh": "stub", "agent_refresh_path": "/oauth/token",
	}}
	renewableSecret = map[string]any{
		"type": "refresh", "refresh_token": refreshFirst, "profile": "example-oauth",
		"hosts": []string{"api.example.com"}, "header": "Authorization",
	}
	oauthScope = map[string]any{"grants": []map[string]any{{
		"env": "OAUTH_TOKEN", "secret": "example-oauth", "ttl": "1h",
		"allow": []map[string]any{{"host": "api.example.com", "methods": []string{"GET"}, "paths": []string{"/v1/"}}},
	}}}
	laptopSpec = map[string]any{"perms": []string{"mint", "proxy"}, "mint": []string{"laptop-dev"}, "default_scope": "laptop-dev"}
)

// ownerSetup adds the static secret example-token and the scope
// laptop-dev on admin.sock.
func (s *served) ownerSetup(t *testing.T) {
	t.Helper()
	s.adminOK(t, "PUT", "/v1/admin/secrets/example-token", staticSecret)
	s.adminOK(t, "PUT", "/v1/admin/scopes/laptop-dev", exampleScope)
}

// renewableSetup adds the profile example-oauth, the renewable secret
// example-oauth and the scope oauth-dev on admin.sock.
func (s *served) renewableSetup(t *testing.T) {
	t.Helper()
	s.adminOK(t, "PUT", "/v1/admin/profiles/example-oauth", oauthProfile)
	s.adminOK(t, "PUT", "/v1/admin/secrets/example-oauth", renewableSecret)
	s.adminOK(t, "PUT", "/v1/admin/scopes/oauth-dev", oauthScope)
}

func assertNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s exists: %v", path, err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestServeRefusesMissingStore(t *testing.T) {
	dir := tempStateDir(t)
	sio := newServeIO(pass, time.Now)
	if got := run(context.Background(), serveArgs(dir), sio.env); got != 1 {
		t.Fatalf("exit %d, want 1; stderr %q", got, sio.errb)
	}
	errOut := sio.errb.String()
	assertOneLine(t, errOut)
	want := "credenza: store not found at " + filepath.Join(dir, "store.enc") + " (is its filesystem mounted?)\n"
	if errOut != want {
		t.Fatalf("stderr %q, want %q", errOut, want)
	}
	if n := sio.prompts.Load(); n != 0 {
		t.Fatalf("prompted %d times", n)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("serve created %v in the state dir", entries)
	}
}

func TestServeRefusesLegacyStore(t *testing.T) {
	dir := tempStateDir(t)
	blob := append([]byte("FBST"), make([]byte, 64)...)
	if err := os.WriteFile(filepath.Join(dir, "store.enc"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	sio := newServeIO(pass, time.Now)
	if got := run(context.Background(), serveArgs(dir), sio.env); got != 1 {
		t.Fatalf("exit %d, want 1; stderr %q", got, sio.errb)
	}
	assertOneLine(t, sio.errb.String())
	if !strings.Contains(sio.errb.String(), "run credenza migrate") {
		t.Fatalf("stderr %q", sio.errb)
	}
	if n := sio.prompts.Load(); n != 1 {
		t.Fatalf("prompted %d times, want 1", n)
	}
	assertNotExist(t, filepath.Join(dir, "run"))
	assertNotExist(t, filepath.Join(dir, "audit.log"))
}

func TestServeUnknownClientsFlag(t *testing.T) {
	dir := setupDir(t)
	for _, args := range [][]string{
		append(serveArgs(dir), "-clients", "192.0.2.0/24"),
		append(serveArgs(dir), "-listen", "127.0.0.1:0"),
		append(serveArgs(dir), "extra"),
		{"serve", "-dir", dir, "-proxy-listen", "8888"},
		{"serve", "-dir", dir, "-api-listen", "8443"},
		append(serveArgs(dir), "-backup-keep", "0"),
		append(serveArgs(dir), "-max-self", "0"),
	} {
		sio := newServeIO(pass, time.Now)
		if got := run(context.Background(), args, sio.env); got != 2 {
			t.Fatalf("%v: exit %d, want 2; stderr %q", args, got, sio.errb)
		}
		assertOneLine(t, sio.errb.String())
		if n := sio.prompts.Load(); n != 0 {
			t.Fatalf("%v: prompted %d times", args, n)
		}
	}
	assertNotExist(t, filepath.Join(dir, "run"))
}

func TestServeWrongPassphrase(t *testing.T) {
	dir := setupDir(t)
	sio := newServeIO("not the passphrase", time.Now)
	if got := run(context.Background(), serveArgs(dir), sio.env); got != 1 {
		t.Fatalf("exit %d, want 1", got)
	}
	if got := sio.errb.String(); got != "credenza: wrong passphrase or corrupted store\n" {
		t.Fatalf("stderr %q", got)
	}
	if n := sio.prompts.Load(); n != 3 {
		t.Fatalf("readSecret called %d times, want 3", n)
	}
	assertNotExist(t, filepath.Join(dir, "run"))
	assertNotExist(t, filepath.Join(dir, "audit.log"))
}

func TestServeRefusesNoCA(t *testing.T) {
	dir := tempStateDir(t)
	credenza(t, 0, []string{pass, pass}, "init", "-dir", dir)
	sio := newServeIO(pass, time.Now)
	if got := run(context.Background(), serveArgs(dir), sio.env); got != 1 {
		t.Fatalf("exit %d, want 1", got)
	}
	if got := sio.errb.String(); got != "credenza: no CA in store; run credenza ca init\n" {
		t.Fatalf("stderr %q", got)
	}
	assertNotExist(t, filepath.Join(dir, "run"))
}

func TestServeRefusesNoIdentity(t *testing.T) {
	dir := setupDir(t)
	path := filepath.Join(dir, "store.enc")
	d, err := store.Load(path, pass)
	if err != nil {
		t.Fatal(err)
	}
	d.Identity = nil
	if err := store.Save(path, d, pass); err != nil {
		t.Fatal(err)
	}
	sio := newServeIO(pass, time.Now)
	if got := run(context.Background(), serveArgs(dir), sio.env); got != 1 {
		t.Fatalf("exit %d, want 1", got)
	}
	assertOneLine(t, sio.errb.String())
	if !strings.Contains(sio.errb.String(), "no server identity in store") {
		t.Fatalf("stderr %q", sio.errb)
	}
	assertNotExist(t, filepath.Join(dir, "run"))
}

func TestServeInterruptedAtPrompt(t *testing.T) {
	dir := setupDir(t)
	sio := newServeIO(pass, time.Now)
	asked := make(chan struct{}, 10)
	sio.readSecret = func(ctx context.Context, prompt string) (string, error) {
		sio.prompts.Add(1)
		asked <- struct{}{}
		<-ctx.Done()
		return "", ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- run(ctx, serveArgs(dir), sio.env) }()
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not prompt")
	}
	cancel()
	select {
	case got := <-done:
		if got != 1 {
			t.Fatalf("exit %d, want 1", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not return within 2s of the interrupt")
	}
	if got := sio.errb.String(); got != "credenza: interrupted\n" {
		t.Fatalf("stderr %q", got)
	}
	assertNotExist(t, filepath.Join(dir, "run"))
}

func TestServePrintsServerFingerprint(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	fp := sign.Fingerprint(serverKey(t, dir, pass).Public().(ed25519.PublicKey))
	want := fmt.Sprintf("credenza: serving proxy on %s, api on %s (key %s), admin on %s\n",
		s.proxyAddr, s.apiAddr, fp, filepath.Join(dir, "run", "admin.sock"))
	if got := s.io.errb.String(); got != want {
		t.Fatalf("stderr %q, want %q", got, want)
	}
	if s.adminSk != filepath.Join(dir, "run", "admin.sock") {
		t.Fatalf("admin socket %q", s.adminSk)
	}
}

func TestServeEndToEnd(t *testing.T) {
	dir := setupDir(t)
	up := newUpstream(t)
	s := startServe(t, dir)
	runDir := filepath.Join(dir, "run")
	if fi, err := os.Lstat(runDir); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("run dir: %v, %v", fi, err)
	}
	if fi, err := os.Lstat(s.adminSk); err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("admin socket: %v, %v", fi, err)
	}

	s.ownerSetup(t)
	laptop := s.enroll(t, "laptop", laptopSpec)
	toks := laptop.lease(t, "laptop-dev")
	client := laptop.proxyHTTP(t, s.caPEM(t))
	status, body := get(t, client, itemsURL, "Bearer "+toks["EXAMPLE_TOKEN"])
	if status != http.StatusOK || body != "ok" {
		t.Fatalf("allowed request: status %d, body %q", status, body)
	}
	if auth, n := up.lastAuth(); auth != "Bearer "+staticValue || n != 1 {
		t.Fatalf("upstream got the secret %v after %d requests", auth == "Bearer "+staticValue, n)
	}
	// Without Proxy-Authorization the proxy refuses the CONNECT.
	if _, _, resp := rawConnect(t, s.proxyAddr, "api.example.com:443", ""); resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("CONNECT without Proxy-Authorization: status %d", resp.StatusCode)
	}

	// client rm closes the client's open tunnel and API connection: serve
	// gave both servers to the service as closers.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(s.caPEM(t))
	conn, _, resp := rawConnect(t, s.proxyAddr, "api.example.com:443", laptop.proxyAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: status %d", resp.StatusCode)
	}
	tunnel := tls.Client(conn, &tls.Config{ServerName: "api.example.com", RootCAs: pool})
	if err := tunnel.Handshake(); err != nil {
		t.Fatal(err)
	}
	apiConn, err := tls.Dial("tcp", s.apiAddr, pinnedTLS(laptop.serverPub))
	if err != nil {
		t.Fatal(err)
	}
	defer apiConn.Close()
	if err := laptop.signed(t, "GET", "/v1/self", nil).Write(apiConn); err != nil {
		t.Fatal(err)
	}
	apiReader := bufio.NewReader(apiConn)
	selfResp, err := http.ReadResponse(apiReader, nil)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, selfResp.Body)
	selfResp.Body.Close()
	if selfResp.StatusCode != http.StatusOK {
		t.Fatalf("self on a kept connection: status %d", selfResp.StatusCode)
	}
	s.adminOK(t, "DELETE", "/v1/admin/clients/laptop", nil)
	for name, r := range map[string]io.Reader{"tunnel": tunnel, "api": apiReader} {
		c := map[string]net.Conn{"tunnel": tunnel, "api": apiConn}[name]
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := r.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%s connection still open after client rm: %v", name, err)
		}
	}

	audit := readFile(t, filepath.Join(dir, "audit.log"))
	for _, want := range []string{`"event":"proxy"`, `"event":"secret"`, `"event":"scope"`, `"event":"client"`, `"event":"mint"`} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit log lacks %s", want)
		}
	}
	if code := s.stop(); code != 0 {
		t.Fatalf("stop: exit %d, stderr %q", code, s.io.errb)
	}
	assertNotExist(t, s.adminSk)
}

func TestServeRestartInvalidatesTokens(t *testing.T) {
	dir := setupDir(t)
	newUpstream(t)
	s := startServe(t, dir)
	s.ownerSetup(t)
	laptop := s.enroll(t, "laptop", laptopSpec)
	old := laptop.lease(t, "laptop-dev")["EXAMPLE_TOKEN"]
	if status, _ := get(t, laptop.proxyHTTP(t, s.caPEM(t)), itemsURL, "Bearer "+old); status != http.StatusOK {
		t.Fatalf("before restart: status %d", status)
	}
	if code := s.stop(); code != 0 {
		t.Fatalf("stop: exit %d", code)
	}

	s = startServe(t, dir)
	// The client and its proxy secret are in the store; only tokens live
	// in memory.
	laptop.s = s
	laptop.lease(t, "laptop-dev") // a live token for the host, so CONNECT passes
	status, body := get(t, laptop.proxyHTTP(t, s.caPEM(t)), itemsURL, "Bearer "+old)
	if status != http.StatusForbidden || body != "credenza: denied (token)\n" {
		t.Fatalf("token from before the restart: status %d, body %q", status, body)
	}
}

func TestServeHotAddClientNoRestart(t *testing.T) {
	dir := setupDir(t)
	up := newUpstream(t)
	s := startServe(t, dir)
	s.ownerSetup(t)
	caPEM := s.caPEM(t)
	laptop := s.enroll(t, "laptop", laptopSpec)
	tok := laptop.lease(t, "laptop-dev")["EXAMPLE_TOKEN"]
	client := laptop.proxyHTTP(t, caPEM)
	if status, _ := get(t, client, itemsURL, "Bearer "+tok); status != http.StatusOK {
		t.Fatalf("first request: status %d", status)
	}

	s.adminOK(t, "PUT", "/v1/admin/scopes/worker-dev", exampleScope)
	worker := s.enroll(t, "worker-1", map[string]any{"perms": []string{"mint", "proxy"}, "mint": []string{"worker-dev"}})

	// The first client's tunnel is the same connection and still works.
	var reused bool
	req, err := http.NewRequest("GET", itemsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
	}))
	if code, _ := doRequest(t, client, req); code != http.StatusOK || !reused {
		t.Fatalf("first client after the approval: status %d, reused tunnel %v", code, reused)
	}

	wtok := worker.lease(t, "worker-dev")["EXAMPLE_TOKEN"]
	if status, body := get(t, worker.proxyHTTP(t, caPEM), itemsURL, "Bearer "+wtok); status != http.StatusOK {
		t.Fatalf("second client: status %d, body %q", status, body)
	}
	if _, n := up.lastAuth(); n != 3 {
		t.Fatalf("upstream got %d requests, want 3", n)
	}
}

// backupCount is the number of files in <dir>/backup.
func backupCount(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, "backup"))
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// storedRefresh is the refresh token of secret name in the store on disk.
func storedRefresh(t *testing.T, dir, name string) string {
	t.Helper()
	d, err := store.Load(filepath.Join(dir, "store.enc"), pass)
	if err != nil {
		t.Fatal(err)
	}
	return d.Secrets[name].RefreshToken
}

func renewableLaptopSpec() map[string]any {
	return map[string]any{"perms": []string{"mint", "proxy"}, "mint": []string{"oauth-dev"}, "default_scope": "oauth-dev"}
}

func TestServeRenewableEndToEnd(t *testing.T) {
	dir := setupDir(t)
	up := newUpstream(t)
	ex := &fakeExchange{}
	sio := newServeIO(pass, time.Now)
	sio.exchange = ex.exchange
	s := launch(t, dir, sio)
	s.renewableSetup(t)
	laptop := s.enroll(t, "laptop", renewableLaptopSpec())
	backups := backupCount(t, dir)

	tok := laptop.lease(t, "oauth-dev")["OAUTH_TOKEN"]
	if status, body := get(t, laptop.proxyHTTP(t, s.caPEM(t)), itemsURL, "Bearer "+tok); status != http.StatusOK {
		t.Fatalf("request: status %d, body %q", status, body)
	}
	if auth, _ := up.lastAuth(); auth != "Bearer EXAMPLE-ACCESS-1" {
		t.Fatalf("upstream got %q, want the current access token", auth)
	}
	if n := ex.count(); n != 1 {
		t.Fatalf("exchange called %d times, want 1", n)
	}
	waitFor(t, "the rotated refresh token on disk", func() bool { return storedRefresh(t, dir, "example-oauth") == "EXAMPLE-REFRESH-2" })
	if n := backupCount(t, dir); n != backups {
		t.Fatalf("backup/ has %d files after the rotation, want %d", n, backups)
	}
	if strings.Contains(s.io.errb.String(), "EXAMPLE-") {
		t.Fatalf("serve stderr carries a token: %q", s.io.errb)
	}
}

func TestServeRestartRenewsOnFirstUse(t *testing.T) {
	dir := setupDir(t)
	up := newUpstream(t)
	first := &fakeExchange{}
	sio := newServeIO(pass, time.Now)
	sio.exchange = first.exchange
	s := launch(t, dir, sio)
	s.renewableSetup(t)
	laptop := s.enroll(t, "laptop", renewableLaptopSpec())
	tok := laptop.lease(t, "oauth-dev")["OAUTH_TOKEN"]
	if status, _ := get(t, laptop.proxyHTTP(t, s.caPEM(t)), itemsURL, "Bearer "+tok); status != http.StatusOK {
		t.Fatalf("before restart: status %d", status)
	}
	waitFor(t, "the rotated refresh token on disk", func() bool { return storedRefresh(t, dir, "example-oauth") == "EXAMPLE-REFRESH-2" })
	if code := s.stop(); code != 0 {
		t.Fatalf("stop: exit %d", code)
	}

	second := &fakeExchange{}
	sio = newServeIO(pass, time.Now)
	sio.exchange = second.exchange
	s = launch(t, dir, sio)
	laptop.s = s
	var status []struct {
		Name  string `json:"name"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(s.adminOK(t, "GET", "/v1/admin/secrets/status", nil), &status); err != nil {
		t.Fatal(err)
	}
	if len(status) != 1 || status[0].Name != "example-oauth" || status[0].State != "idle" {
		t.Fatalf("status after restart %+v, want example-oauth idle", status)
	}
	if n := second.count(); n != 0 {
		t.Fatalf("exchange called %d times before any use", n)
	}
	tok = laptop.lease(t, "oauth-dev")["OAUTH_TOKEN"]
	if code, _ := get(t, laptop.proxyHTTP(t, s.caPEM(t)), itemsURL, "Bearer "+tok); code != http.StatusOK {
		t.Fatalf("after restart: status %d", code)
	}
	if n := second.count(); n != 1 {
		t.Fatalf("exchange called %d times on first use, want 1", n)
	}
	if second.sent[0] != "EXAMPLE-REFRESH-2" {
		t.Fatal("first renewal after the restart did not send the stored refresh token")
	}
	if auth, _ := up.lastAuth(); auth != "Bearer EXAMPLE-ACCESS-1" {
		t.Fatalf("upstream got %q", auth)
	}
}

// TestServeAgentRefreshIntercepted: serve gives the proxy the profiles of
// the live view, so a Direct client's CONNECT to the token host of its
// renewable secret is intercepted and the agent refresh answered by the
// stub. Without the profiles the CONNECT would be a direct tunnel to the
// real server.
func TestServeAgentRefreshIntercepted(t *testing.T) {
	dir := setupDir(t)
	newUpstream(t)
	var lookups atomic.Int32
	resolverForTest = func(context.Context, string) ([]netip.Addr, error) {
		lookups.Add(1)
		return nil, errors.New("no lookups in this test")
	}
	t.Cleanup(func() { resolverForTest = nil })
	sio := newServeIO(pass, time.Now)
	sio.exchange = (&fakeExchange{}).exchange
	s := launch(t, dir, sio)
	s.renewableSetup(t)
	spec := renewableLaptopSpec()
	spec["direct"] = true
	laptop := s.enroll(t, "laptop", spec)
	tok := laptop.lease(t, "oauth-dev")["OAUTH_TOKEN"]

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(s.caPEM(t))
	conn, _, resp := rawConnect(t, s.proxyAddr, "auth.example.com:443", laptop.proxyAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT to the token host: status %d", resp.StatusCode)
	}
	tc := tls.Client(conn, &tls.Config{ServerName: "auth.example.com", RootCAs: pool})
	defer tc.Close()
	body := `{"refresh_token":"` + tok + `"}`
	fmt.Fprintf(tc, "POST /oauth/token HTTP/1.1\r\nHost: auth.example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	r, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatalf("no answer from the stub (TLS by the credenza CA): %v", err)
	}
	out, _ := io.ReadAll(r.Body)
	r.Body.Close()
	var answer struct {
		AccessToken string `json:"access_token"`
	}
	if r.StatusCode != http.StatusOK || json.Unmarshal(out, &answer) != nil || answer.AccessToken != tok {
		t.Fatalf("agent refresh: status %d, body %s", r.StatusCode, out)
	}
	if n := lookups.Load(); n != 0 {
		t.Fatalf("the token host was resolved %d times: a direct tunnel, not interception", n)
	}
}

// TestServeStdLogSink: net/http's Transport writes unsolicited bytes of an
// idle upstream connection through the standard log package; serve routes
// that logger to a sink that never writes remote text.
func TestServeStdLogSink(t *testing.T) {
	const canary = "canary-3-EXAMPLE-NOT-A-SECRET"
	dir := setupDir(t)
	up := newUpstream(t)
	s := startServe(t, dir)
	s.ownerSetup(t)
	laptop := s.enroll(t, "laptop", laptopSpec)
	tok := laptop.lease(t, "laptop-dev")["EXAMPLE_TOKEN"]
	up.setRespond(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		brw.Flush()
		// Bytes after the response, on a connection now idle.
		brw.WriteString("HTTP/1.1 200 " + canary + "\r\n\r\n")
		brw.Flush()
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		conn.Read(make([]byte, 1))
	})
	if status, _ := get(t, laptop.proxyHTTP(t, s.caPEM(t)), itemsURL, "Bearer "+tok); status != http.StatusOK {
		t.Fatalf("request: status %d", status)
	}
	waitFor(t, "the withheld-line notice", func() bool { return strings.Contains(s.io.errb.String(), stdlibWithheld) })
	if code := s.stop(); code != 0 {
		t.Fatalf("stop: exit %d", code)
	}
	for name, text := range map[string]string{
		"stderr": s.io.errb.String(), "stdout": s.io.out.String(),
		"audit log": readFile(t, filepath.Join(dir, "audit.log")), "standard log": stdLog.String(),
	} {
		if strings.Contains(text, canary) {
			t.Errorf("%s carries the remote bytes: %q", name, text)
		}
	}
	if log.Writer() != io.Writer(stdLog) {
		t.Error("serve did not restore the standard logger's output")
	}
}

// TestServeStoreLockedIsRetryable: a write while another credenza process
// holds the store lock is a 503 with a fixed message, for the owner on
// admin.sock and for a client on the network API.
func TestServeStoreLockedIsRetryable(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	s.ownerSetup(t)
	editor := s.enroll(t, "laptop", map[string]any{"perms": []string{"scopes"}, "scope_prefix": "pool/", "scope_secrets": []string{"example-token"}})
	unlock, err := store.Lock(filepath.Join(dir, "store.enc"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	code, out := s.admin(t, "PUT", "/v1/admin/secrets/other-token", staticSecret)
	if code != http.StatusServiceUnavailable || string(out) != `{"error":"credenza: store is locked by another credenza process; retry"}`+"\n" {
		t.Fatalf("admin write: status %d, body %s", code, out)
	}
	code, out = editor.do(t, "PUT", "/v1/scopes", map[string]any{"scopes": map[string]any{"pool/app": exampleScope}})
	if code != http.StatusServiceUnavailable || string(out) != `{"error":"credenza: server busy, retry"}`+"\n" {
		t.Fatalf("network write: status %d, body %s", code, out)
	}
	unlock()
	s.adminOK(t, "PUT", "/v1/admin/secrets/other-token", staticSecret)
}

func TestServeStaleSocket(t *testing.T) {
	dir := setupDir(t)
	runDir := filepath.Join(dir, "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(runDir, "admin.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	if _, err := os.Lstat(sock); err != nil {
		t.Fatalf("stale socket not left in place: %v", err)
	}
	s := startServe(t, dir)
	s.adminOK(t, "GET", "/v1/admin/secrets", nil)
	if code := s.stop(); code != 0 {
		t.Fatalf("stop: exit %d", code)
	}
	assertNotExist(t, sock)
}

func TestServeRefusesSecondServe(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	sio := newServeIO(pass, time.Now)
	if got := run(context.Background(), serveArgs(dir), sio.env); got != 1 {
		t.Fatalf("second serve: exit %d, want 1", got)
	}
	if !strings.Contains(sio.errb.String(), "another credenza serve is running") {
		t.Fatalf("stderr %q", sio.errb)
	}
	s.adminOK(t, "GET", "/v1/admin/secrets", nil)
}

func TestServePortInUse(t *testing.T) {
	dir := setupDir(t)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	for _, flag := range []string{"-proxy-listen", "-api-listen"} {
		sio := newServeIO(pass, time.Now)
		args := append(serveArgs(dir), flag, busy.Addr().String())
		if got := run(context.Background(), args, sio.env); got != 1 {
			t.Fatalf("%s: exit %d, want 1; stderr %q", flag, got, sio.errb)
		}
		assertOneLine(t, sio.errb.String())
		assertNotExist(t, filepath.Join(dir, "run", "admin.sock"))
	}
}

func TestServeDurationFlags(t *testing.T) {
	if pruneEvery != 5*time.Second {
		t.Fatalf("pruneEvery = %v, want 5s", pruneEvery)
	}
	dir := setupDir(t)
	for _, flag := range []string{"-max-session", "-max-self"} {
		for _, v := range []string{"0", "59s", "721h", "-1h", "x", "1d"} {
			args := append(serveArgs(dir), flag, v)
			sio := newServeIO(pass, time.Now)
			if got := run(context.Background(), args, sio.env); got != 2 {
				t.Fatalf("%s %s: exit %d, want 2; stderr %q", flag, v, got, sio.errb)
			}
			assertOneLine(t, sio.errb.String())
			if !strings.Contains(sio.errb.String(), flag) {
				t.Fatalf("%s %s: stderr %q does not name the flag", flag, v, sio.errb)
			}
			if n := sio.prompts.Load(); n != 0 {
				t.Fatalf("%s %s: prompted %d times", flag, v, n)
			}
		}
	}
	assertNotExist(t, filepath.Join(dir, "run"))
}

func TestServeUnlockHint(t *testing.T) {
	dir := setupDir(t)
	for _, c := range []struct {
		extra []string
		want  string
	}{
		{nil, "credenza " + strings.Join(serveArgs(dir), " ")},
		{[]string{"-unlock-hint", "ssh credenza-host"}, "ssh credenza-host"},
	} {
		s := launchArgs(t, append(serveArgs(dir), c.extra...), newServeIO(pass, time.Now))
		laptop := s.enroll(t, "laptop-"+strconv.Itoa(len(c.extra)), map[string]any{"perms": []string{"proxy"}})
		_, out := laptop.do(t, "GET", "/v1/self", nil)
		var self struct {
			UnlockHint string `json:"unlock_hint"`
			ProxyPort  int    `json:"proxy_port"`
		}
		if err := json.Unmarshal(out, &self); err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(s.proxyAddr)
		if self.UnlockHint != c.want || strconv.Itoa(self.ProxyPort) != port {
			t.Fatalf("self %s, want unlock hint %q and proxy port %s", out, c.want, port)
		}
		if code := s.stop(); code != 0 {
			t.Fatalf("stop: exit %d", code)
		}
	}
}
