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
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/ca"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/refresh"
	"github.com/dantoac/credenza/v4/internal/sign"
	"github.com/dantoac/credenza/v4/internal/store"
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

// proxyCAPEM is the proxy CA, read from the store: serve saves it before
// it is ready.
func (s *served) proxyCAPEM(t *testing.T) []byte {
	t.Helper()
	d, err := store.Load(filepath.Join(s.dir, "store.enc"), s.io.pass)
	if err != nil {
		t.Fatal(err)
	}
	if d.ProxyCA == nil {
		t.Fatal("store has no proxy CA")
	}
	return []byte(d.ProxyCA.CertPEM)
}

// proxyPool is a pool holding the proxy CA alone.
func (s *served) proxyPool(t *testing.T) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(s.proxyCAPEM(t)) {
		t.Fatal("proxy CA is not a PEM certificate")
	}
	return pool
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

// examplePlanHash is the plan hash the tests send with a snapshot write.
const examplePlanHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// precondition reads GET /v1/snapshot and returns its precondition as
// the members of a write.
func (c *apiClient) precondition(t *testing.T) map[string]any {
	t.Helper()
	code, out := c.do(t, "GET", "/v1/snapshot", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/snapshot as %s: status %d, body %s", c.name, code, out)
	}
	var pre struct {
		Generation  uint64 `json:"generation"`
		WriterID    string `json:"writer_id"`
		WriterEpoch uint64 `json:"writer_epoch"`
	}
	if err := json.Unmarshal(out, &pre); err != nil {
		t.Fatal(err)
	}
	return map[string]any{"generation": pre.Generation, "writer_id": pre.WriterID, "writer_epoch": pre.WriterEpoch}
}

// applySnapshot writes scopes and hosts as the client's whole desired set
// at the precondition it reads first, as a writer does.
func (c *apiClient) applySnapshot(t *testing.T, scopes map[string]any, hosts []any) (int, []byte) {
	t.Helper()
	body := c.precondition(t)
	body["scopes"], body["hosts"], body["plan_hash"] = scopes, hosts, examplePlanHash
	return c.do(t, "PUT", "/v1/snapshot", body)
}

// createdSecret returns the proxy secret of the host name in the answer
// of a snapshot write, "" when the write did not create it.
func createdSecret(t *testing.T, out []byte, name string) string {
	t.Helper()
	var ans struct {
		Created []struct {
			Name        string `json:"name"`
			ProxySecret string `json:"proxy_secret"`
		} `json:"created"`
	}
	if err := json.Unmarshal(out, &ans); err != nil {
		t.Fatal(err)
	}
	for _, h := range ans.Created {
		if h.Name == name {
			return h.ProxySecret
		}
	}
	return ""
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
// this client and trusts only caPEM and the proxy CA. Go verifies the
// proxy and the tunnel's host with one TLSClientConfig, so both CAs are in
// its pool. The proxy is reached by its name, localhost; every dial goes
// to the proxy's address.
func (c *apiClient) proxyHTTP(t *testing.T, caPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) || !pool.AppendCertsFromPEM(c.s.proxyCAPEM(t)) {
		t.Fatal("CA is not a PEM certificate")
	}
	_, port, _ := net.SplitHostPort(c.s.proxyAddr)
	addr := c.s.proxyAddr
	tr := &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "https", User: url.UserPassword(c.name, c.proxySecret), Host: net.JoinHostPort("localhost", port)}),
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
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

// rawConnect sends CONNECT target to s's proxy, over TLS verified for
// localhost against the proxy CA, with proxyAuth (none when empty) and
// returns the conn, its reader and the proxy's response.
func rawConnect(t *testing.T, s *served, target, proxyAuth string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := tls.Dial("tcp", s.proxyAddr, &tls.Config{ServerName: "localhost", RootCAs: s.proxyPool(t)})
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
