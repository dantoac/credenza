// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package api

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
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/client/wire"
	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/ca"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/refresh"
	"github.com/dantoac/credenza/v4/internal/service"
	"github.com/dantoac/credenza/v4/internal/sign"
	"github.com/dantoac/credenza/v4/internal/state"
	"github.com/dantoac/credenza/v4/internal/store"
	"github.com/dantoac/credenza/v4/internal/token"
)

const testPass = "EXAMPLE-NOT-A-SECRET-1"

func TestMain(m *testing.M) {
	store.DefaultIterations = store.MinIterations
	os.Exit(m.Run())
}

type fakeCA struct{}

func (fakeCA) CheckHost(string) error                     { return nil }
func (fakeCA) CertPEM() []byte                            { return []byte("EXAMPLE-CA-PEM\n") }
func (fakeCA) AddDomain(string, func([]byte) error) error { return nil }

// uncoveredCA refuses every host outside its name constraints, as the
// real CA does for a host the owner never added.
type uncoveredCA struct{ fakeCA }

func (uncoveredCA) CheckHost(host string) error {
	return fmt.Errorf("CA cannot serve %s: %w", host, x509.CertificateInvalidError{
		Reason: x509.CANotAuthorizedForThisName, Detail: fmt.Sprintf("DNS name %q is not permitted by any constraint", host),
	})
}

// syncBuffer is a log sink safe for the server's goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type testEnv struct {
	svc       *service.Service
	srv       *Server
	addr      string // host:port of the network listener
	serverPub ed25519.PublicKey
	sock      string
	logs      *syncBuffer
	dir       string // holds the store, its backup directory and the audit log
}

// newTestEnv starts a network server and an admin socket over a store
// with the secret example-token and the scope laptop-dev, and no clients.
func newTestEnv(t *testing.T, edit func(cfg *Config)) *testEnv {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "store.enc")
	bind := policy.Binding{Hosts: []string{"api.example.com"}, Header: "Authorization"}
	d := &store.Data{
		Version:    4,
		Generation: 1,
		Secrets: map[string]store.Secret{
			"example-token": {Value: "canary-1", Binding: bind},
			"other-token":   {Value: "canary-2", Binding: bind},
		},
		Scopes: map[string]policy.Scope{
			"laptop-dev": {Grants: []policy.Grant{{
				Env: "EXAMPLE_TOKEN", Secret: "example-token", TTLText: "1h",
				Allow: []policy.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Paths: []string{"/"}}},
			}}},
		},
		Clients: map[string]client.Client{},
	}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(path, d, testPass); err != nil {
		t.Fatal(err)
	}
	alog, err := audit.Open(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { alog.Close() })
	svc := &service.Service{
		State:  state.New(path, []byte(testPass), d, filepath.Join(dir, "backup"), 30, time.Now),
		Tokens: token.NewRegistry(time.Now),
		Audit:  alog,
		CA:     fakeCA{},
	}
	_, idKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	cfg := Config{
		Service:    svc,
		Identity:   idKey,
		ProxyPort:  8443,
		ProxyCA:    []byte("EXAMPLE-PROXY-CA-PEM\n"),
		UnlockHint: "example unlock hint",
		ErrorLog:   log.New(logs, "", 0),
	}
	if edit != nil {
		edit(&cfg)
	}
	srv := New(cfg)
	svc.Closers = []service.ConnCloser{srv}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sockDir, err := os.MkdirTemp("", "crz")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "admin.sock")
	aln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeNetwork(ln)
	go srv.ServeAdmin(aln)
	t.Cleanup(func() { srv.Close() })
	return &testEnv{
		svc: svc, srv: srv, addr: ln.Addr().String(),
		serverPub: idKey.Public().(ed25519.PublicKey), sock: sock, logs: logs, dir: dir,
	}
}

func (e *testEnv) serverFP() string { return sign.Fingerprint(e.serverPub) }

// tlsConfig pins the server's public key, as a real client does.
func (e *testEnv) tlsConfig() *tls.Config {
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
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok || !pub.Equal(e.serverPub) {
				return errors.New("server key does not match the pinned key")
			}
			return nil
		},
	}
}

func (e *testEnv) httpClient() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: e.tlsConfig()}}
}

func (e *testEnv) adminClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", e.sock)
		},
	}}
}

func encode(t *testing.T, body any) []byte {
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

// request builds a network request, signed with key at at when key is
// not nil.
func (e *testEnv) request(t *testing.T, key ed25519.PrivateKey, method, target string, body any, at time.Time) *http.Request {
	t.Helper()
	raw := encode(t, body)
	r, err := http.NewRequest(method, "https://"+e.addr+target, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if key != nil {
		if err := sign.Sign(r, raw, key, e.serverFP(), at); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func send(t *testing.T, c *http.Client, r *http.Request) (int, []byte) {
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

// do sends a network request, signed now with key when key is not nil.
func (e *testEnv) do(t *testing.T, key ed25519.PrivateKey, method, target string, body any) (int, []byte) {
	t.Helper()
	return send(t, e.httpClient(), e.request(t, key, method, target, body, time.Now()))
}

func (e *testEnv) admin(t *testing.T, method, target string, body any) (int, []byte) {
	t.Helper()
	r, err := http.NewRequest(method, "http://credenza-host"+target, bytes.NewReader(encode(t, body)))
	if err != nil {
		t.Fatal(err)
	}
	return send(t, e.adminClient(), r)
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func fpOf(key ed25519.PrivateKey) string { return sign.Fingerprint(key.Public().(ed25519.PublicKey)) }

// approve enrolls a new key directly on the service and approves it as
// name with spec.
func (e *testEnv) approve(t *testing.T, name string, spec client.Spec) ed25519.PrivateKey {
	t.Helper()
	key := newKey(t)
	fp, err := e.svc.Enroll(key.Public().(ed25519.PublicKey), netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ClientApprove(service.OwnerPrincipal, name, fp, spec); err != nil {
		t.Fatal(err)
	}
	return key
}

var laptopSpec = client.Spec{
	Perms: []client.Perm{client.Mint, client.Proxy}, Mint: []string{"laptop-dev"}, DefaultScope: "laptop-dev",
}

func TestEnrollThenPendingThenApproved(t *testing.T) {
	e := newTestEnv(t, nil)
	key := newKey(t)
	code, body := e.do(t, nil, "POST", "/v1/enroll",
		map[string]string{"key": base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))})
	if code != http.StatusAccepted {
		t.Fatalf("enroll: %d %s", code, body)
	}
	var enrolled struct{ Server string }
	if err := json.Unmarshal(body, &enrolled); err != nil || enrolled.Server != e.serverFP() {
		t.Fatalf("enroll body %s, want server %s (%v)", body, e.serverFP(), err)
	}

	code, body = e.do(t, key, "GET", "/v1/self", nil)
	var pending struct{ Pending bool }
	if code != http.StatusForbidden || json.Unmarshal(body, &pending) != nil || !pending.Pending {
		t.Fatalf("pending self: %d %s", code, body)
	}

	if err := e.svc.ClientApprove(service.OwnerPrincipal, "laptop", fpOf(key), laptopSpec); err != nil {
		t.Fatal(err)
	}
	code, body = e.do(t, key, "GET", "/v1/self", nil)
	if code != http.StatusOK {
		t.Fatalf("self: %d %s", code, body)
	}
	var self struct {
		Name         string   `json:"name"`
		Perms        []string `json:"perms"`
		DefaultScope string   `json:"default_scope"`
		ProxyPort    int      `json:"proxy_port"`
		ProxySecret  string   `json:"proxy_secret"`
		UnlockHint   string   `json:"unlock_hint"`
	}
	if err := json.Unmarshal(body, &self); err != nil {
		t.Fatal(err)
	}
	if self.Name != "laptop" || self.DefaultScope != "laptop-dev" || self.ProxyPort != 8443 ||
		self.UnlockHint != "example unlock hint" || len(self.Perms) != 2 || self.ProxySecret == "" {
		t.Fatalf("self %+v", self)
	}
	if strings.Contains(e.logs.String(), self.ProxySecret) {
		t.Fatal("proxy secret reached the error log")
	}
}

func TestSignedRequestClockSkew(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.Now = func() time.Time { return time.Now().Add(5 * time.Minute) } })
	key := e.approve(t, "laptop", laptopSpec)
	at := time.Now()
	code, body := send(t, e.httpClient(), e.request(t, key, "GET", "/v1/self", nil, at))
	if code != http.StatusUnauthorized {
		t.Fatalf("got %d %s, want 401", code, body)
	}
	msg := string(body)
	if !strings.Contains(msg, "clock skew") || !strings.Contains(msg, "request "+at.UTC().Format(time.RFC3339)) {
		t.Fatalf("body %s lacks the skew message with the request time", msg)
	}
	m := regexp.MustCompile(`server (\S+),`).FindStringSubmatch(msg)
	if m == nil {
		t.Fatalf("body %s lacks the server time", msg)
	}
	st, err := time.Parse(time.RFC3339, m[1])
	if err != nil || st.Sub(at) < 4*time.Minute {
		t.Fatalf("server time %q is not the skewed clock (%v)", m[1], err)
	}
}

func TestReplayRejected(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "laptop", laptopSpec)
	r := e.request(t, key, "GET", "/v1/self", nil, time.Now())
	again := r.Clone(context.Background())
	if code, body := send(t, e.httpClient(), r); code != http.StatusOK {
		t.Fatalf("first: %d %s", code, body)
	}
	code, body := send(t, e.httpClient(), again)
	if code != http.StatusUnauthorized || !strings.Contains(string(body), "replay") {
		t.Fatalf("second: %d %s, want 401 replay", code, body)
	}
}

func TestFromRangeEnforced(t *testing.T) {
	e := newTestEnv(t, nil)
	spec := laptopSpec
	spec.From = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	key := e.approve(t, "laptop", spec)
	if code, body := e.do(t, key, "GET", "/v1/self", nil); code != http.StatusForbidden {
		t.Fatalf("got %d %s, want 403", code, body)
	}
}

func TestAdminRoutesNotOnNetwork(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "laptop", laptopSpec)
	body := map[string]any{"value": "canary-9", "hosts": []string{"api.example.com"}, "header": "Authorization"}
	if code, out := e.do(t, nil, "PUT", "/v1/admin/secrets/x", body); code != http.StatusNotFound {
		t.Fatalf("unsigned: %d %s, want 404", code, out)
	}
	if code, out := e.do(t, key, "PUT", "/v1/admin/secrets/x", body); code != http.StatusNotFound {
		t.Fatalf("signed: %d %s, want 404", code, out)
	}
	if _, ok := e.svc.State.View().Secrets["x"]; ok {
		t.Fatal("secret stored through the network")
	}
}

func TestNetworkRoutesNotOnAdmin(t *testing.T) {
	e := newTestEnv(t, nil)
	if code, out := e.admin(t, "POST", "/v1/leases", map[string]any{}); code != http.StatusNotFound {
		t.Fatalf("got %d %s, want 404", code, out)
	}
	if code, out := e.admin(t, "GET", "/v1/self", nil); code != http.StatusNotFound {
		t.Fatalf("self: got %d %s, want 404", code, out)
	}
}

func TestUnauthConnLimit(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.MaxUnauthPerIP = 2 })
	var held []net.Conn
	for range 2 {
		c, err := net.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
		defer c.Close()
	}
	// Let the server accept both before the third arrives.
	time.Sleep(100 * time.Millisecond)
	third, err := tls.Dial("tcp", e.addr, e.tlsConfig())
	if err == nil {
		third.Close()
		t.Fatal("third unauthenticated connection completed a TLS handshake")
	}
	// A freed slot is usable again.
	held[0].Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := tls.Dial("tcp", e.addr, e.tlsConfig())
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot not released: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestNetworkTLSHandshakeErrorFiltered: a failed handshake carrying a
// peer ALPN name is logged as one fixed line, never with that text.
func TestNetworkTLSHandshakeErrorFiltered(t *testing.T) {
	e := newTestEnv(t, nil)
	const canary = "canary-alpn"
	raw, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{canary}})
	if err := c.Handshake(); err == nil {
		t.Fatal("handshake with an unsupported ALPN protocol succeeded")
	}
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(e.logs.String(), "credenza: api: TLS handshake failed") {
		if time.Now().After(deadline) {
			t.Fatalf("no filtered handshake line in %q", e.logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Contains(e.logs.String(), canary) {
		t.Fatalf("log carries the peer's ALPN text: %q", e.logs.String())
	}
}

// keepAlive sends a signed GET /v1/self on a raw TLS connection and
// returns the connection, still open.
func (e *testEnv) keepAlive(t *testing.T, key ed25519.PrivateKey) (*tls.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := tls.Dial("tcp", e.addr, e.tlsConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	r := e.request(t, key, "GET", "/v1/self", nil, time.Now())
	if err := r.Write(conn); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, r)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Close {
		t.Fatalf("self: %d close=%v", resp.StatusCode, resp.Close)
	}
	return conn, br
}

// closedSoon reports whether the server closes conn within two seconds.
func closedSoon(conn net.Conn, br *bufio.Reader) bool {
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := br.ReadByte()
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

func TestCloseClientDropsKeepAlive(t *testing.T) {
	e := newTestEnv(t, nil)
	laptop := e.approve(t, "laptop", laptopSpec)
	worker := e.approve(t, "worker-1", client.Spec{Perms: []client.Perm{client.Mint}, Mint: []string{"laptop-dev"}})
	lconn, lbr := e.keepAlive(t, laptop)
	wconn, wbr := e.keepAlive(t, worker)
	e.srv.CloseClient("laptop")
	if !closedSoon(lconn, lbr) {
		t.Fatal("laptop's keep-alive connection is still open")
	}
	wconn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := wbr.ReadByte(); err == nil || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("worker-1's connection changed: %v", err)
	}
}

func TestClientRemoveClosesConnections(t *testing.T) {
	e := newTestEnv(t, nil)
	laptop := e.approve(t, "laptop", laptopSpec)
	conn, br := e.keepAlive(t, laptop)
	if code, out := e.admin(t, "DELETE", "/v1/admin/clients/laptop", nil); code/100 != 2 {
		t.Fatalf("remove: %d %s", code, out)
	}
	if !closedSoon(conn, br) {
		t.Fatal("removed client's connection is still open")
	}
}

func TestNoValueInResponses(t *testing.T) {
	e := newTestEnv(t, nil)
	put := map[string]any{"value": "canary-9", "hosts": []string{"api.example.com"}, "header": "Authorization"}
	if code, out := e.admin(t, "PUT", "/v1/admin/secrets/new-token", put); code/100 != 2 {
		t.Fatalf("secret put: %d %s", code, out)
	}
	if got := e.svc.State.View().Secrets["new-token"].Value; got != "canary-9" {
		t.Fatalf("stored value %q", got)
	}
	code, out := e.admin(t, "GET", "/v1/admin/secrets", nil)
	if code != http.StatusOK || !strings.Contains(string(out), "new-token") {
		t.Fatalf("admin secrets: %d %s", code, out)
	}
	if bytes.Contains(out, []byte("canary-")) {
		t.Fatalf("admin secrets carry a value: %s", out)
	}
	key := e.approve(t, "worker-1", client.Spec{
		Perms: []client.Perm{client.Scopes}, ScopePrefix: "pool/", ScopeSecrets: []string{"example-token", "new-token"},
	})
	code, out = e.do(t, key, "GET", "/v1/secrets", nil)
	if code != http.StatusOK || !strings.Contains(string(out), "new-token") {
		t.Fatalf("secrets: %d %s", code, out)
	}
	if bytes.Contains(out, []byte("canary-")) {
		t.Fatalf("secrets carry a value: %s", out)
	}
}

func TestSessionTicketsDisabled(t *testing.T) {
	e := newTestEnv(t, nil)
	cfg := e.tlsConfig()
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	for i := range 2 {
		conn, err := tls.Dial("tcp", e.addr, cfg)
		if err != nil {
			t.Fatal(err)
		}
		// A request makes the client read any post-handshake ticket.
		r, _ := http.NewRequest("GET", "https://"+e.addr+"/v1/nothing", nil)
		r.Write(conn)
		resp, err := http.ReadResponse(bufio.NewReader(conn), r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		st := conn.ConnectionState()
		conn.Close()
		if st.Version != tls.VersionTLS13 {
			t.Fatalf("TLS version %x", st.Version)
		}
		if st.DidResume {
			t.Fatalf("connection %d resumed a session", i+1)
		}
		if cn := st.PeerCertificates[0].Subject.CommonName; cn != "credenza" {
			t.Fatalf("certificate CN %q", cn)
		}
	}
}

func TestCertificate(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	c, err := Certificate(key, now)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "credenza" || !leaf.NotAfter.Equal(now.AddDate(10, 0, 0)) {
		t.Fatalf("CN %q, NotAfter %v", leaf.Subject.CommonName, leaf.NotAfter)
	}
	if pub, ok := leaf.PublicKey.(ed25519.PublicKey); !ok || !pub.Equal(key.Public()) {
		t.Fatal("certificate does not carry the identity key")
	}
}

func TestEscapedQueryRoundTrip(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "worker-1", client.Spec{
		Perms: []client.Perm{client.Scopes}, ScopePrefix: "pool/", ScopeSecrets: []string{"example-token"},
	})
	code, out := e.do(t, key, "GET", "/v1/secrets?scope=pool%2Fa&x=a+b%20c", nil)
	if code != http.StatusOK {
		t.Fatalf("escaped query: %d %s", code, out)
	}
}

func TestStatusOf(t *testing.T) {
	for _, c := range []struct {
		err  error
		want int
	}{
		{fmt.Errorf("%w: x", service.ErrUsage), 400},
		{fmt.Errorf("%w: x", service.ErrForbidden), 403},
		{fmt.Errorf("%w: x", service.ErrNotFound), 404},
		{fmt.Errorf("%w: x", service.ErrConflict), 409},
		{&sign.SkewError{}, 401},
		{sign.ErrReplay, 401},
		{sign.ErrBadSignature, 401},
		{sign.ErrUnknownKey, 401},
		{fmt.Errorf("%w: x", sign.ErrMalformed), 401},
		{sign.ErrBusy, 503},
		{fmt.Errorf("x: %w", store.ErrLocked), 503},
		{errors.New("disk"), 500},
	} {
		if got := statusOf(c.err); got != c.want {
			t.Errorf("statusOf(%v) = %d, want %d", c.err, got, c.want)
		}
	}
}

func TestBusyNonceCache(t *testing.T) {
	e := newTestEnv(t, nil)
	e.srv.nonces = sign.NewNonceCache(1)
	key := e.approve(t, "laptop", laptopSpec)
	if code, out := e.do(t, key, "GET", "/v1/self", nil); code != http.StatusOK {
		t.Fatalf("first: %d %s", code, out)
	}
	code, out := e.do(t, key, "GET", "/v1/self", nil)
	if code != http.StatusServiceUnavailable || !strings.Contains(string(out), "server busy, retry") {
		t.Fatalf("second: %d %s, want 503 server busy", code, out)
	}
}

func TestRemoteIPStripsZone(t *testing.T) {
	for in, want := range map[string]string{
		"[fe80::1%en0]:443":      "fe80::1",
		"[::ffff:192.0.2.7]:443": "192.0.2.7",
		"192.0.2.8:443":          "192.0.2.8",
	} {
		got, ok := remoteIP(in)
		if !ok || got.String() != want || got.Zone() != "" {
			t.Errorf("remoteIP(%q) = %v %v, want %s", in, got, ok, want)
		}
	}
	if _, ok := remoteIP("not an address"); ok {
		t.Error("garbage address accepted")
	}
}

func TestEnrollRateLimit(t *testing.T) {
	e := newTestEnv(t, nil)
	// A re-enroll of the same key passes the service, so only the rate
	// limit can refuse it.
	key := newKey(t)
	body := map[string]string{"key": base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	for i := range 6 {
		code, out := e.do(t, nil, "POST", "/v1/enroll", body)
		want := http.StatusAccepted
		if i == 5 {
			want = http.StatusTooManyRequests
		}
		if code != want {
			t.Fatalf("enroll %d: %d %s, want %d", i+1, code, out, want)
		}
	}
}

func TestEnrollBucketRefills(t *testing.T) {
	l := newRateLimiter(5, time.Minute, 5)
	t0 := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	a := netip.MustParseAddr("192.0.2.1")
	for i := range 5 {
		if !l.allow(a, t0) {
			t.Fatalf("request %d refused", i+1)
		}
	}
	if l.allow(a, t0) {
		t.Fatal("sixth request allowed")
	}
	if !l.allow(netip.MustParseAddr("192.0.2.2"), t0) {
		t.Fatal("another address shares the bucket")
	}
	if !l.allow(a, t0.Add(12*time.Second)) {
		t.Fatal("one token not refilled after 12 s")
	}
	if l.allow(a, t0.Add(12*time.Second)) {
		t.Fatal("more than one token refilled after 12 s")
	}
}

func TestClientSlots(t *testing.T) {
	s := newClientSlots(2)
	if !s.acquire("laptop") || !s.acquire("laptop") {
		t.Fatal("slots refused under the limit")
	}
	if s.acquire("laptop") {
		t.Fatal("third concurrent request allowed")
	}
	if !s.acquire("worker-1") {
		t.Fatal("another client shares the slots")
	}
	s.release("laptop")
	if !s.acquire("laptop") {
		t.Fatal("released slot not reusable")
	}
}

func TestBodyTooLarge(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "laptop", laptopSpec)
	big := bytes.Repeat([]byte("a"), maxBody+1)
	if code, out := e.do(t, key, "POST", "/v1/leases", big); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d %s, want 413", code, out)
	}
}

func TestLeaseLifecycle(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "laptop", laptopSpec)
	code, out := e.do(t, key, "POST", "/v1/leases", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("mint: %d %s", code, out)
	}
	var minted struct {
		Lease  string `json:"lease"`
		Tokens []struct {
			Env   string `json:"env"`
			Token string `json:"token"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(out, &minted); err != nil || minted.Lease == "" || len(minted.Tokens) != 1 ||
		minted.Tokens[0].Env != "EXAMPLE_TOKEN" || minted.Tokens[0].Token == "" {
		t.Fatalf("mint body %s (%v)", out, err)
	}
	if bytes.Contains(out, []byte("canary-")) {
		t.Fatal("mint response carries a secret value")
	}
	code, out = e.do(t, key, "GET", "/v1/leases", nil)
	if code != http.StatusOK || !strings.Contains(string(out), minted.Lease) {
		t.Fatalf("leases: %d %s", code, out)
	}
	// A Self lease cannot be renewed: ErrConflict.
	if code, out = e.do(t, key, "POST", "/v1/leases/"+minted.Lease+"/renew", nil); code != http.StatusConflict {
		t.Fatalf("renew self: %d %s, want 409", code, out)
	}
	if code, out = e.do(t, key, "DELETE", "/v1/leases/"+minted.Lease, nil); code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", code, out)
	}
	if code, out = e.do(t, key, "DELETE", "/v1/leases/"+minted.Lease, nil); code != http.StatusNotFound {
		t.Fatalf("revoke again: %d %s, want 404", code, out)
	}
	if code, out = e.do(t, key, "POST", "/v1/leases", map[string]any{"scope": "nope"}); code != http.StatusForbidden {
		t.Fatalf("mint unknown scope: %d %s, want 403", code, out)
	}
	if code, out = e.do(t, key, "POST", "/v1/leases", `{"scope":`); code != http.StatusBadRequest {
		t.Fatalf("bad json: %d %s, want 400", code, out)
	}
}

func TestMintUncoveredHost(t *testing.T) {
	e := newTestEnv(t, nil)
	e.svc.CA = uncoveredCA{}
	key := e.approve(t, "laptop", laptopSpec)
	code, out := e.do(t, key, "POST", "/v1/leases", map[string]any{})
	if code != http.StatusBadRequest {
		t.Fatalf("mint with an uncovered host: %d %s, want 400", code, out)
	}
	if want := "host api.example.com is not covered by the CA; run: credenza ca add-domain api.example.com"; !strings.Contains(string(out), want) {
		t.Fatalf("mint answer %s, want the add-domain hint %q", out, want)
	}
}

func TestPermissionChecked(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "laptop", laptopSpec)
	if code, out := e.do(t, key, "GET", "/v1/snapshot", nil); code != http.StatusForbidden {
		t.Fatalf("snapshot without the permission: %d %s, want 403", code, out)
	}
	if code, out := e.do(t, nil, "GET", "/v1/leases", nil); code != http.StatusUnauthorized {
		t.Fatalf("unsigned: %d %s, want 401", code, out)
	}
}

func TestScopesAndHosts(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "worker-1", writerSpec)
	snap, _ := e.snapshot(t, key)
	code, out := e.putSnapshot(t, key, snap, map[string]any{"pool/a": exampleScopeJSON}, []any{})
	var first applyJSON
	if code != http.StatusOK || json.Unmarshal(out, &first) != nil || first.Generation != snap.Generation+1 {
		t.Fatalf("scopes: %d %s", code, out)
	}
	snap, _ = e.snapshot(t, key)
	code, out = e.putSnapshot(t, key, snap, map[string]any{"pool/a": exampleScopeJSON},
		[]any{map[string]any{"name": "pool-1", "from": []string{"192.0.2.0/24"}}})
	var created applyJSON
	if code != http.StatusOK || json.Unmarshal(out, &created) != nil || len(created.Created) != 1 || created.Created[0].ProxySecret == "" {
		t.Fatalf("hosts: %d %s", code, out)
	}
	code, out = e.do(t, key, "POST", "/v1/hosts/pool-1/rekey", map[string]any{
		"generation": created.Generation, "writer_id": snap.WriterID, "writer_epoch": snap.WriterEpoch,
	})
	var rekey struct {
		ProxySecret string `json:"proxy_secret"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &rekey) != nil || rekey.ProxySecret == "" ||
		rekey.ProxySecret == created.Created[0].ProxySecret {
		t.Fatalf("rekey: %d %s", code, out)
	}
	if strings.Contains(e.logs.String(), rekey.ProxySecret) {
		t.Fatal("proxy secret reached the error log")
	}
}

func TestAdminApproveAndScopes(t *testing.T) {
	e := newTestEnv(t, nil)
	key := newKey(t)
	if code, out := e.do(t, nil, "POST", "/v1/enroll",
		map[string]string{"key": base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}); code != http.StatusAccepted {
		t.Fatalf("enroll: %d %s", code, out)
	}
	code, out := e.admin(t, "GET", "/v1/admin/clients/pending", nil)
	if code != http.StatusOK || !strings.Contains(string(out), fpOf(key)) || !strings.Contains(string(out), "127.0.0.1") {
		t.Fatalf("pending: %d %s", code, out)
	}
	approve := map[string]any{
		"fingerprint": fpOf(key), "perms": []string{"mint", "proxy"},
		"mint": []string{"laptop-dev"}, "default_scope": "laptop-dev", "from": []string{"127.0.0.0/8"},
	}
	if code, out := e.admin(t, "POST", "/v1/admin/clients/laptop/approve", approve); code/100 != 2 {
		t.Fatalf("approve: %d %s", code, out)
	}
	if code, out := e.do(t, key, "GET", "/v1/self", nil); code != http.StatusOK {
		t.Fatalf("self after admin approve: %d %s", code, out)
	}
	code, out = e.admin(t, "GET", "/v1/admin/clients", nil)
	if code != http.StatusOK || !strings.Contains(string(out), `"laptop"`) || strings.Contains(string(out), "proxy_secret") {
		t.Fatalf("clients: %d %s", code, out)
	}
	if code, out := e.admin(t, "PUT", "/v1/admin/clients/laptop", map[string]any{"perms": []string{"mint"}, "mint": []string{"laptop-dev"}}); code/100 != 2 {
		t.Fatalf("client set: %d %s", code, out)
	}
	if code, out := e.admin(t, "POST", "/v1/admin/clients/laptop/rekey", map[string]any{"fingerprint": "AAAA-BBBB-CCCC-DDDD"}); code != http.StatusNotFound {
		t.Fatalf("rekey with no pending key: %d %s, want 404", code, out)
	}

	scope := `{"grants":[{"env":"EXAMPLE_TOKEN","secret":"example-token","ttl":"1h","allow":[{"host":"api.example.com","methods":["GET"],"paths":["/"]}]}]}`
	if code, out := e.admin(t, "PUT", "/v1/admin/scopes/pool/a", scope); code/100 != 2 {
		t.Fatalf("scope put: %d %s", code, out)
	}
	if code, out := e.admin(t, "PUT", "/v1/admin/scopes/pool/b", `{"grants":[],"extra":1}`); code != http.StatusBadRequest {
		t.Fatalf("scope with unknown member: %d %s, want 400", code, out)
	}
	code, out = e.admin(t, "GET", "/v1/admin/scopes", nil)
	if code != http.StatusOK || !strings.Contains(string(out), `"pool/a"`) {
		t.Fatalf("scopes: %d %s", code, out)
	}
	if code, out := e.admin(t, "DELETE", "/v1/admin/scopes/pool/a", nil); code/100 != 2 {
		t.Fatalf("scope rm: %d %s", code, out)
	}
	if code, out := e.admin(t, "DELETE", "/v1/admin/secrets/other-token", nil); code/100 != 2 {
		t.Fatalf("secret rm: %d %s", code, out)
	}
	if code, out := e.admin(t, "POST", "/v1/admin/ca/domains", map[string]string{"domain": "example.com"}); code/100 != 2 {
		t.Fatalf("ca domain: %d %s", code, out)
	}
	code, out = e.admin(t, "GET", "/v1/admin/ca", nil)
	if code != http.StatusOK || string(out) != "EXAMPLE-CA-PEM\n" {
		t.Fatalf("ca: %d %q", code, out)
	}
	if code, out := e.do(t, key, "GET", "/v1/ca", nil); code != http.StatusOK || string(out) != "EXAMPLE-CA-PEM\nEXAMPLE-PROXY-CA-PEM\n" {
		t.Fatalf("network ca: %d %q", code, out)
	}
}

// TestCAEndpointHasBothCAs: GET /v1/ca answers two PEM certificates,
// the credenza CA first, then the proxy CA; the admin CA is the credenza
// CA alone.
func TestCAEndpointHasBothCAs(t *testing.T) {
	certPEM, keyPEM, err := ca.New(ca.DefaultName, []string{"example.com"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	root, err := ca.Load(certPEM, keyPEM, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	proxyPEM, _, err := ca.NewProxy([]string{"localhost"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEnv(t, func(cfg *Config) {
		cfg.Service.CA = ca.NewLive(root)
		cfg.ProxyCA = proxyPEM
	})
	key := e.approve(t, "laptop", laptopSpec)
	code, out := e.do(t, key, "GET", "/v1/ca", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/ca: %d %s", code, out)
	}
	var names []string
	rest := out
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if b.Type != "CERTIFICATE" || err != nil {
			t.Fatalf("block %s: %v", b.Type, err)
		}
		names = append(names, cert.Subject.CommonName)
	}
	if !slices.Equal(names, []string{ca.DefaultName, ca.ProxyName}) || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("GET /v1/ca holds %q and %d trailing bytes, want the credenza CA then the proxy CA", names, len(rest))
	}
	if code, out := e.admin(t, "GET", "/v1/admin/ca", nil); code != http.StatusOK || !bytes.Equal(out, certPEM) {
		t.Fatalf("admin CA: %d %q", code, out)
	}
}

func TestAdminAddDomainRefusals(t *testing.T) {
	e := newTestEnv(t, func(cfg *Config) {
		certPEM, keyPEM, err := ca.New(ca.DefaultName, nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		root, err := ca.Load(certPEM, keyPEM, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Service.CA = ca.NewLive(root)
	})
	for _, tt := range []struct {
		domain string
		status int
	}{
		{"*.example.org", http.StatusBadRequest},
		{"example.org", http.StatusConflict},
	} {
		code, out := e.admin(t, "POST", "/v1/admin/ca/domains", map[string]string{"domain": tt.domain})
		if code != tt.status {
			t.Errorf("add %q: %d %s, want %d", tt.domain, code, out, tt.status)
		}
	}
}

func TestPendingKeysDoNotFillSharedNonces(t *testing.T) {
	e := newTestEnv(t, nil)
	e.srv.nonces = sign.NewNonceCache(2)
	laptop := e.approve(t, "laptop", laptopSpec)
	pending := newKey(t)
	if _, err := e.svc.Enroll(pending.Public().(ed25519.PublicKey), netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	c := e.httpClient()
	for i := range 5 {
		if code, out := send(t, c, e.request(t, pending, "GET", "/v1/self", nil, time.Now())); code != http.StatusForbidden {
			t.Fatalf("pending %d: %d %s", i+1, code, out)
		}
	}
	for i := range 2 {
		if code, out := send(t, c, e.request(t, laptop, "GET", "/v1/self", nil, time.Now())); code != http.StatusOK {
			t.Fatalf("approved %d after pending traffic: %d %s", i+1, code, out)
		}
	}
}

func TestOneKeyQuotaLeavesOthers(t *testing.T) {
	e := newTestEnv(t, nil)
	laptop := e.approve(t, "laptop", laptopSpec)
	worker := e.approve(t, "worker-1", laptopSpec)
	c := e.httpClient()
	for i := range sign.PerKeyQuota {
		if code, out := send(t, c, e.request(t, laptop, "GET", "/v1/self", nil, time.Now())); code != http.StatusOK {
			t.Fatalf("laptop %d: %d %s", i+1, code, out)
		}
	}
	code, out := send(t, c, e.request(t, laptop, "GET", "/v1/self", nil, time.Now()))
	if code != http.StatusServiceUnavailable {
		t.Fatalf("laptop over its quota: %d %s, want 503", code, out)
	}
	if code, out := send(t, c, e.request(t, worker, "GET", "/v1/self", nil, time.Now())); code != http.StatusOK {
		t.Fatalf("worker-1 while laptop is at its quota: %d %s", code, out)
	}
}

func TestDeclarativeBodiesRequired(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "worker-1", client.Spec{
		Perms:       []client.Perm{client.Scopes, client.Hosts},
		ScopePrefix: "pool/", ScopeSecrets: []string{"example-token"}, HostPrefix: "pool-",
	})
	snap, _ := e.snapshot(t, key)
	pre := fmt.Sprintf(`"generation":%d,"writer_id":%q,"writer_epoch":%d,"plan_hash":%q`, snap.Generation, snap.WriterID, snap.WriterEpoch, examplePlan)
	for _, c := range []struct {
		body any
		want int
	}{
		{nil, 400},
		{`{}`, 400},
		{`{` + pre + `,"hosts":[]}`, 400},
		{`{` + pre + `,"scopes":null,"hosts":[]}`, 400},
		{`{` + pre + `,"scopes":{}}`, 400},
		{`{` + pre + `,"scopes":{},"hosts":null}`, 400},
		{`{` + pre + `,"scopes":{},"hosts":[]}`, 200},
	} {
		if code, out := e.do(t, key, "PUT", "/v1/snapshot", c.body); code != c.want {
			t.Errorf("PUT /v1/snapshot %v: %d %s, want %d", c.body, code, out, c.want)
		}
	}
	e.approve(t, "laptop", laptopSpec)
	pending := newKey(t)
	if _, err := e.svc.Enroll(pending.Public().(ed25519.PublicKey), netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	if code, out := e.admin(t, "PUT", "/v1/admin/clients/laptop", nil); code != http.StatusBadRequest {
		t.Errorf("client set without body: %d %s, want 400", code, out)
	}
	if code, out := e.admin(t, "POST", "/v1/admin/clients/worker-2/approve", nil); code != http.StatusBadRequest {
		t.Errorf("approve without body: %d %s, want 400", code, out)
	}
	if got := e.svc.State.View().Clients["laptop"].Perms; len(got) != 2 {
		t.Errorf("laptop perms changed to %v", got)
	}
}

func TestPendingRequestNotReplayableAfterApproval(t *testing.T) {
	e := newTestEnv(t, nil)
	key := newKey(t)
	if _, err := e.svc.Enroll(key.Public().(ed25519.PublicKey), netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	r := e.request(t, key, "GET", "/v1/self", nil, time.Now())
	again := r.Clone(context.Background())
	if code, out := send(t, e.httpClient(), r); code != http.StatusForbidden {
		t.Fatalf("pending: %d %s", code, out)
	}
	if err := e.svc.ClientApprove(service.OwnerPrincipal, "laptop", fpOf(key), laptopSpec); err != nil {
		t.Fatal(err)
	}
	code, out := send(t, e.httpClient(), again)
	if code != http.StatusUnauthorized || !strings.Contains(string(out), "replay") {
		t.Fatalf("replay after approval: %d %s, want 401 replay", code, out)
	}
}

func TestLimitKeyGroupsIPv6By64(t *testing.T) {
	a := limitKey(netip.MustParseAddr("2001:db8:1:2::1"))
	b := limitKey(netip.MustParseAddr("2001:db8:1:2:ffff::9"))
	c := limitKey(netip.MustParseAddr("2001:db8:1:3::1"))
	if a != b || a == c {
		t.Fatalf("keys %v %v %v: want one per /64", a, b, c)
	}
	if v4 := limitKey(netip.MustParseAddr("192.0.2.1")); v4 == limitKey(netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("IPv4 addresses share a key")
	}
}

func TestRateLimiterEvictsWhenFull(t *testing.T) {
	l := newRateLimiter(5, time.Minute, 5)
	t0 := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	for i := range maxBuckets {
		a := netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)})
		for range 5 {
			l.allow(a, t0)
		}
	}
	if !l.allow(netip.MustParseAddr("192.0.2.1"), t0) {
		t.Fatal("a new address is refused when the buckets are full")
	}
}

func TestUnauthConnLifetime(t *testing.T) {
	old := unauthLifetime
	unauthLifetime = 300 * time.Millisecond
	t.Cleanup(func() { unauthLifetime = old })
	e := newTestEnv(t, nil)
	conn, err := tls.Dial("tcp", e.addr, e.tlsConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Unsigned keep-alive requests do not keep the slot past the lifetime.
	br := bufio.NewReader(conn)
	closed := false
	for range 20 {
		r, _ := http.NewRequest("GET", "https://"+e.addr+"/v1/nothing", nil)
		if err := r.Write(conn); err != nil {
			closed = true
			break
		}
		resp, err := http.ReadResponse(br, r)
		if err != nil {
			closed = true
			break
		}
		resp.Body.Close()
		if resp.Close {
			closed = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !closed {
		t.Fatal("unauthenticated connection outlived its lifetime")
	}
	// An idle unauthenticated connection is closed too.
	idle, err := tls.Dial("tcp", e.addr, e.tlsConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	if !closedSoon(idle, bufio.NewReader(idle)) {
		t.Fatal("idle unauthenticated connection still open")
	}
	// An authenticated connection is not.
	laptop := e.approve(t, "laptop", laptopSpec)
	lconn, lbr := e.keepAlive(t, laptop)
	time.Sleep(500 * time.Millisecond)
	lconn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := lbr.ReadByte(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("authenticated connection closed: %v", err)
	}
}

func TestConnsPerClientCapped(t *testing.T) {
	e := newTestEnv(t, nil)
	laptop := e.approve(t, "laptop", laptopSpec)
	for range MaxConnsPerClient {
		e.keepAlive(t, laptop)
	}
	conn, err := tls.Dial("tcp", e.addr, e.tlsConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := e.request(t, laptop, "GET", "/v1/self", nil, time.Now())
	r.Write(conn)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, r)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || !resp.Close {
		t.Fatalf("connection %d: %d close=%v, want 429 and close", MaxConnsPerClient+1, resp.StatusCode, resp.Close)
	}
	if !closedSoon(conn, br) {
		t.Fatal("connection over the cap still open")
	}
	// Another client is not affected.
	worker := e.approve(t, "worker-1", laptopSpec)
	e.keepAlive(t, worker)
}

func TestRemovalRacingRequestClosesConnection(t *testing.T) {
	e := newTestEnv(t, nil)
	laptop := e.approve(t, "laptop", laptopSpec)
	var once sync.Once
	// ClientRemove closes the connection before it writes its audit line,
	// so the test sees the close while the handler may still be writing.
	// The test waits for removed before its cleanups close the audit log.
	removed := make(chan struct{})
	testHookMarked = func() {
		once.Do(func() {
			defer close(removed)
			if err := e.svc.ClientRemove(service.OwnerPrincipal, "laptop"); err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(func() { testHookMarked = nil })
	conn, err := tls.Dial("tcp", e.addr, e.tlsConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := e.request(t, laptop, "GET", "/v1/self", nil, time.Now())
	r.Write(conn)
	br := bufio.NewReader(conn)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if resp, err := http.ReadResponse(br, r); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("removed client served")
		}
	}
	if !closedSoon(conn, br) {
		t.Fatal("connection of the removed client still open")
	}
	select {
	case <-removed:
	case <-time.After(10 * time.Second):
		t.Fatal("ClientRemove did not return")
	}
}

func TestInvalidSignatureText(t *testing.T) {
	e := newTestEnv(t, nil)
	laptop := e.approve(t, "laptop", laptopSpec)
	unknown := e.request(t, newKey(t), "GET", "/v1/self", nil, time.Now())
	tampered := e.request(t, laptop, "PUT", "/v1/snapshot", `{"scopes":{}}`, time.Now())
	tampered.Body = io.NopCloser(strings.NewReader(`{"scopes":{"x":{}}}`))
	tampered.ContentLength = int64(len(`{"scopes":{"x":{}}}`))
	var texts []string
	for _, r := range []*http.Request{unknown, tampered} {
		code, out := send(t, e.httpClient(), r)
		if code != http.StatusUnauthorized {
			t.Fatalf("%d %s, want 401", code, out)
		}
		texts = append(texts, string(out))
	}
	if texts[0] != texts[1] || !strings.Contains(texts[0], "invalid signature") {
		t.Fatalf("texts %q, want one text with invalid signature", texts)
	}
}

func TestPendingPollAcrossLifetime(t *testing.T) {
	old := unauthLifetime
	unauthLifetime = 200 * time.Millisecond
	t.Cleanup(func() { unauthLifetime = old })
	e := newTestEnv(t, nil)
	pending := newKey(t)
	if _, err := e.svc.Enroll(pending.Public().(ed25519.PublicKey), netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	c := e.httpClient()
	for i := range 10 {
		if code, out := send(t, c, e.request(t, pending, "GET", "/v1/self", nil, time.Now())); code != http.StatusForbidden {
			t.Fatalf("poll %d: %d %s", i+1, code, out)
		}
		time.Sleep(60 * time.Millisecond)
	}
}

func TestUnauthLifetimeIs10s(t *testing.T) {
	if unauthLifetime != 10*time.Second {
		t.Fatalf("unauthLifetime %v, want 10s", unauthLifetime)
	}
}

// putCodex loads the renewable secret codex and the scope codex-dev
// through the admin socket.
func (e *testEnv) putCodex(t *testing.T) {
	t.Helper()
	put := map[string]any{
		"type": "refresh", "refresh_token": "EXAMPLE-REFRESH-1", "profile": "chatgpt-codex",
		"meta": map[string]string{"account_id": "acct-example"}, "hosts": []string{"chatgpt.com"}, "header": "Authorization",
	}
	if code, out := e.admin(t, "PUT", "/v1/admin/secrets/codex", put); code != http.StatusNoContent {
		t.Fatalf("secret put: %d %s", code, out)
	}
	scope := `{"grants":[{"env":"CODEX_TOKEN","secret":"codex","ttl":"1h","allow":[{"host":"chatgpt.com","methods":["GET","POST"],"paths":["/"]}]},` +
		`{"env":"EXAMPLE_TOKEN","secret":"example-token","ttl":"1h","allow":[{"host":"api.example.com","methods":["GET"],"paths":["/"]}]}]}`
	if code, out := e.admin(t, "PUT", "/v1/admin/scopes/codex-dev", scope); code != http.StatusNoContent {
		t.Fatalf("scope put: %d %s", code, out)
	}
}

var codexSpec = client.Spec{
	Perms: []client.Perm{client.Mint, client.Proxy}, Mint: []string{"codex-dev"}, DefaultScope: "codex-dev",
}

func TestMintResponseTypeAndMeta(t *testing.T) {
	e := newTestEnv(t, nil)
	e.putCodex(t)
	key := e.approve(t, "laptop", codexSpec)
	code, out := e.do(t, key, "POST", "/v1/leases", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("mint: %d %s", code, out)
	}
	var minted struct {
		Tokens []map[string]json.RawMessage `json:"tokens"`
	}
	if err := json.Unmarshal(out, &minted); err != nil || len(minted.Tokens) != 2 {
		t.Fatalf("mint body %s (%v)", out, err)
	}
	byEnv := map[string]map[string]json.RawMessage{}
	for _, tok := range minted.Tokens {
		var env string
		json.Unmarshal(tok["env"], &env)
		byEnv[env] = tok
	}
	codex := byEnv["CODEX_TOKEN"]
	if string(codex["type"]) != `"refresh"` || string(codex["profile"]) != `"chatgpt-codex"` ||
		string(codex["meta"]) != `{"account_id":"acct-example"}` {
		t.Fatalf("CODEX_TOKEN = %s", out)
	}
	static := byEnv["EXAMPLE_TOKEN"]
	if string(static["type"]) != `"static"` {
		t.Fatalf("EXAMPLE_TOKEN = %s", out)
	}
	if _, ok := static["profile"]; ok {
		t.Fatalf("static token carries a profile: %s", out)
	}
	if _, ok := static["meta"]; ok {
		t.Fatalf("static token carries meta: %s", out)
	}
}

// fakeRefresher answers Status from a fixed map and ignores Forget.
type fakeRefresher map[string]refresh.Status

func (fakeRefresher) Forget(string) {}
func (f fakeRefresher) Status(name string) (refresh.Status, bool) {
	st, ok := f[name]
	return st, ok
}

func TestNoRefreshTokenInResponses(t *testing.T) {
	e := newTestEnv(t, nil)
	e.svc.Refresh = fakeRefresher{"codex": {State: "ok", Expires: time.Now().Add(time.Hour), LastRefresh: time.Now()}}
	e.putCodex(t)
	laptop := e.approve(t, "laptop", codexSpec)
	worker := e.approve(t, "worker-1", client.Spec{
		Perms: []client.Perm{client.Scopes}, ScopePrefix: "pool/", ScopeSecrets: []string{"codex"},
	})
	var bodies [][]byte
	check := func(what string, code int, out []byte) {
		t.Helper()
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", what, code, out)
		}
		bodies = append(bodies, out)
		if bytes.Contains(out, []byte("EXAMPLE-REFRESH-1")) {
			t.Errorf("%s carries the refresh token: %s", what, out)
		}
	}
	code, out := e.do(t, worker, "GET", "/v1/secrets", nil)
	check("GET /v1/secrets", code, out)
	if !strings.Contains(string(out), `"type":"refresh"`) || !strings.Contains(string(out), `"account_id":"acct-example"`) {
		t.Fatalf("GET /v1/secrets lacks type or meta: %s", out)
	}
	code, out = e.admin(t, "GET", "/v1/admin/secrets", nil)
	check("GET /v1/admin/secrets", code, out)
	if !strings.Contains(string(out), `"profile":"chatgpt-codex"`) || !strings.Contains(string(out), `"type":"static"`) {
		t.Fatalf("GET /v1/admin/secrets lacks type or profile: %s", out)
	}
	code, out = e.admin(t, "GET", "/v1/admin/secrets/status", nil)
	check("GET /v1/admin/secrets/status", code, out)
	var status []map[string]any
	if err := json.Unmarshal(out, &status); err != nil || len(status) != 1 || status[0]["name"] != "codex" ||
		status[0]["state"] != "ok" || status[0]["profile"] != "chatgpt-codex" || status[0]["expires"] == nil {
		t.Fatalf("status body %s (%v)", out, err)
	}
	code, out = e.admin(t, "GET", "/v1/admin/profiles", nil)
	check("GET /v1/admin/profiles", code, out)
	code, out = e.do(t, laptop, "POST", "/v1/leases", map[string]any{})
	check("POST /v1/leases", code, out)
	if len(bodies) != 5 {
		t.Fatalf("checked %d bodies", len(bodies))
	}
}

func TestAdminProfileRoutes(t *testing.T) {
	e := newTestEnv(t, nil)
	pr := map[string]any{
		"token_url": "https://auth.example.com/oauth/token", "client_id": "example-client",
		"encoding": "form", "scheme": "Bearer", "lifetime": []string{"expires_in"},
		"extra": map[string]any{"client_secret": "EXAMPLE-NOT-A-SECRET"},
	}
	if code, out := e.admin(t, "PUT", "/v1/admin/profiles/example-profile", map[string]any{"profile": pr}); code != http.StatusNoContent {
		t.Fatalf("profile put: %d %s", code, out)
	}
	if code, out := e.admin(t, "PUT", "/v1/admin/profiles/example-profile", map[string]any{"profile": pr}); code != http.StatusConflict {
		t.Fatalf("profile put without replace: %d %s, want 409", code, out)
	}
	if code, out := e.admin(t, "PUT", "/v1/admin/profiles/example-profile", map[string]any{"profile": pr, "replace": true}); code != http.StatusNoContent {
		t.Fatalf("profile replace: %d %s", code, out)
	}
	if code, out := e.admin(t, "PUT", "/v1/admin/profiles/chatgpt-codex", map[string]any{"profile": pr, "replace": true}); code != http.StatusConflict {
		t.Fatalf("profile put of a built-in name: %d %s, want 409", code, out)
	}
	bad := map[string]any{"profile": map[string]any{"token_url": "https://auth.example.com/oauth/token", "unknown": 1}}
	if code, out := e.admin(t, "PUT", "/v1/admin/profiles/other-profile", bad); code != http.StatusBadRequest {
		t.Fatalf("profile with an unknown member: %d %s, want 400", code, out)
	}
	for _, body := range []string{`{"replace":true}`, `{"profile":null,"replace":true}`} {
		code, out := e.admin(t, "PUT", "/v1/admin/profiles/other-profile", body)
		if code != http.StatusBadRequest || !strings.Contains(string(out), `needs a \"profile\" object`) {
			t.Fatalf("put %s: %d %s, want 400 asking for a profile object", body, code, out)
		}
	}
	code, out := e.admin(t, "GET", "/v1/admin/profiles", nil)
	var list []struct {
		Name    string         `json:"name"`
		Builtin bool           `json:"builtin"`
		Profile policy.Profile `json:"profile"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &list) != nil || len(list) != 2 ||
		list[0].Name != "chatgpt-codex" || !list[0].Builtin || list[1].Name != "example-profile" || list[1].Builtin ||
		list[1].Profile.ClientID != "example-client" {
		t.Fatalf("profiles: %d %s", code, out)
	}
	if got := list[1].Profile.Extra["client_secret"]; got != "<redacted>" {
		t.Fatalf("profile extra value %q, want <redacted>", got)
	}
	if bytes.Contains(out, []byte("EXAMPLE-NOT-A-SECRET")) {
		t.Fatalf("profiles answer carries the extra value: %s", out)
	}
	if code, out := e.admin(t, "DELETE", "/v1/admin/profiles/example-profile", nil); code != http.StatusNoContent {
		t.Fatalf("profile rm: %d %s", code, out)
	}
	if code, out := e.admin(t, "DELETE", "/v1/admin/profiles/example-profile", nil); code != http.StatusNotFound {
		t.Fatalf("profile rm again: %d %s, want 404", code, out)
	}
}

func TestProfileRoutesNotOnNetwork(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "laptop", laptopSpec)
	if code, out := e.do(t, key, "PUT", "/v1/admin/profiles/x", map[string]any{"profile": map[string]any{}}); code != http.StatusNotFound {
		t.Fatalf("profile put over TLS: %d %s, want 404", code, out)
	}
	if code, out := e.do(t, key, "GET", "/v1/admin/secrets/status", nil); code != http.StatusNotFound {
		t.Fatalf("secret status over TLS: %d %s, want 404", code, out)
	}
	if code, out := e.do(t, key, "GET", "/v1/admin/profiles", nil); code != http.StatusNotFound {
		t.Fatalf("profile list over TLS: %d %s, want 404", code, out)
	}
	if code, out := e.do(t, key, "DELETE", "/v1/admin/profiles/x", nil); code != http.StatusNotFound {
		t.Fatalf("profile rm over TLS: %d %s, want 404", code, out)
	}
}

// TestAdminServerKey: the admin socket answers the server's own
// fingerprint, which client approve and rekey show the owner; the
// network API has no such route.
func TestAdminServerKey(t *testing.T) {
	e := newTestEnv(t, nil)
	code, out := e.admin(t, "GET", "/v1/admin/server", nil)
	if code != http.StatusOK {
		t.Fatalf("admin: %d %s", code, out)
	}
	var got struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if want := sign.Fingerprint(e.serverPub); got.Key != want {
		t.Fatalf("key %q, want %q", got.Key, want)
	}
	if code, out := e.do(t, nil, "GET", "/v1/admin/server", nil); code != http.StatusNotFound {
		t.Fatalf("network: %d %s, want 404", code, out)
	}
}

// selfMembers decodes GET /v1/self into its members, as sent.
func selfMembers(t *testing.T, e *testEnv, key ed25519.PrivateKey) map[string]json.RawMessage {
	t.Helper()
	code, body := e.do(t, key, "GET", "/v1/self", nil)
	if code != http.StatusOK {
		t.Fatalf("self: %d %s", code, body)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

var backendSpec = client.Spec{
	Perms: []client.Perm{client.Mint, client.Scopes, client.Hosts}, Mint: []string{"laptop-dev"}, DefaultScope: "laptop-dev",
	ScopePrefix: "pool/", ScopeSecrets: []string{"example-token"}, HostPrefix: "pool-",
	From: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("127.0.0.0/8")}, MaxConns: 8,
}

func TestSelfProxySecretOnlyForProxyClient(t *testing.T) {
	e := newTestEnv(t, nil)
	backend := e.approve(t, "backend", backendSpec)
	m := selfMembers(t, e, backend)
	if _, ok := m["proxy_secret"]; ok {
		t.Fatalf("a client without the proxy permission is sent a proxy secret: %v", m)
	}
	proxyClient := e.approve(t, "laptop", laptopSpec)
	m = selfMembers(t, e, proxyClient)
	var secret string
	if err := json.Unmarshal(m["proxy_secret"], &secret); err != nil || secret == "" {
		t.Fatalf("a proxy client gets no proxy secret: %v", m)
	}
	// A client that has the permission taken away stops being sent it.
	// Its prefixes differ from backend's: two clients may not overlap.
	without := backendSpec
	without.ScopePrefix, without.HostPrefix = "team/", "team-"
	both := without
	both.Perms = append(slices.Clone(both.Perms), client.Proxy)
	key := e.approve(t, "both", both)
	if _, ok := selfMembers(t, e, key)["proxy_secret"]; !ok {
		t.Fatal("a client with mint, scopes, hosts and proxy gets no proxy secret")
	}
	if err := e.svc.ClientSet(service.OwnerPrincipal, "both", without); err != nil {
		t.Fatal(err)
	}
	if _, ok := selfMembers(t, e, key)["proxy_secret"]; ok {
		t.Fatal("a client that lost the proxy permission is still sent its proxy secret")
	}
	if strings.Contains(e.logs.String(), secret) {
		t.Fatal("proxy secret reached the error log")
	}
}

func TestSelfMetadataHasNoSecretValues(t *testing.T) {
	e := newTestEnv(t, func(cfg *Config) { cfg.ProxyName = "proxy.example.test" })
	key := e.approve(t, "backend", backendSpec)
	m := selfMembers(t, e, key)
	allowed := []string{
		"name", "perms", "default_scope", "proxy_port", "proxy_name", "unlock_hint",
		"scope_prefix", "scope_secrets", "host_prefix", "mint", "from", "direct", "max_conns", "max_session",
	}
	for k := range m {
		if !slices.Contains(allowed, k) {
			t.Fatalf("self sends the member %q, which is not in the public projection %v", k, allowed)
		}
	}
	str := func(k string) (s string) { json.Unmarshal(m[k], &s); return }
	var secrets, from, mint, perms []string
	json.Unmarshal(m["scope_secrets"], &secrets)
	json.Unmarshal(m["from"], &from)
	json.Unmarshal(m["mint"], &mint)
	json.Unmarshal(m["perms"], &perms)
	if str("scope_prefix") != "pool/" || str("host_prefix") != "pool-" || str("proxy_name") != "proxy.example.test" ||
		!slices.Equal(secrets, []string{"example-token"}) || !slices.Equal(mint, []string{"laptop-dev"}) ||
		!slices.Equal(from, []string{"192.0.2.0/24", "127.0.0.0/8"}) || !slices.Equal(perms, []string{"mint", "scopes", "hosts"}) ||
		string(m["max_conns"]) != "8" || string(m["direct"]) != "false" {
		t.Fatalf("self = %v", m)
	}
	// Names of secrets are public; their values and the client's keys
	// never are.
	code, raw := e.do(t, key, "GET", "/v1/self", nil)
	if code != http.StatusOK {
		t.Fatal(code)
	}
	for _, leak := range []string{"canary-1", "canary-2", "proxy_secret"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("self %s carries %q", raw, leak)
		}
	}
}

// max_session is the renew limit in force, in whole seconds: the default
// when the server sets none, never rounded up, and not the lifetime of a
// lease for its own client.
func TestSelfPublishesMaxSession(t *testing.T) {
	for _, tc := range []struct {
		name         string
		session, own time.Duration
		want         string
	}{
		{"default", 0, 0, "86400"},
		{"configured", 90 * time.Minute, 0, "5400"},
		{"fraction of a second", time.Minute + 1500*time.Millisecond, 0, "61"},
		{"longer self leases", time.Hour, 100 * time.Hour, "3600"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t, nil)
			e.svc.MaxSession, e.svc.MaxSelf = tc.session, tc.own
			key := e.approve(t, "backend", backendSpec)
			if got := string(selfMembers(t, e, key)["max_session"]); got != tc.want {
				t.Fatalf("max_session = %q, want %s", got, tc.want)
			}
		})
	}
}

func TestSelfProxyNameIsOptionalAndSeparateFromListenerPort(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "laptop", laptopSpec)
	if _, ok := selfMembers(t, e, key)["proxy_name"]; ok {
		t.Fatal("self sends a proxy name when the server has none")
	}
}

// putExampleRefresh stores the profile example-profile, with an agent
// refresh mode when agentRefresh is set and a confidential extra member,
// the renewable secret example-refresh on it and the static secret
// example-deny with deny paths, and approves worker-1 with the scopes
// permission over them.
func (e *testEnv) putExampleRefresh(t *testing.T, agentRefresh string) ed25519.PrivateKey {
	t.Helper()
	pr := map[string]any{
		"token_url": "https://auth.example.com/oauth/token", "client_id": "example-client",
		"encoding": "form", "scheme": "Bearer", "lifetime": []string{"expires_in"}, "meta": []string{"account_id"},
		"extra": map[string]any{"client_secret": "EXAMPLE-NOT-A-SECRET-EXTRA"},
	}
	if agentRefresh != "" {
		pr["agent_refresh"], pr["agent_refresh_path"] = agentRefresh, "/oauth/token"
	}
	if code, out := e.admin(t, "PUT", "/v1/admin/profiles/example-profile", map[string]any{"profile": pr}); code != http.StatusNoContent {
		t.Fatalf("profile put: %d %s", code, out)
	}
	put := map[string]any{
		"type": "refresh", "refresh_token": "EXAMPLE-NOT-A-SECRET-REFRESH", "profile": "example-profile",
		"meta": map[string]string{"account_id": "public-id"}, "hosts": []string{"api.example.com"},
		"header": "Authorization", "deny_paths": []string{"/admin/"},
	}
	if code, out := e.admin(t, "PUT", "/v1/admin/secrets/example-refresh", put); code != http.StatusNoContent {
		t.Fatalf("secret put: %d %s", code, out)
	}
	put = map[string]any{
		"value": "EXAMPLE-NOT-A-SECRET-VALUE", "hosts": []string{"api.example.com"}, "header": "X-Api-Key",
		"deny_paths": []string{"/admin/", "/billing"},
	}
	if code, out := e.admin(t, "PUT", "/v1/admin/secrets/example-deny", put); code != http.StatusNoContent {
		t.Fatalf("secret put: %d %s", code, out)
	}
	return e.approve(t, "worker-1", client.Spec{
		Perms: []client.Perm{client.Scopes}, ScopePrefix: "pool/", ScopeSecrets: []string{"example-deny", "example-refresh"},
	})
}

// secretMembers asks GET /v1/secrets and returns the members of each
// secret, by name.
func secretMembers(t *testing.T, e *testEnv, key ed25519.PrivateKey) map[string]map[string]json.RawMessage {
	t.Helper()
	code, out := e.do(t, key, "GET", "/v1/secrets", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/secrets: %d %s", code, out)
	}
	var list []map[string]json.RawMessage
	if err := json.Unmarshal(out, &list); err != nil {
		t.Fatalf("GET /v1/secrets %s: %v", out, err)
	}
	byName := map[string]map[string]json.RawMessage{}
	for _, m := range list {
		var name string
		json.Unmarshal(m["name"], &name)
		byName[name] = m
	}
	return byName
}

func TestSecretMetadataIncludesDenyPaths(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.putExampleRefresh(t, "")
	got := secretMembers(t, e, key)
	if string(got["example-deny"]["deny_paths"]) != `["/admin/","/billing"]` ||
		string(got["example-refresh"]["deny_paths"]) != `["/admin/"]` {
		t.Fatalf("deny_paths: %s / %s", got["example-deny"]["deny_paths"], got["example-refresh"]["deny_paths"])
	}
}

func TestSecretMetadataIncludesPublicProfileRouting(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.putExampleRefresh(t, "stub")
	got := secretMembers(t, e, key)["example-refresh"]
	want := `{"agent_refresh":"stub","token_url":"https://auth.example.com/oauth/token","agent_refresh_path":"/oauth/token"}`
	if string(got["routing"]) != want || string(got["type"]) != `"refresh"` || string(got["profile"]) != `"example-profile"` ||
		string(got["meta"]) != `{"account_id":"public-id"}` {
		t.Fatalf("example-refresh = %v", got)
	}
}

func TestSecretMetadataNeverContainsSecretMaterial(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.putExampleRefresh(t, "stub")
	allowed := []string{"name", "hosts", "header", "deny_paths", "type", "profile", "meta", "routing"}
	code, out := e.do(t, key, "GET", "/v1/secrets", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/secrets: %d %s", code, out)
	}
	_, admin := e.admin(t, "GET", "/v1/admin/secrets", nil)
	for _, body := range [][]byte{out, admin} {
		var list []map[string]json.RawMessage
		if err := json.Unmarshal(body, &list); err != nil {
			t.Fatal(err)
		}
		for _, m := range list {
			for k := range m {
				if !slices.Contains(allowed, k) {
					t.Errorf("secret metadata has the member %q: %s", k, body)
				}
			}
		}
		for _, leak := range []string{"EXAMPLE-NOT-A-SECRET", "canary-", "client_secret", "example-client", "refresh_token", "extra"} {
			if bytes.Contains(body, []byte(leak)) {
				t.Errorf("secret metadata carries %q: %s", leak, body)
			}
		}
	}
}

func TestSecretMetadataStaticOmitsRouting(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.putExampleRefresh(t, "stub")
	got := secretMembers(t, e, key)["example-deny"]
	for _, k := range []string{"routing", "profile", "meta"} {
		if _, ok := got[k]; ok {
			t.Fatalf("static secret has %q: %v", k, got)
		}
	}
	if string(got["type"]) != `"static"` {
		t.Fatalf("static secret type %s", got["type"])
	}
}

func TestSecretMetadataRefreshWithoutAgentRefreshOmitsRouting(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.putExampleRefresh(t, "")
	got := secretMembers(t, e, key)["example-refresh"]
	if _, ok := got["routing"]; ok || string(got["type"]) != `"refresh"` {
		t.Fatalf("refresh secret without agent refresh = %v", got)
	}
}

// caEnv is a test env whose interception and proxy CAs are real; edit
// may change the proxy CA PEM and the proxy name after they are set.
func caEnv(t *testing.T, edit func(cfg *Config)) (*testEnv, []byte, []byte) {
	t.Helper()
	certPEM, keyPEM, err := ca.New(ca.DefaultName, []string{"example.com"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	root, err := ca.Load(certPEM, keyPEM, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	proxyPEM, _, err := ca.NewProxy([]string{"proxy.example.test"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEnv(t, func(cfg *Config) {
		cfg.Service.CA = ca.NewLive(root)
		cfg.ProxyCA = proxyPEM
		cfg.ProxyName = "proxy.example.test"
		if edit != nil {
			edit(cfg)
		}
	})
	return e, certPEM, proxyPEM
}

func TestCAMetadataLabeledAndGenerationStable(t *testing.T) {
	e, certPEM, proxyPEM := caEnv(t, nil)
	key := e.approve(t, "laptop", laptopSpec)
	code, out := e.do(t, key, "GET", "/v1/ca/metadata", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/ca/metadata: %d %s", code, out)
	}
	var got map[string]string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("GET /v1/ca/metadata %s: %v", out, err)
	}
	if got["interception_ca"] != string(certPEM) || got["proxy_ca"] != string(proxyPEM) ||
		got["proxy_name"] != "proxy.example.test" || len(got) != 4 {
		t.Fatalf("GET /v1/ca/metadata = %s", out)
	}
	// The server and the public client compute the same generation.
	if want := wire.CAGeneration(string(certPEM), string(proxyPEM), "proxy.example.test"); got["generation"] != want {
		t.Fatalf("generation %s, want %s", got["generation"], want)
	}
	if _, again := e.do(t, key, "GET", "/v1/ca/metadata", nil); !bytes.Equal(again, out) {
		t.Fatalf("second read %s, want %s", again, out)
	}
	// GET /v1/ca still answers both CAs as one PEM.
	if code, pemOut := e.do(t, key, "GET", "/v1/ca", nil); code != http.StatusOK || !bytes.Equal(pemOut, append(certPEM, proxyPEM...)) {
		t.Fatalf("GET /v1/ca: %d %s", code, pemOut)
	}
	if code, _ := e.do(t, newKey(t), "GET", "/v1/ca/metadata", nil); code == http.StatusOK {
		t.Fatal("GET /v1/ca/metadata answered an unknown key")
	}
}

func TestCAMetadataRejectsExtraOrMissingPEM(t *testing.T) {
	for name, edit := range map[string]func(cfg *Config){
		"extra proxy PEM": func(cfg *Config) { cfg.ProxyCA = append(slices.Clone(cfg.ProxyCA), cfg.ProxyCA...) },
		"no proxy PEM":    func(cfg *Config) { cfg.ProxyCA = nil },
		"fake CA":         func(cfg *Config) { cfg.Service.CA = fakeCA{} },
		"no proxy name":   func(cfg *Config) { cfg.ProxyName = "" },
	} {
		t.Run(name, func(t *testing.T) {
			e, _, _ := caEnv(t, edit)
			key := e.approve(t, "laptop", laptopSpec)
			code, out := e.do(t, key, "GET", "/v1/ca/metadata", nil)
			if code != http.StatusInternalServerError || bytes.Contains(out, []byte("BEGIN")) {
				t.Fatalf("GET /v1/ca/metadata: %d %s, want 500 without PEM", code, out)
			}
		})
	}
}

const exampleOp = "0123456789abcdef0123456789abcdef"

// writerLease approves worker-1 as a writer, stores pool/r000001 and the
// host pool-1 through a snapshot, and mints a lease of it for pool-1
// under exampleOp. It returns the writer's key and the mint answer.
func writerLease(t *testing.T, e *testEnv) (ed25519.PrivateKey, []byte) {
	t.Helper()
	key := e.approve(t, "worker-1", writerSpec)
	snap, _ := e.snapshot(t, key)
	code, out := e.putSnapshot(t, key, snap, map[string]any{"pool/r000001": exampleScopeJSON},
		[]any{map[string]any{"name": "pool-1", "from": []string{}}})
	if code != http.StatusOK {
		t.Fatalf("snapshot: %d %s", code, out)
	}
	code, out = e.do(t, key, "POST", "/v1/leases", map[string]any{
		"scope": "pool/r000001", "presenters": []string{"pool-1"}, "operation_id": exampleOp,
	})
	if code != http.StatusOK {
		t.Fatalf("mint: %d %s", code, out)
	}
	return key, out
}

func TestMintOperationIDOverAPI(t *testing.T) {
	e := newTestEnv(t, nil)
	key, first := writerLease(t, e)
	var a, b struct {
		Lease  string           `json:"lease"`
		Tokens []map[string]any `json:"tokens"`
	}
	if err := json.Unmarshal(first, &a); err != nil {
		t.Fatal(err)
	}
	code, out := e.do(t, key, "POST", "/v1/leases", map[string]any{
		"presenters": []string{"pool-1", "pool-1"}, "scope": "pool/r000001", "operation_id": exampleOp,
	})
	if code != http.StatusOK || json.Unmarshal(out, &b) != nil || b.Lease != a.Lease || !reflect.DeepEqual(a.Tokens, b.Tokens) {
		t.Fatalf("replay: %d %s, want lease %s again", code, out, a.Lease)
	}
	code, out = e.do(t, key, "POST", "/v1/leases", map[string]any{
		"scope": "pool/r000001", "presenters": []string{"pool-1"}, "envs": []string{"EXAMPLE_TOKEN"}, "operation_id": exampleOp,
	})
	if code != http.StatusConflict {
		t.Fatalf("same id, other body: %d %s, want 409", code, out)
	}
	code, out = e.do(t, key, "POST", "/v1/leases", map[string]any{"scope": "pool/r000001", "operation_id": "not-hex"})
	if code != http.StatusBadRequest {
		t.Fatalf("bad operation id: %d %s, want 400", code, out)
	}
	if code, out = e.do(t, key, "DELETE", "/v1/leases/"+a.Lease, nil); code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", code, out)
	}
	code, out = e.do(t, key, "POST", "/v1/leases", map[string]any{
		"scope": "pool/r000001", "presenters": []string{"pool-1"}, "operation_id": exampleOp,
	})
	if code != http.StatusNotFound || strings.Contains(string(out), "crz_") {
		t.Fatalf("replay after revoke: %d %s, want 404 without a token", code, out)
	}
}

func TestLeaseListingExposesOperationID(t *testing.T) {
	e := newTestEnv(t, nil)
	before := time.Now().Add(-time.Second)
	key, first := writerLease(t, e)
	code, out := e.do(t, key, "GET", "/v1/leases", nil)
	var list []struct {
		Lease       string    `json:"lease"`
		OperationID string    `json:"operation_id"`
		CreatedAt   time.Time `json:"created_at"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &list) != nil || len(list) != 1 {
		t.Fatalf("leases: %d %s", code, out)
	}
	if !strings.Contains(string(first), list[0].Lease) || list[0].OperationID != exampleOp ||
		list[0].CreatedAt.Before(before) || list[0].CreatedAt.After(time.Now()) {
		t.Fatalf("lease %+v, want the operation id and the mint time", list[0])
	}
	// A lease minted without an id lists none.
	if code, out = e.do(t, key, "POST", "/v1/leases", map[string]any{"scope": "pool/r000001", "presenters": []string{"pool-1"}}); code != http.StatusOK {
		t.Fatalf("mint: %d %s", code, out)
	}
	if _, out = e.do(t, key, "GET", "/v1/leases", nil); strings.Count(string(out), `"operation_id"`) != 1 || strings.Count(string(out), `"created_at"`) != 2 {
		t.Fatalf("leases %s, want one operation id and two creation times", out)
	}
}

// TestOldRevisionRenewSurvivesNewRevisionAgainstRealCredenza: through the
// network API, a writer replaces revision r000001 by r000002 while a lease
// of r000001 lives. The old revision is retained and its lease renews;
// once the lease ends, the next write drops it.
func TestOldRevisionRenewSurvivesNewRevisionAgainstRealCredenza(t *testing.T) {
	e := newTestEnv(t, nil)
	key, first := writerLease(t, e)
	var lease struct {
		Lease string `json:"lease"`
	}
	if err := json.Unmarshal(first, &lease); err != nil {
		t.Fatal(err)
	}
	hosts := []any{map[string]any{"name": "pool-1", "from": []string{}}}
	snap, _ := e.snapshot(t, key)
	code, out := e.putSnapshot(t, key, snap, map[string]any{"pool/r000002": exampleScopeJSON}, hosts)
	var res applyJSON
	if code != http.StatusOK || json.Unmarshal(out, &res) != nil || !slices.Equal(res.Retained, []string{"pool/r000001"}) {
		t.Fatalf("new revision: %d %s, want r000001 retained", code, out)
	}
	if code, out = e.do(t, key, "POST", "/v1/leases/"+lease.Lease+"/renew", nil); code != http.StatusOK {
		t.Fatalf("renew of the old revision: %d %s", code, out)
	}
	snap, _ = e.snapshot(t, key)
	if _, ok := snap.Scopes["pool/r000001"]; !ok {
		t.Fatal("the retained revision is missing from the snapshot")
	}
	if code, out = e.do(t, key, "DELETE", "/v1/leases/"+lease.Lease, nil); code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", code, out)
	}
	code, out = e.putSnapshot(t, key, snap, map[string]any{"pool/r000002": exampleScopeJSON}, hosts)
	if code != http.StatusOK || json.Unmarshal(out, &res) != nil || len(res.Retained) != 0 {
		t.Fatalf("write after the lease ended: %d %s", code, out)
	}
	if snap, _ = e.snapshot(t, key); len(snap.Scopes) != 1 {
		t.Fatalf("scopes %v, want only r000002", mapsKeys(snap.Scopes))
	}
}

func mapsKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}
