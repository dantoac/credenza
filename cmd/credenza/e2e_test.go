// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dantoac/credenza/internal/apiclient"
	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/refresh"
)

// TestE2ELaptopFlow: the owner sets credenza up with the CLI, a laptop
// enrolls and runs a command against the upstream through the proxy, and
// removing it while another client works leaves that one working.
func TestE2ELaptopFlow(t *testing.T) {
	dir := tempStateDir(t)
	credenza(t, 0, []string{pass, pass}, "init", "-dir", dir)
	credenza(t, 0, []string{pass}, "ca", "init", "-dir", dir, "-domains", "example.com")
	up := newUpstream(t)
	s := startServe(t, dir)
	credenzaIn(t, 0, staticValue+"\n", "secret", "add", "-dir", dir, "-host", "api.example.com", "example-token")
	credenzaIn(t, 0, string(encodeBody(t, exampleScope)), "scope", "set", "-dir", dir, "laptop-dev")
	laptop := enrollCLI(t, s, "laptop", "-perm", "proxy,mint", "-mint", "laptop-dev", "-default-scope", "laptop-dev")
	isolateRun(t)

	code, rio, rep := runFlow(t, laptop.path, "example-tool", "EXAMPLE_TOKEN", "get")
	if code != 0 {
		t.Fatalf("run: exit %d, stderr %q", code, rio.errb)
	}
	if len(rep.Flow) != 1 || rep.Flow[0].Status != http.StatusOK || rep.Flow[0].Body != "ok" {
		t.Fatalf("the command's request: %+v", rep.Flow)
	}
	if auth, _ := up.lastAuth(); auth != "Bearer "+staticValue {
		t.Fatal("the upstream did not get the secret")
	}
	out := rio.out.String() + rio.errb.String()
	for _, v := range []string{staticValue, rep.Env["EXAMPLE_TOKEN"], laptop.cfg.ProxySecret} {
		if v == "" || strings.Contains(out, v) {
			t.Fatal("run's output shows a secret, or the command lacks one")
		}
	}
	if n := len(laptop.leases(t)); n != 0 {
		t.Fatalf("%d leases left after run", n)
	}

	// A second client, with its tunnel open while the laptop is removed.
	worker := s.enroll(t, "worker-1", map[string]any{"perms": []string{"mint", "proxy"}, "mint": []string{"laptop-dev"}})
	wtok := worker.lease(t, "laptop-dev")["EXAMPLE_TOKEN"]
	wc := worker.proxyHTTP(t, s.caPEM(t))
	if status, body := get(t, wc, itemsURL, "Bearer "+wtok); status != http.StatusOK {
		t.Fatalf("worker-1: status %d, body %q", status, body)
	}
	rm := credenzaIn(t, 0, "", "client", "rm", "-dir", dir, "laptop")
	if got := rm.errb.String(); got != "credenza: client laptop removed\n" {
		t.Fatalf("client rm: stderr %q", got)
	}
	var reused bool
	req, err := http.NewRequest("GET", itemsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+wtok)
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
	}))
	if code, body := doRequest(t, wc, req); code != http.StatusOK || !reused {
		t.Fatalf("worker-1 after client rm: status %d, reused tunnel %v, body %q", code, reused, body)
	}

	// The removed laptop gets no lease: run fails before the command.
	code, rio, _ = runFlow(t, laptop.path, "example-tool", "EXAMPLE_TOKEN", "get")
	if code != exitErr {
		t.Fatalf("run after client rm: exit %d, stderr %q", code, rio.errb)
	}
	assertOneLine(t, rio.errb.String())
	assertNotExist(t, flowReport(t))
	auditText := readFile(t, filepath.Join(dir, "audit.log"))
	for _, want := range []string{`"event":"mint"`, `"event":"proxy"`, `"event":"client"`, `"event":"secret"`, `"event":"scope"`} {
		if !strings.Contains(auditText, want) {
			t.Errorf("audit log lacks %s", want)
		}
	}
}

// TestE2EBackendFlow: a backend with the scopes, hosts and mint
// permissions creates a scope and a host, leases a token for that host,
// and the host uses it through the proxy with its own proxy secret until
// the backend drops it.
func TestE2EBackendFlow(t *testing.T) {
	dir := setupDir(t)
	up := newUpstream(t)
	s := startServe(t, dir)
	s.adminOK(t, "PUT", "/v1/admin/secrets/example-token", staticSecret)
	backend := s.enroll(t, "worker-1", map[string]any{
		"perms":        []string{"scopes", "hosts", "mint"},
		"scope_prefix": "pool/", "scope_secrets": []string{"example-token"}, "host_prefix": "pool-",
	})

	if code, out := backend.do(t, "PUT", "/v1/scopes", map[string]any{"scopes": map[string]any{"pool/app": exampleScope}}); code != http.StatusOK {
		t.Fatalf("PUT /v1/scopes: status %d, body %s", code, out)
	}
	// The scopes a client sets join its own mint list.
	if mint, _ := s.clients(t)["worker-1"]["mint"].([]any); len(mint) != 1 || mint[0] != "pool/app" {
		t.Fatalf("worker-1 mints %v after PUT /v1/scopes, want [pool/app]", mint)
	}
	code, out := backend.do(t, "PUT", "/v1/hosts", map[string]any{"hosts": []any{map[string]any{"name": "pool-1"}}})
	var hosts struct {
		Created map[string]string `json:"created"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &hosts) != nil || hosts.Created["pool-1"] == "" {
		t.Fatalf("PUT /v1/hosts: status %d", code)
	}
	host := &apiClient{s: s, name: "pool-1", proxySecret: hosts.Created["pool-1"]}

	code, out = backend.do(t, "POST", "/v1/leases", map[string]any{"scope": "pool/app", "presenters": []string{"pool-1"}})
	var lease struct {
		Tokens []struct {
			Token string `json:"token"`
		} `json:"tokens"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &lease) != nil || len(lease.Tokens) != 1 {
		t.Fatalf("lease for pool-1: status %d", code)
	}
	tok := lease.Tokens[0].Token

	// The host's CONNECT with its proxy secret, and a request in it.
	conn, _, resp := rawConnect(t, s, "api.example.com:443", host.proxyAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT as pool-1: status %d", resp.StatusCode)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(s.caPEM(t))
	tunnel := tls.Client(conn, &tls.Config{ServerName: "api.example.com", RootCAs: pool})
	req, err := http.NewRequest("GET", itemsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if err := req.Write(tunnel); err != nil {
		t.Fatal(err)
	}
	tr := bufio.NewReader(tunnel)
	resp, err = http.ReadResponse(tr, req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("pool-1's request: status %d, body %q", resp.StatusCode, body)
	}
	if auth, _ := up.lastAuth(); auth != "Bearer "+staticValue {
		t.Fatal("the upstream did not get the secret")
	}

	// The backend drops the host: its connection closes and its proxy
	// secret no longer opens a tunnel.
	if code, out := backend.do(t, "PUT", "/v1/hosts", map[string]any{"hosts": []any{}}); code != http.StatusOK {
		t.Fatalf("PUT /v1/hosts without pool-1: status %d, body %s", code, out)
	}
	tunnel.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := tr.ReadByte(); err == nil || isTimeout(err) {
		t.Fatalf("pool-1's connection still open: %v", err)
	}
	if _, _, resp := rawConnect(t, s, "api.example.com:443", host.proxyAuth()); resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("CONNECT as the dropped pool-1: status %d", resp.StatusCode)
	}
}

// TestE2ERenewableFlow: a renewable secret of an own profile, loaded by
// a pipe, used by a child called codex through its Codex home: the
// upstream gets the access token and the agent's renewal its own token.
// An upstream 401 renews the access token; a refusal of the refresh
// token puts the secret in needs-login until a replace, with no restart.
func TestE2ERenewableFlow(t *testing.T) {
	dir := setupDir(t)
	up := newUpstream(t)
	clock := &fakeClock{t: time.Now()}
	ex := &fakeExchange{}
	var refused atomic.Bool
	sio := newServeIO(pass, clock.Now)
	sio.exchange = func(ctx context.Context, p policy.Profile, rt string, now time.Time) (refresh.Result, error) {
		if refused.Load() {
			return refresh.Result{}, &refresh.PermanentError{Status: http.StatusBadRequest, Code: "invalid_grant"}
		}
		return ex.exchange(ctx, p, rt, now)
	}
	s := launch(t, dir, sio)

	profile := map[string]any{}
	for k, v := range oauthProfile["profile"].(map[string]any) {
		profile[k] = v
	}
	profile["meta"] = []string{"account_id"}
	credenzaIn(t, 0, string(encodeBody(t, profile)), "profile", "add", "-dir", dir, "example-oauth")
	addRenewable := func(token string, extra ...string) {
		t.Helper()
		args := append([]string{"secret", "add", "-dir", dir}, extra...)
		args = append(args, "-type", "refresh", "-profile", "example-oauth", "-host", "api.example.com",
			"-meta", "account_id=acct-example", "example-oauth")
		credenzaIn(t, 0, token+"\n", args...)
	}
	addRenewable(refreshFirst)
	credenzaIn(t, 0, string(encodeBody(t, oauthScope)), "scope", "set", "-dir", dir, "oauth-dev")
	laptop := enrollCLI(t, s, "laptop", "-perm", "proxy,mint", "-mint", "oauth-dev", "-default-scope", "oauth-dev")
	isolateRun(t)
	asCodexProfile(t, "example-oauth")

	// The child reads its Codex home, reaches the upstream with the
	// access token and renews on its own: it gets its own token back.
	code, rio, rep := runFlow(t, laptop.path, "codex", "", "get,refresh")
	if code != 0 {
		t.Fatalf("run: exit %d, stderr %q", code, rio.errb)
	}
	if !strings.Contains(rep.CodexAuth, `"access_token":"crz_`) {
		t.Fatal("the Codex home holds no credenza token")
	}
	if len(rep.Flow) != 2 || rep.Flow[0].Status != http.StatusOK || rep.Flow[1].Status != http.StatusOK || rep.Flow[1].Body != flowOwnToken {
		t.Fatalf("the child's requests: %+v", rep.Flow)
	}
	if auth, _ := up.lastAuth(); auth != "Bearer EXAMPLE-ACCESS-1" {
		t.Fatalf("the upstream got %q, want the access token", auth)
	}

	// One upstream 401: the next request carries a new access token.
	up.setRespond(unauthorizedOnce())
	code, rio, rep = runFlow(t, laptop.path, "codex", "", "get,get")
	if code != 0 {
		t.Fatalf("run: exit %d, stderr %q", code, rio.errb)
	}
	if len(rep.Flow) != 2 || rep.Flow[0].Status != http.StatusUnauthorized || rep.Flow[1].Status != http.StatusOK {
		t.Fatalf("the child's requests after a 401: %+v", rep.Flow)
	}
	if auth, _ := up.lastAuth(); auth != "Bearer EXAMPLE-ACCESS-2" {
		t.Fatalf("after the 401 the upstream got %q, want a new access token", auth)
	}

	// The endpoint refuses the refresh token for good. A second mark is
	// accepted only StaleInterval after the first.
	refused.Store(true)
	clock.Advance(refresh.StaleInterval + time.Second)
	up.setRespond(unauthorizedOnce())
	code, rio, rep = runFlow(t, laptop.path, "codex", "", "get,get")
	if code != 0 {
		t.Fatalf("run: exit %d, stderr %q", code, rio.errb)
	}
	if len(rep.Flow) != 2 || rep.Flow[0].Status != http.StatusUnauthorized || rep.Flow[1].Status != http.StatusServiceUnavailable ||
		!strings.Contains(rep.Flow[1].Body, "needs a new login") {
		t.Fatalf("the child's requests after the refusal: %+v", rep.Flow)
	}
	if got := secretState(t, dir, "example-oauth"); got != "needs-login" {
		t.Fatalf("secret status %q, want needs-login", got)
	}

	// A new login, loaded with -replace, works with the same serve.
	refused.Store(false)
	addRenewable("EXAMPLE-REFRESH-10", "-replace")
	code, rio, rep = runFlow(t, laptop.path, "codex", "", "get")
	if code != 0 {
		t.Fatalf("run: exit %d, stderr %q", code, rio.errb)
	}
	if len(rep.Flow) != 1 || rep.Flow[0].Status != http.StatusOK {
		t.Fatalf("the child's request after the replace: %+v", rep.Flow)
	}
	if auth, _ := up.lastAuth(); auth != "Bearer EXAMPLE-ACCESS-3" {
		t.Fatalf("after the replace the upstream got %q", auth)
	}
	if got := secretState(t, dir, "example-oauth"); got != "ok" {
		t.Fatalf("secret status %q, want ok", got)
	}
	if n := sio.prompts.Load(); n != 1 {
		t.Fatalf("serve asked the passphrase %d times: it restarted", n)
	}
}

// unauthorizedOnce answers 401 to the first request, then lets the
// upstream answer as usual.
func unauthorizedOnce() http.HandlerFunc {
	var done atomic.Bool
	return func(w http.ResponseWriter, r *http.Request) {
		if done.CompareAndSwap(false, true) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		io.WriteString(w, "ok")
	}
}

// The flow mode of the helper process: the child sends requests through
// the proxy as a tool would, and reports their outcome.
const (
	helperFlow    = "CRZ_RUN_FLOW"     // comma-separated steps: get or refresh
	helperFlowEnv = "CRZ_RUN_FLOW_ENV" // the variable holding the token; empty: the Codex home's auth.json
)

// flowOwnToken is the body a refresh step reports when the agent's
// renewal answered the token the child sent; any other answer reads
// "other-token". Neither is a token.
const flowOwnToken = "own-token"

// flowStep is the outcome of one request of the flow mode. Status 0 is an
// error of the child, told in Body.
type flowStep struct {
	Step   string `json:"step"`
	Status int    `json:"status"`
	Body   string `json:"body"`
}

// childFlow runs the steps of $CRZ_RUN_FLOW through $HTTPS_PROXY,
// trusting $SSL_CERT_FILE only. A get asks itemsURL with the token; a
// refresh posts the token to the agent renewal path of the profile, as
// the agent's own renewal. The first error ends the flow.
func childFlow() []flowStep {
	var out []flowStep
	fail := func(step string, err error) []flowStep {
		return append(out, flowStep{Step: step, Body: err.Error()})
	}
	tok, err := flowToken()
	if err != nil {
		return fail("token", err)
	}
	bundle, err := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
	if err != nil {
		return fail("bundle", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bundle) {
		return fail("bundle", errors.New("no certificate in SSL_CERT_FILE"))
	}
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{RootCAs: pool}}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: 30 * time.Second}
	for _, step := range strings.Split(os.Getenv(helperFlow), ",") {
		var req *http.Request
		switch step {
		case "get":
			req, err = http.NewRequest("GET", itemsURL, nil)
			if err == nil {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
		case "refresh":
			body := `{"grant_type":"refresh_token","client_id":"example-client","refresh_token":"` + tok + `"}`
			req, err = http.NewRequest("POST", "https://auth.example.com/oauth/token", strings.NewReader(body))
			if err == nil {
				req.Header.Set("Content-Type", "application/json")
			}
		default:
			err = fmt.Errorf("unknown step %q", step)
		}
		if err != nil {
			return fail(step, err)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return fail(step, err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return fail(step, err)
		}
		s := flowStep{Step: step, Status: resp.StatusCode, Body: string(b)}
		if step == "refresh" {
			var answer struct {
				AccessToken string `json:"access_token"`
			}
			s.Body = "other-token"
			if json.Unmarshal(b, &answer) == nil && answer.AccessToken == tok {
				s.Body = flowOwnToken
			}
		}
		out = append(out, s)
	}
	return out
}

// flowToken is the token of the flow: the variable $CRZ_RUN_FLOW_ENV
// names, or the access token of $CODEX_HOME/auth.json.
func flowToken() (string, error) {
	if name := os.Getenv(helperFlowEnv); name != "" {
		if v := os.Getenv(name); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("no %s in the environment", name)
	}
	raw, err := os.ReadFile(filepath.Join(os.Getenv("CODEX_HOME"), "auth.json"))
	if err != nil {
		return "", err
	}
	var auth struct {
		Tokens struct {
			AccessToken string `json:"access_token"`
		} `json:"tokens"`
	}
	if json.Unmarshal(raw, &auth) != nil || auth.Tokens.AccessToken == "" {
		return "", errors.New("auth.json has no access token")
	}
	return auth.Tokens.AccessToken, nil
}

// isolateRun gives credenza run and its child a home, a Codex home and a
// TMPDIR of their own, so the child never touches the user's Codex home,
// and a report file for the helper. Call it once serve runs: serve's
// admin socket lives under the TMPDIR it started with.
func isolateRun(t *testing.T) {
	t.Helper()
	work := t.TempDir()
	for _, d := range []string{"home", "codex", "tmp"} {
		if err := os.Mkdir(filepath.Join(work, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", filepath.Join(work, "home"))
	t.Setenv("CODEX_HOME", filepath.Join(work, "codex"))
	t.Setenv("TMPDIR", filepath.Join(work, "tmp"))
	t.Setenv(helperReport, filepath.Join(work, "report.json"))
}

// flowReport is the helper's report file that isolateRun set.
func flowReport(t *testing.T) string {
	t.Helper()
	p := os.Getenv(helperReport)
	if p == "" {
		t.Fatal("isolateRun was not called")
	}
	return p
}

// runFlow runs credenza run with the configuration at path, in this
// process, with the helper in flow mode launched through a link named
// tool. tokenEnv names the token's variable; empty reads the Codex home.
// It returns run's exit code, its output and the helper's report, empty
// when the child did not write one.
func runFlow(t *testing.T, path, tool, tokenEnv, steps string) (int, *serveIO, childReport) {
	t.Helper()
	report := flowReport(t)
	if err := os.Remove(report); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	self, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), tool)
	if err := os.Symlink(self, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv(helperMode, "flow")
	t.Setenv(helperFlow, steps)
	t.Setenv(helperFlowEnv, tokenEnv)
	rio := newServeIO("", time.Now)
	code := run(context.Background(), []string{"run", "-config", path, "--", link, "-test.run=^TestHelperProcess$"}, rio.env)
	var rep childReport
	if raw, err := os.ReadFile(report); err == nil {
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatal(err)
		}
	}
	return code, rio, rep
}

// asCodexProfile makes credenza run see the tokens of profile as tokens
// of the built-in chatgpt-codex profile, so the codex-chatgpt adapter
// takes them: the adapter table names built-in profiles only, and the
// built-in profile renews at a real service.
func asCodexProfile(t *testing.T, profile string) {
	t.Helper()
	orig := askLease
	t.Cleanup(func() { askLease = orig })
	askLease = func(ctx context.Context, api *apiclient.Client, req any, l *mintedLease) error {
		err := orig(ctx, api, req, l)
		for i := range l.Tokens {
			if l.Tokens[i].Profile == profile {
				l.Tokens[i].Profile = codexProfile
			}
		}
		return err
	}
}

// enrolled is a client enrolled with credenza enroll and approved with
// credenza client approve.
type enrolled struct {
	path string // its client.json
	cfg  *apiclient.Config
	api  *apiclient.Client
	out  []string // what enroll and client approve wrote
}

// enrollCLI enrolls a new client with credenza enroll against s, by the
// name localhost as credenza run needs it, and approves it as name with
// the spec flags given.
func enrollCLI(t *testing.T, s *served, name string, spec ...string) *enrolled {
	t.Helper()
	fastEnroll(t)
	path := filepath.Join(privateDir(t), "client.json")
	_, port, _ := net.SplitHostPort(s.apiAddr)
	r := startEnroll(t, context.Background(), "-config", path, "https://"+net.JoinHostPort("localhost", port))
	var fp string
	waitFor(t, "the approve instruction", func() bool {
		m := clientKeyRE.FindStringSubmatch(r.io.out.String())
		if m != nil {
			fp = m[1]
		}
		return m != nil
	})
	args := append([]string{"client", "approve", "-dir", s.dir, "-yes"}, spec...)
	f := credenzaIn(t, 0, "", append(args, name, fp)...)
	if code := r.wait(t); code != 0 {
		t.Fatalf("enroll: exit %d, stderr %q", code, r.io.errb)
	}
	cfg, err := apiclient.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	api, err := apiclient.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &enrolled{path: path, cfg: cfg, api: api, out: []string{r.io.out.String(), r.io.errb.String(), f.out.String(), f.errb.String()}}
}

// leases lists the client's leases.
func (e *enrolled) leases(t *testing.T) []json.RawMessage {
	t.Helper()
	var out []json.RawMessage
	if err := e.api.Do(context.Background(), "GET", "/v1/leases", nil, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// secretState is the STATE column of secret status for name, "" when
// it has no row.
func secretState(t *testing.T, dir, name string) string {
	t.Helper()
	f := credenzaIn(t, 0, "", "secret", "status", "-dir", dir)
	for _, line := range strings.Split(f.out.String(), "\n") {
		if fields := strings.Fields(line); len(fields) >= 3 && fields[0] == name {
			return fields[2]
		}
	}
	return ""
}

func isTimeout(err error) bool {
	return errors.Is(err, os.ErrDeadlineExceeded)
}
