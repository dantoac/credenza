// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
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
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/apiclient"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/refresh"
	"github.com/dantoac/credenza/v4/internal/store"
)

// stdLog records everything written to the standard log package outside
// serve, which is where a server or ReverseProxy with a nil ErrorLog
// would write.
var stdLog = &lockedBuffer{}

func init() { log.SetOutput(stdLog) }

// canaryN is the placeholder value number n.
func canaryN(n int) string { return fmt.Sprintf("canary-%d-EXAMPLE-NOT-A-SECRET", n) }

// canaryExchange stands in for the token endpoint with canary values:
// call n answers access token canary-<30+n> and rotates the refresh
// token to canary-<40+n>.
type canaryExchange struct {
	mu    sync.Mutex
	calls int
	given []string
}

func (e *canaryExchange) exchange(_ context.Context, _ policy.Profile, _ string, now time.Time) (refresh.Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls++
	r := refresh.Result{AccessToken: canaryN(30 + e.calls), RefreshToken: canaryN(40 + e.calls), Expires: now.Add(time.Hour), Source: "expires_in"}
	e.given = append(e.given, r.AccessToken, r.RefreshToken)
	return r, nil
}

// values are the access and refresh tokens answered so far.
func (e *canaryExchange) values() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.given)
}

// TestSecretNeverLeaks runs one full session with canary values and
// checks every output. No secret value (Authorization, X-Api-Key, hot
// replaced), refresh token (loaded or rotated), access token, passphrase
// or CA key reaches serve's stderr, the audit log, an answer of /v1/*,
// /v1/admin/* or the proxy, client.json, the output of credenza run or
// of the owner's verbs, the Codex home of the adapter, or the store and
// its backups in clear. The proxy secret reaches only client.json and the
// client's own /v1/self; a minted token reaches no log or output.
func TestSecretNeverLeaks(t *testing.T) {
	const passCanary = "canary-10-EXAMPLE passphrase"
	var (
		valCanary = canaryN(11) // Authorization
		rotCanary = canaryN(12) // the hot replacement
		badCanary = canaryN(13) // refused values
		keyCanary = canaryN(14) // X-Api-Key
		refCanary = canaryN(20) // the refresh token loaded
	)
	values := []string{passCanary, valCanary, rotCanary, badCanary, keyCanary, refCanary}
	// logs get every needle, responses all but minted tokens, client
	// files all but the proxy secret and minted tokens.
	var logs, responses, clientFiles, tokens []string

	dir := tempStateDir(t)
	for _, s := range []struct {
		answers []string
		args    []string
	}{
		{[]string{passCanary, passCanary}, []string{"init", "-dir", dir}},
		{[]string{passCanary}, []string{"ca", "init", "-dir", dir, "-domains", "example.com"}},
		{[]string{passCanary}, []string{"ca-cert", "-dir", dir}},
	} {
		f := credenza(t, 0, s.answers, s.args...)
		logs = append(logs, f.out.String(), f.errb.String())
	}
	f := credenza(t, 1, []string{"wrong " + passCanary}, "ca-cert", "-dir", dir)
	logs = append(logs, f.out.String(), f.errb.String())

	up := newUpstream(t)
	ex := &canaryExchange{}
	sio := newServeIO(passCanary, time.Now)
	sio.exchange = ex.exchange
	s := launch(t, dir, sio)
	admin := func(want int, method, path string, body any) {
		t.Helper()
		code, out := s.admin(t, method, path, body)
		responses = append(responses, string(out))
		if code != want {
			t.Fatalf("%s %s: status %d, want %d; body %s", method, path, code, want, out)
		}
	}
	verb := func(want int, stdin string, args ...string) {
		t.Helper()
		f := credenzaIn(t, want, stdin, args...)
		logs = append(logs, f.out.String(), f.errb.String())
	}
	// The owner verbs: each value goes in by a pipe, a failed add or
	// replace carries a value, and nothing of either reaches their output.
	profile := map[string]any{"meta": []string{"account_id"}}
	for k, v := range oauthProfile["profile"].(map[string]any) {
		profile[k] = v
	}
	renewable := []string{"-type", "refresh", "-profile", "example-oauth", "-host", "api.example.com", "-meta", "account_id=acct-example"}
	verb(0, valCanary+"\n", "secret", "add", "-dir", dir, "-host", "api.example.com", "example-token")
	verb(1, valCanary+"\n", "secret", "add", "-dir", dir, "-host", "api.example.org", "other-token")
	verb(1, badCanary+"\x00\n", "secret", "add", "-dir", dir, "-replace", "-host", "api.example.com", "example-token")
	verb(0, keyCanary+"\n", "secret", "add", "-dir", dir, "-host", "api.example.com", "-header", "X-Api-Key", "example-key")
	verb(0, string(encodeBody(t, profile)), "profile", "add", "-dir", dir, "example-oauth")
	verb(0, refCanary+"\n", append(append([]string{"secret", "add", "-dir", dir}, renewable...), "example-oauth")...)
	verb(1, " "+badCanary+"\n", append(append([]string{"secret", "add", "-dir", dir, "-replace"}, renewable...), "example-oauth")...)
	verb(0, "", "secret", "list", "-dir", dir)
	allow := []map[string]any{{"host": "api.example.com", "methods": []string{"GET"}, "paths": []string{"/v1/"}}}
	verb(0, string(encodeBody(t, map[string]any{"grants": []map[string]any{
		{"env": "EXAMPLE_TOKEN", "secret": "example-token", "ttl": "1h", "allow": allow},
		{"env": "EXAMPLE_KEY", "secret": "example-key", "ttl": "1h", "allow": allow},
		{"env": "OAUTH_TOKEN", "secret": "example-oauth", "ttl": "1h", "allow": allow},
	}})), "scope", "set", "-dir", dir, "both")
	admin(http.StatusNoContent, "PUT", "/v1/admin/scopes/laptop-dev", exampleScope)

	laptop := enrollCLI(t, s, "laptop", "-perm", "mint,proxy", "-mint", "both", "-default-scope", "both")
	logs = append(logs, laptop.out...)
	clientFiles = append(clientFiles, readFile(t, laptop.path))
	proxySecret := laptop.cfg.ProxySecret
	values = append(values, caKeyNeedles(t, dir, s.io.pass)...)

	// The network API as the laptop: every answer is checked, /v1/self
	// (which carries the proxy secret to its own client) as a client file.
	api := func(want int, method, path string, body any) []byte {
		t.Helper()
		var raw []byte
		err := laptop.api.Do(context.Background(), method, path, body, &raw)
		if want == http.StatusOK && err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		if want != http.StatusOK {
			var apiErr *apiclient.APIError
			if !errors.As(err, &apiErr) || apiErr.Status != want {
				t.Fatalf("%s %s: %v, want status %d", method, path, err, want)
			}
			responses = append(responses, err.Error())
			return nil
		}
		if path == "/v1/self" {
			clientFiles = append(clientFiles, string(raw))
		} else {
			responses = append(responses, string(raw))
		}
		return raw
	}
	api(http.StatusOK, "GET", "/v1/self", nil)
	api(http.StatusOK, "GET", "/v1/ca", nil)
	api(http.StatusForbidden, "POST", "/v1/leases", map[string]any{"scope": "laptop-dev"})
	var lease struct {
		Lease  string `json:"lease"`
		Tokens []struct {
			Env   string `json:"env"`
			Token string `json:"token"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(api(http.StatusOK, "POST", "/v1/leases", map[string]any{"scope": "both"}), &lease); err != nil {
		t.Fatal(err)
	}
	toks := map[string]string{}
	for _, tk := range lease.Tokens {
		toks[tk.Env] = tk.Token
		tokens = append(tokens, tk.Token)
	}
	api(http.StatusOK, "GET", "/v1/leases", nil)

	// A backend's /v1/* answers: its snapshots, its view of the secrets,
	// the host it creates and the renewal of a lease for that host. The
	// PUT /v1/snapshot answer that creates the host carries its proxy
	// secret by design, and only that answer may.
	backend := s.enroll(t, "worker-1", map[string]any{
		"perms":        []string{"scopes", "hosts", "mint"},
		"scope_prefix": "pool/", "scope_secrets": []string{"example-token", "example-key", "example-oauth"}, "host_prefix": "pool-",
	})
	var hostsAnswer []string
	backendDo := func(method, path string, body any) []byte {
		t.Helper()
		code, out := backend.do(t, method, path, body)
		if code != http.StatusOK || len(out) == 0 {
			t.Fatalf("%s %s: status %d, body %d bytes", method, path, code, len(out))
		}
		if path == "/v1/snapshot" && method == "PUT" && strings.Contains(string(out), "proxy_secret") {
			hostsAnswer = append(hostsAnswer, string(out))
		} else {
			responses = append(responses, string(out))
		}
		return out
	}
	// snapshotDo reads the snapshot, whose answer is scanned too, and
	// writes scopes and hosts at its precondition.
	snapshotDo := func(scopes map[string]any, hosts []any) []byte {
		t.Helper()
		var pre map[string]any
		if err := json.Unmarshal(backendDo("GET", "/v1/snapshot", nil), &pre); err != nil {
			t.Fatal(err)
		}
		return backendDo("PUT", "/v1/snapshot", map[string]any{
			"generation": pre["generation"], "writer_id": pre["writer_id"], "writer_epoch": pre["writer_epoch"],
			"scopes": scopes, "hosts": hosts, "plan_hash": examplePlanHash,
		})
	}
	scopes := map[string]any{"pool/app": map[string]any{"grants": []map[string]any{
		{"env": "EXAMPLE_TOKEN", "secret": "example-token", "ttl": "1h", "allow": allow},
		{"env": "EXAMPLE_KEY", "secret": "example-key", "ttl": "1h", "allow": allow},
		{"env": "OAUTH_TOKEN", "secret": "example-oauth", "ttl": "1h", "allow": allow},
	}}}
	snapshotDo(scopes, []any{})
	backendDo("GET", "/v1/secrets", nil)
	hostSecret := createdSecret(t, snapshotDo(scopes, []any{map[string]any{"name": "pool-1", "from": []string{}}}), "pool-1")
	if hostSecret == "" {
		t.Fatal("PUT /v1/snapshot created no pool-1")
	}
	// A third read and write: the snapshot answers never carry it.
	snapshotDo(scopes, []any{map[string]any{"name": "pool-1", "from": []string{}}})
	var hostLease struct {
		Lease  string `json:"lease"`
		Tokens []struct {
			Token string `json:"token"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(backendDo("POST", "/v1/leases", map[string]any{"scope": "pool/app", "presenters": []string{"pool-1"}}), &hostLease); err != nil {
		t.Fatal(err)
	}
	if len(hostLease.Tokens) != 3 {
		t.Fatalf("lease for pool-1 has %d tokens, want 3", len(hostLease.Tokens))
	}
	for _, tk := range hostLease.Tokens {
		tokens = append(tokens, tk.Token)
	}
	backendDo("POST", "/v1/leases/"+hostLease.Lease+"/renew", nil)
	backendDo("GET", "/v1/leases", nil)
	static1, key1, oauth1 := toks["EXAMPLE_TOKEN"], toks["EXAMPLE_KEY"], toks["OAUTH_TOKEN"]
	if static1 == "" || key1 == "" || oauth1 == "" {
		t.Fatalf("lease of both has envs %v", slices.Sorted(maps.Keys(toks)))
	}

	// A handshake the proxy refuses, with peer text in its ALPN list. The
	// server closes the connection only after it logged, and so counted,
	// the failure; serve's stop writes the counts held back, so the final
	// log has it whatever other denials came before or after.
	refusedHandshake(t, s.proxyAddr, s.proxyPool(t), "canary-alpn")
	for _, args := range [][]string{
		{"client", "list", "-dir", dir},
		{"scope", "show", "-dir", dir, "both"},
		{"profile", "show", "-dir", dir, "example-oauth"},
		{"ca-cert", "-dir", dir},
	} {
		verb(0, "", args...)
	}

	caPEM := s.caPEM(t)
	client := (&apiClient{s: s, name: "laptop", proxySecret: proxySecret}).proxyHTTP(t, caPEM)
	send := func(method, rawURL, header, value string) int {
		t.Helper()
		req, err := http.NewRequest(method, rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		if value != "" {
			req.Header.Set(header, value)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, rawURL, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		responses = append(responses, string(b))
		for _, h := range []http.Header{resp.Header, resp.Trailer} {
			for k, vs := range h {
				responses = append(responses, k+": "+strings.Join(vs, ", "))
			}
		}
		return resp.StatusCode
	}

	// Allowed requests with the three secrets.
	if code := send("GET", itemsURL, "Authorization", "Bearer "+static1); code != http.StatusOK {
		t.Fatalf("static: status %d", code)
	}
	if got, _ := up.lastAuth(); got != "Bearer "+valCanary {
		t.Fatal("upstream did not get the static secret")
	}
	var gotKey atomic.Value
	up.setRespond(func(w http.ResponseWriter, r *http.Request) {
		gotKey.Store(r.Header.Get("X-Api-Key"))
		io.WriteString(w, "ok")
	})
	if code := send("GET", itemsURL, "X-Api-Key", key1); code != http.StatusOK {
		t.Fatalf("X-Api-Key: status %d", code)
	}
	if gotKey.Load() != keyCanary {
		t.Fatal("upstream did not get the X-Api-Key secret")
	}
	up.setRespond(nil)
	if code := send("GET", itemsURL, "Authorization", "Bearer "+oauth1); code != http.StatusOK {
		t.Fatalf("renewable: status %d", code)
	}
	if got, _ := up.lastAuth(); got != "Bearer "+canaryN(31) {
		t.Fatal("upstream did not get the access token")
	}
	// The rotated refresh token is written to the store.
	waitFor(t, "the rotated refresh token on disk", func() bool {
		d, err := store.Load(filepath.Join(dir, "store.enc"), passCanary)
		return err == nil && d.Secrets["example-oauth"].RefreshToken == canaryN(41)
	})

	// Denied requests.
	for _, c := range []struct {
		method, url, header, value string
		want                       int
	}{
		{"POST", itemsURL, "Authorization", "Bearer " + static1, http.StatusForbidden},
		{"GET", "https://api.example.com/admin", "Authorization", "Bearer " + static1, http.StatusForbidden},
		{"GET", itemsURL, "Authorization", "Bearer crz_unknown", http.StatusForbidden},
		{"GET", itemsURL, "Authorization", "Basic " + valCanary, http.StatusForbidden},
		{"GET", itemsURL, "X-Api-Key", static1, http.StatusForbidden},
		{"GET", itemsURL, "Authorization", "Bearer " + key1, http.StatusForbidden},
		{"GET", itemsURL, "", "", http.StatusUnauthorized},
	} {
		if code := send(c.method, c.url, c.header, c.value); code != c.want {
			t.Fatalf("%s %s %s: status %d, want %d", c.method, c.url, c.header, code, c.want)
		}
	}

	// An upstream that echoes the credential back, and one that closes.
	up.setRespond(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization") + r.Header.Get("X-Api-Key")
		w.Header().Set("Trailer", "X-Echo-Trailer")
		w.Header().Set("X-Echo", auth)
		w.Header().Set("WWW-Authenticate", auth)
		io.WriteString(w, "ok")
		w.Header().Set("X-Echo-Trailer", auth)
	})
	send("GET", itemsURL, "Authorization", "Bearer "+static1)
	send("GET", itemsURL, "X-Api-Key", key1)
	send("GET", itemsURL, "Authorization", "Bearer "+oauth1)
	up.setRespond(func(w http.ResponseWriter, r *http.Request) {
		if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
			conn.Close()
		}
	})
	if code := send("GET", itemsURL, "Authorization", "Bearer "+static1); code != http.StatusBadGateway {
		t.Fatalf("upstream closed: status %d", code)
	}
	up.setRespond(nil)

	// The agent refresh stub answers the agent's own token, never the
	// refresh or access token.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	conn, _, resp := rawConnect(t, s, "auth.example.com:443", "Basic "+base64.StdEncoding.EncodeToString([]byte("laptop:"+proxySecret)))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT to the token host: status %d", resp.StatusCode)
	}
	tc := tls.Client(conn, &tls.Config{ServerName: "auth.example.com", RootCAs: pool})
	body := `{"refresh_token":"` + oauth1 + `"}`
	io.WriteString(tc, "POST /oauth/token HTTP/1.1\r\nHost: auth.example.com\r\nContent-Type: application/json\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body)
	r, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatalf("agent refresh stub: read response: %v", err)
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("agent refresh stub: read body: %v", err)
	}
	if !strings.Contains(string(b), oauth1) {
		t.Fatal("the agent refresh stub did not answer the agent's own token")
	}
	responses = append(responses, string(b))
	r.Body.Close()
	tc.Close()

	// credenza run with a child called codex: the adapter's Codex home
	// holds the credenza token only, and run's output, the child's
	// included, carries nothing.
	isolateRun(t)
	asCodexProfile(t, "example-oauth")
	code, rio, rep := runFlow(t, laptop.path, "codex", "", "get,refresh")
	if code != 0 {
		t.Fatalf("run: exit %d, stderr %q", code, rio.errb)
	}
	if len(rep.Flow) != 2 || rep.Flow[0].Status != http.StatusOK || rep.Flow[1].Body != flowOwnToken {
		t.Fatalf("the child's requests: %+v", rep.Flow)
	}
	var codexAuth struct {
		Tokens map[string]string `json:"tokens"`
	}
	if err := json.Unmarshal([]byte(rep.CodexAuth), &codexAuth); err != nil {
		t.Fatal(err)
	}
	if a := codexAuth.Tokens["access_token"]; !strings.HasPrefix(a, "crz_") || codexAuth.Tokens["refresh_token"] != a {
		t.Fatal("the Codex home holds a token that is not the credenza token")
	}
	tokens = append(tokens, codexAuth.Tokens["access_token"], rep.Env["EXAMPLE_TOKEN"], rep.Env["EXAMPLE_KEY"])
	logs = append(logs, rio.out.String(), rio.errb.String())
	clientFiles = append(clientFiles, readFile(t, laptop.path))

	// Owner changes on admin.sock: a refused value, a replacement, and
	// the lists.
	admin(http.StatusBadRequest, "PUT", "/v1/admin/secrets/example-token",
		map[string]any{"value": badCanary + "\r", "hosts": []string{"api.example.com"}, "header": "Authorization", "replace": true})
	admin(http.StatusNoContent, "PUT", "/v1/admin/secrets/example-token",
		map[string]any{"value": rotCanary, "hosts": []string{"api.example.com"}, "header": "Authorization", "replace": true})
	admin(http.StatusOK, "GET", "/v1/admin/secrets", nil)
	admin(http.StatusOK, "GET", "/v1/admin/secrets/status", nil)
	admin(http.StatusOK, "GET", "/v1/admin/profiles", nil)
	admin(http.StatusOK, "GET", "/v1/admin/scopes", nil)
	admin(http.StatusOK, "GET", "/v1/admin/clients", nil)
	verb(0, "", "secret", "status", "-dir", dir)
	if err := json.Unmarshal(api(http.StatusOK, "POST", "/v1/leases", map[string]any{"scope": "both", "envs": []string{"EXAMPLE_TOKEN"}}), &lease); err != nil {
		t.Fatal(err)
	}
	static2 := lease.Tokens[0].Token
	tokens = append(tokens, static2)
	if code := send("GET", itemsURL, "Authorization", "Bearer "+static2); code != http.StatusOK {
		t.Fatalf("after replace: status %d", code)
	}
	if got, _ := up.lastAuth(); got != "Bearer "+rotCanary {
		t.Fatal("after replace: upstream did not get the new value")
	}
	api(http.StatusOK, "DELETE", "/v1/leases/"+lease.Lease, nil)

	client.CloseIdleConnections()
	if code := s.stop(); code != 0 {
		t.Fatalf("stop: exit %d, stderr %q", code, s.io.errb)
	}
	auditText := readFile(t, filepath.Join(dir, "audit.log"))
	for _, want := range []string{`"event":"proxy"`, `"event":"refresh"`, `"event":"secret"`, `"reason":"agent-refresh"`} {
		if !strings.Contains(auditText, want) {
			t.Errorf("audit log lacks %s", want)
		}
	}
	// The hot replacement went through state.Diff to a real audit line.
	if !auditHasDiff(t, auditText, "secret", "~ secret example-token value=changed") {
		t.Errorf("audit log has no secret event with the diff of the replaced value")
	}
	if out := s.io.out.String(); out != "" {
		t.Errorf("serve wrote to stdout: %q", out)
	}
	if n := handshakeCount(s.io.errb.String()); n < 1 {
		t.Fatalf("serve's log counts %d failed handshakes, want at least 1", n)
	}
	if strings.Contains(s.io.errb.String(), "canary-alpn") {
		t.Fatal("serve logged the peer's ALPN text")
	}
	logs = append(logs, s.io.errb.String(), auditText, s.io.out.String())

	values = append(values, ex.values()...)
	if len(ex.values()) < 2 {
		t.Fatal("the token endpoint was never called")
	}
	// The store and its backups hold everything, encrypted: no needle in
	// clear.
	stored := []string{readFile(t, filepath.Join(dir, "store.enc"))}
	backups, err := filepath.Glob(filepath.Join(dir, "backup", "*"))
	if err != nil || len(backups) == 0 {
		t.Fatalf("no backups: %v", err)
	}
	for _, p := range backups {
		stored = append(stored, readFile(t, p))
	}
	for _, c := range []struct {
		what    string
		texts   []string
		needles []string
	}{
		{"log or output", logs, slices.Concat(values, []string{proxySecret, hostSecret}, tokens)},
		{"response", responses, slices.Concat(values, []string{proxySecret, hostSecret})},
		{"PUT /v1/snapshot answer", hostsAnswer, append(slices.Clone(values), proxySecret)},
		{"client file", clientFiles, append(slices.Clone(values), hostSecret)},
		{"Codex home", []string{rep.CodexAuth}, slices.Concat(values, []string{proxySecret, hostSecret})},
		{"store file", stored, slices.Concat(values, []string{proxySecret, hostSecret})},
	} {
		for i, text := range c.texts {
			for _, v := range c.needles {
				if v == "" {
					t.Fatalf("%s needle is empty", c.what)
				}
				if strings.Contains(text, v) {
					t.Errorf("%s %d carries %q:\n%s", c.what, i, v, text)
				}
			}
		}
	}
	if got := stdLog.String(); got != "" {
		t.Errorf("the standard log package was written to:\n%s", got)
	}
}

// auditHasDiff reports whether an audit line of event ev has want as a
// line of its diff.
func auditHasDiff(t *testing.T, auditText, ev, want string) bool {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(auditText), "\n") {
		var e struct {
			Event string `json:"event"`
			Diff  string `json:"diff"`
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		if e.Event == ev && slices.Contains(strings.Split(e.Diff, "\n"), want) {
			return true
		}
	}
	return false
}

// caKeyNeedles are the private keys of the credenza CA and the proxy CA
// in the store of dir: each as PEM, as its base64 body and as raw DER.
func caKeyNeedles(t *testing.T, dir, passphrase string) []string {
	t.Helper()
	d, err := store.Load(filepath.Join(dir, "store.enc"), passphrase)
	if err != nil {
		t.Fatal(err)
	}
	if d.CA == nil || d.ProxyCA == nil {
		t.Fatal("store lacks a CA")
	}
	var out []string
	for _, keyPEM := range []string{d.CA.KeyPEM, d.ProxyCA.KeyPEM} {
		b, _ := pem.Decode([]byte(keyPEM))
		if b == nil {
			t.Fatal("CA key is not PEM")
		}
		out = append(out, keyPEM, base64.StdEncoding.EncodeToString(b.Bytes)[:64], string(b.Bytes))
	}
	return out
}

// refusedHandshake makes a TLS handshake to addr with alpn as its only
// ALPN protocol, which the proxy refuses, and returns once the server
// closed the connection: net/http logs a handshake error before it closes.
func refusedHandshake(t *testing.T, addr string, roots *x509.CertPool, alpn string) {
	t.Helper()
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := tls.Client(raw, &tls.Config{ServerName: "localhost", RootCAs: roots, NextProtos: []string{alpn}})
	if err := c.Handshake(); err == nil {
		t.Fatal("a handshake with an unknown ALPN protocol succeeded")
	}
	raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, raw); err != nil {
		t.Fatalf("the proxy did not close the connection: %v", err)
	}
}

// handshakeCountRE is the failed-handshake count of a summary line.
var handshakeCountRE = regexp.MustCompile(`, tls-handshake ([0-9]+)\) since `)

// handshakeCount is the sum of the failed-handshake counts of the
// unaudited summary lines in log.
func handshakeCount(log string) int {
	n := 0
	for _, m := range handshakeCountRE.FindAllStringSubmatch(log, -1) {
		v, _ := strconv.Atoi(m[1])
		n += v
	}
	return n
}
