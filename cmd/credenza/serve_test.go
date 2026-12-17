// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/refresh"
	"github.com/dantoac/credenza/v4/internal/sign"
	"github.com/dantoac/credenza/v4/internal/store"
)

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
	if got := sio.errb.String(); got != "credenza: no server identity in store (a store made by credenza init has one)\n" {
		t.Fatalf("stderr %q", got)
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
	if n := sio.prompts.Load(); n != 1 {
		t.Fatalf("prompted %d times, want 1", n)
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
	if _, _, resp := rawConnect(t, s, "api.example.com:443", ""); resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("CONNECT without Proxy-Authorization: status %d", resp.StatusCode)
	}

	// client rm closes the client's open tunnel and API connection: serve
	// gave both servers to the service as closers.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(s.caPEM(t))
	conn, _, resp := rawConnect(t, s, "api.example.com:443", laptop.proxyAuth())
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
	conn, _, resp := rawConnect(t, s, "auth.example.com:443", laptop.proxyAuth())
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
	editor := s.enroll(t, "laptop", map[string]any{
		"perms": []string{"scopes", "hosts"}, "scope_prefix": "pool/", "scope_secrets": []string{"example-token"}, "host_prefix": "pool-",
	})
	write := editor.precondition(t)
	write["scopes"], write["hosts"], write["plan_hash"] = map[string]any{"pool/app": exampleScope}, []any{}, examplePlanHash
	unlock, err := store.Lock(filepath.Join(dir, "store.enc"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	code, out := s.admin(t, "PUT", "/v1/admin/secrets/other-token", staticSecret)
	if code != http.StatusServiceUnavailable || string(out) != `{"error":"credenza: store is locked by another credenza process; retry"}`+"\n" {
		t.Fatalf("admin write: status %d, body %s", code, out)
	}
	code, out = editor.do(t, "PUT", "/v1/snapshot", write)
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
	// Refused before the prompt: a second serve waiting for a passphrase
	// would hold the store lock and stop the first one's saves.
	if n := sio.prompts.Load(); n != 0 {
		t.Fatalf("second serve prompted %d times", n)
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
	// The default hint is the fixed text "credenza serve": no state dir,
	// no flag values, whatever the command line held.
	for i, c := range []struct {
		extra []string
		want  string
	}{
		{nil, "credenza serve"},
		{[]string{"-max-self", "12h", "-backup-keep", "5"}, "credenza serve"},
		{[]string{"-unlock-hint", "ssh credenza-host"}, "ssh credenza-host"},
	} {
		s := launchArgs(t, append(serveArgs(dir), c.extra...), newServeIO(pass, time.Now))
		laptop := s.enroll(t, "laptop-"+strconv.Itoa(i), map[string]any{"perms": []string{"proxy"}})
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
		if strings.Contains(string(out), dir) {
			t.Fatalf("self %s holds the state dir", out)
		}
		if code := s.stop(); code != 0 {
			t.Fatalf("stop: exit %d", code)
		}
	}
}

// inStateApply reports whether the caller runs inside state.State.Apply,
// whose work is done by ApplyGen.
func inStateApply() bool {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	for {
		f, more := frames.Next()
		if strings.HasSuffix(f.Function, "/internal/state.(*State).ApplyGen") {
			return true
		}
		if !more {
			return false
		}
	}
}

// An owner write in flight when serve is told to stop is saved and
// audited before the audit log closes.
func TestServeStopWaitsForAdminWrite(t *testing.T) {
	dir := setupDir(t)
	held, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	// Apply reads the clock after its save, to name the backup: the
	// write is held there, saved and not yet audited. Armed once serve is
	// ready: its start saves the proxy CA with Apply.
	var armed atomic.Bool
	now := func() time.Time {
		if armed.Load() && inStateApply() {
			once.Do(func() {
				close(held)
				<-release
			})
		}
		return time.Now()
	}
	s := launch(t, dir, newServeIO(pass, now))
	armed.Store(true)

	type result struct {
		code int
		err  error
	}
	wrote := make(chan result, 1)
	go func() {
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", s.adminSk)
		}}
		defer tr.CloseIdleConnections()
		raw, _ := json.Marshal(staticSecret)
		r, err := http.NewRequest("PUT", "http://credenza-host/v1/admin/secrets/example-token", bytes.NewReader(raw))
		if err != nil {
			wrote <- result{err: err}
			return
		}
		resp, err := (&http.Client{Transport: tr}).Do(r)
		if err != nil {
			wrote <- result{err: err}
			return
		}
		resp.Body.Close()
		wrote <- result{code: resp.StatusCode}
	}()
	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("the admin write did not reach Apply")
	}

	stopped := make(chan int, 1)
	go func() { stopped <- s.stop() }()
	// Closing the admin listener removes the socket file: serve is
	// stopping while the write is still held.
	waitFor(t, "admin socket removed", func() bool {
		_, err := os.Lstat(s.adminSk)
		return errors.Is(err, os.ErrNotExist)
	})
	close(release)
	if code := <-stopped; code != 0 {
		t.Fatalf("stop: exit %d, stderr %q", code, s.io.errb)
	}
	if r := <-wrote; r.err != nil || r.code/100 != 2 {
		t.Fatalf("admin write: status %d, error %v", r.code, r.err)
	}
	for _, line := range strings.Split(readFile(t, filepath.Join(dir, "audit.log")), "\n") {
		if strings.Contains(line, `"event":"secret"`) && strings.Contains(line, `"secret":"example-token"`) && strings.Contains(line, `"decision":"allow"`) {
			return
		}
	}
	t.Fatalf("audit log lacks the held write; stderr %q", s.io.errb)
}

// TestServeStopWaitsForRenewal: a renewal holds a refresh token the
// endpoint may have seen when serve stops. Serve waits in Manager.Close
// for its rotation to reach the store and for its audit line, and only
// then closes the audit log.
func TestServeStopWaitsForRenewal(t *testing.T) {
	dir := setupDir(t)
	newUpstream(t)
	ex := &fakeExchange{}
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	var once sync.Once
	sio := newServeIO(pass, time.Now)
	sio.exchange = func(ctx context.Context, p policy.Profile, refreshToken string, now time.Time) (refresh.Result, error) {
		once.Do(func() {
			close(entered)
			<-release
		})
		return ex.exchange(ctx, p, refreshToken, now)
	}
	s := launch(t, dir, sio)
	// Registered after launch: cleanups run last first, so a failed wait
	// frees the held exchange before the harness stops serve.
	t.Cleanup(unblock)
	s.renewableSetup(t)
	laptop := s.enroll(t, "laptop", renewableLaptopSpec())
	tok := laptop.lease(t, "oauth-dev")["OAUTH_TOKEN"]

	// The first use starts the renewal; the request waits for it and its
	// outcome after the stop does not matter here.
	c := laptop.proxyHTTP(t, s.caPEM(t))
	go func() {
		r, err := http.NewRequest("GET", itemsURL, nil)
		if err != nil {
			return
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		if resp, err := c.Do(r); err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the request did not start a renewal")
	}

	stopped := make(chan int, 1)
	go func() { stopped <- s.stop() }()
	// Serve is stopping with the exchange held: it must be waiting in
	// Manager.Close, not gone.
	exited, code := false, 0
	waitFor(t, "serve waiting in Manager.Close", func() bool {
		select {
		case code = <-stopped:
			exited = true
			return true
		default:
		}
		buf := make([]byte, 1<<20)
		return bytes.Contains(buf[:runtime.Stack(buf, true)], []byte("refresh.(*Manager).Close("))
	})
	if exited {
		t.Fatalf("serve exited (code %d) while a renewal was in progress", code)
	}
	unblock()
	if code := <-stopped; code != 0 {
		t.Fatalf("stop: exit %d, stderr %q", code, s.io.errb)
	}
	if got := storedRefresh(t, dir, "example-oauth"); got != "EXAMPLE-REFRESH-2" {
		t.Fatalf("stored refresh token %q, want the rotated one", got)
	}
	for _, line := range strings.Split(readFile(t, filepath.Join(dir, "audit.log")), "\n") {
		if strings.Contains(line, `"event":"refresh"`) && strings.Contains(line, `"secret":"example-oauth"`) &&
			strings.Contains(line, `"decision":"allow"`) && strings.Contains(line, "rotated=yes") {
			return
		}
	}
	t.Fatalf("audit log lacks the renewal; stderr %q", s.io.errb)
}
