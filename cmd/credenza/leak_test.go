// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dantoac/credenza/internal/store"
)

// stdLog records everything written to the standard log package outside
// serve, which is where a server or ReverseProxy with a nil ErrorLog
// would write.
var stdLog = &lockedBuffer{}

func init() { log.SetOutput(stdLog) }

// TestSecretNeverLeaks runs one full session with canary values and
// checks every output: no secret value, refresh or access token,
// passphrase or proxy secret in a log, an admin answer or a proxy answer,
// and no minted token in a log.
func TestSecretNeverLeaks(t *testing.T) {
	const (
		passCanary = "canary-10-EXAMPLE passphrase"
		valCanary  = "canary-11-EXAMPLE-NOT-A-SECRET"
		rotCanary  = "canary-12-EXAMPLE-NOT-A-SECRET"
		badCanary  = "canary-13-EXAMPLE-NOT-A-SECRET"
	)
	// The fake token endpoint's values start with these.
	secrets := []string{passCanary, valCanary, rotCanary, badCanary, "EXAMPLE-REFRESH-", "EXAMPLE-ACCESS-"}
	var logs, responses, tokens []string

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
	sio := newServeIO(passCanary, time.Now)
	sio.exchange = (&fakeExchange{}).exchange
	s := launch(t, dir, sio)
	admin := func(want int, method, path string, body any) {
		t.Helper()
		code, out := s.admin(t, method, path, body)
		responses = append(responses, string(out))
		if code != want {
			t.Fatalf("%s %s: status %d, want %d; body %s", method, path, code, want, out)
		}
	}
	// The owner verbs: the value goes in by a pipe, a failed replace
	// carries a bad value, and nothing of either reaches their output.
	for _, c := range []struct {
		want  int
		stdin string
		args  []string
	}{
		{0, valCanary + "\n", []string{"secret", "add", "-dir", dir, "-host", "api.example.com", "example-token"}},
		{1, valCanary + "\n", []string{"secret", "add", "-dir", dir, "-host", "api.example.org", "other-token"}},
		{1, badCanary + "\x00\n", []string{"secret", "add", "-dir", dir, "-replace", "-host", "api.example.com", "example-token"}},
		{0, "", []string{"secret", "list", "-dir", dir}},
	} {
		f := credenzaIn(t, c.want, c.stdin, c.args...)
		logs = append(logs, f.out.String(), f.errb.String())
	}
	admin(http.StatusNoContent, "PUT", "/v1/admin/scopes/laptop-dev", exampleScope)
	s.renewableSetup(t)
	admin(http.StatusNoContent, "PUT", "/v1/admin/scopes/both", map[string]any{"grants": []map[string]any{
		exampleScope["grants"].([]map[string]any)[0], oauthScope["grants"].([]map[string]any)[0],
	}})
	laptop := s.enroll(t, "laptop", map[string]any{"perms": []string{"mint", "proxy"}, "mint": []string{"both"}})
	secrets = append(secrets, laptop.proxySecret)
	secrets = append(secrets, caKeyNeedles(t, dir, s.io.pass)...)
	// A handshake the proxy refuses, with peer text in its ALPN list. The
	// server closes the connection only after it logged, and so counted,
	// the failure; serve's stop writes the counts held back, so the final
	// log has it whatever other denials came before or after.
	refusedHandshake(t, s.proxyAddr, s.proxyPool(t), "canary-alpn")
	for _, args := range [][]string{
		{"client", "list", "-dir", dir},
		{"scope", "show", "-dir", dir, "both"},
		{"ca-cert", "-dir", dir},
	} {
		f := credenzaIn(t, 0, "", args...)
		logs = append(logs, f.out.String(), f.errb.String())
	}

	toks := laptop.lease(t, "both")
	for _, v := range toks {
		tokens = append(tokens, v)
	}
	static1, oauth1 := toks["EXAMPLE_TOKEN"], toks["OAUTH_TOKEN"]
	caPEM := s.caPEM(t)
	client := laptop.proxyHTTP(t, caPEM)
	send := func(method, rawURL, auth string) int {
		t.Helper()
		req, err := http.NewRequest(method, rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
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

	// Allowed requests with both secrets.
	if code := send("GET", itemsURL, "Bearer "+static1); code != http.StatusOK {
		t.Fatalf("static: status %d", code)
	}
	if got, _ := up.lastAuth(); got != "Bearer "+valCanary {
		t.Fatal("upstream did not get the static secret")
	}
	if code := send("GET", itemsURL, "Bearer "+oauth1); code != http.StatusOK {
		t.Fatalf("renewable: status %d", code)
	}
	if got, _ := up.lastAuth(); got != "Bearer EXAMPLE-ACCESS-1" {
		t.Fatal("upstream did not get the access token")
	}

	// Denied requests.
	for _, c := range []struct {
		method, url, auth string
		want              int
	}{
		{"POST", itemsURL, "Bearer " + static1, http.StatusForbidden},
		{"GET", "https://api.example.com/admin", "Bearer " + static1, http.StatusForbidden},
		{"GET", itemsURL, "Bearer crz_unknown", http.StatusForbidden},
		{"GET", itemsURL, "Basic " + valCanary, http.StatusForbidden},
		{"GET", itemsURL, "", http.StatusUnauthorized},
	} {
		if code := send(c.method, c.url, c.auth); code != c.want {
			t.Fatalf("%s %s: status %d, want %d", c.method, c.url, code, c.want)
		}
	}

	// An upstream that echoes the credential back, and one that closes.
	up.setRespond(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Trailer", "X-Echo-Trailer")
		w.Header().Set("X-Echo", auth)
		w.Header().Set("WWW-Authenticate", auth)
		io.WriteString(w, "ok")
		w.Header().Set("X-Echo-Trailer", auth)
	})
	send("GET", itemsURL, "Bearer "+static1)
	send("GET", itemsURL, "Bearer "+oauth1)
	up.setRespond(func(w http.ResponseWriter, r *http.Request) {
		if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
			conn.Close()
		}
	})
	if code := send("GET", itemsURL, "Bearer "+static1); code != http.StatusBadGateway {
		t.Fatalf("upstream closed: status %d", code)
	}
	up.setRespond(nil)

	// The agent refresh stub answers the agent's own token, never the
	// refresh token.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	conn, _, resp := rawConnect(t, s, "auth.example.com:443", laptop.proxyAuth())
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
	responses = append(responses, string(b))
	r.Body.Close()
	tc.Close()

	// Owner changes on admin.sock: a refused value, a replacement, and
	// the lists.
	admin(http.StatusBadRequest, "PUT", "/v1/admin/secrets/example-token",
		map[string]any{"value": badCanary + "\r", "hosts": []string{"api.example.com"}, "header": "Authorization", "replace": true})
	admin(http.StatusNoContent, "PUT", "/v1/admin/secrets/example-token",
		map[string]any{"value": rotCanary, "hosts": []string{"api.example.com"}, "header": "Authorization", "replace": true})
	admin(http.StatusOK, "GET", "/v1/admin/secrets", nil)
	admin(http.StatusOK, "GET", "/v1/admin/secrets/status", nil)
	admin(http.StatusOK, "GET", "/v1/admin/clients", nil)
	static2 := laptop.lease(t, "both")["EXAMPLE_TOKEN"]
	tokens = append(tokens, static2)
	if code := send("GET", itemsURL, "Bearer "+static2); code != http.StatusOK {
		t.Fatalf("after replace: status %d", code)
	}
	if got, _ := up.lastAuth(); got != "Bearer "+rotCanary {
		t.Fatal("after replace: upstream did not get the new value")
	}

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
	for i, text := range logs {
		for _, v := range append(secrets, tokens...) {
			if strings.Contains(text, v) {
				t.Errorf("log or output %d carries %q:\n%s", i, v, text)
			}
		}
	}
	for i, text := range responses {
		for _, v := range secrets {
			if strings.Contains(text, v) {
				t.Errorf("response %d carries %q:\n%s", i, v, text)
			}
		}
	}
	if got := stdLog.String(); got != "" {
		t.Errorf("the standard log package was written to:\n%s", got)
	}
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
