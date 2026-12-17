// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package refresh

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/policy"
)

var testNow = time.Unix(1_800_000_000, 0).UTC()

// testJWT builds a three-part token whose body carries exp. The signature
// is a fixed placeholder.
func testJWT(exp time.Time) string {
	enc := base64.RawURLEncoding.EncodeToString
	header := enc([]byte(`{"alg":"none","typ":"JWT"}`))
	body := enc([]byte(fmt.Sprintf(`{"exp":%d}`, exp.Unix())))
	return header + "." + body + ".c2ln"
}

func profileFor(srv *httptest.Server) policy.Profile {
	return policy.Profile{
		TokenURL: srv.URL + "/oauth/token",
		ClientID: "example-client",
		Encoding: "json",
		Extra:    map[string]string{"audience": "example"},
		Scheme:   "Bearer",
		Lifetime: []string{"jwt-exp", "expires_in"},
	}
}

func reply(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

func exchange(t *testing.T, srv *httptest.Server, p policy.Profile) (Result, error) {
	t.Helper()
	hc := srv.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return Exchange(context.Background(), hc, p, "EXAMPLE-REFRESH-1", testNow)
}

func TestExchangeJSONBody(t *testing.T) {
	var gotType, gotAccept, gotMethod string
	var got map[string]string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotType, gotAccept, gotMethod = r.Header.Get("Content-Type"), r.Header.Get("Accept"), r.Method
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &got); err != nil {
			t.Errorf("body is not a JSON object: %v", err)
		}
		reply(200, `{"access_token":"EXAMPLE-ACCESS-1","expires_in":60}`)(w, r)
	}))
	defer srv.Close()

	if _, err := exchange(t, srv, profileFor(srv)); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"grant_type":    "refresh_token",
		"client_id":     "example-client",
		"refresh_token": "EXAMPLE-REFRESH-1",
		"audience":      "example",
	}
	if gotMethod != http.MethodPost || gotType != "application/json" || gotAccept != "application/json" {
		t.Errorf("method %q, Content-Type %q, Accept %q", gotMethod, gotType, gotAccept)
	}
	if len(got) != len(want) {
		t.Errorf("body %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("body[%q] = %q, want %q", k, got[k], v)
		}
	}
}

func TestExchangeFormBody(t *testing.T) {
	var gotType string
	var got url.Values
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotType = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		got, _ = url.ParseQuery(string(b))
		reply(200, `{"access_token":"EXAMPLE-ACCESS-1","expires_in":60}`)(w, r)
	}))
	defer srv.Close()

	p := profileFor(srv)
	p.Encoding = "form"
	if _, err := exchange(t, srv, p); err != nil {
		t.Fatal(err)
	}
	if gotType != "application/x-www-form-urlencoded" {
		t.Errorf("Content-Type %q", gotType)
	}
	want := map[string]string{
		"grant_type":    "refresh_token",
		"client_id":     "example-client",
		"refresh_token": "EXAMPLE-REFRESH-1",
		"audience":      "example",
	}
	if len(got) != len(want) {
		t.Errorf("body %v, want %v", got, want)
	}
	for k, v := range want {
		if got.Get(k) != v {
			t.Errorf("body[%q] = %q, want %q", k, got.Get(k), v)
		}
	}
}

func TestExchangeRotation(t *testing.T) {
	cases := []struct{ name, body, want string }{
		{"rotated", `{"access_token":"EXAMPLE-ACCESS-1","refresh_token":"EXAMPLE-REFRESH-2"}`, "EXAMPLE-REFRESH-2"},
		{"absent", `{"access_token":"EXAMPLE-ACCESS-1"}`, ""},
		{"repeated", `{"access_token":"EXAMPLE-ACCESS-1","refresh_token":"EXAMPLE-REFRESH-1"}`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(reply(200, c.body))
			defer srv.Close()
			res, err := exchange(t, srv, profileFor(srv))
			if err != nil {
				t.Fatal(err)
			}
			if res.RefreshToken != c.want {
				t.Errorf("RefreshToken = %q, want %q", res.RefreshToken, c.want)
			}
			if res.AccessToken != "EXAMPLE-ACCESS-1" {
				t.Errorf("AccessToken = %q", res.AccessToken)
			}
		})
	}
}

func TestLifetimeSources(t *testing.T) {
	cases := []struct {
		name     string
		lifetime []string
		body     string
		want     time.Time
		source   string
	}{
		{"jwt-exp", []string{"jwt-exp", "expires_in"},
			fmt.Sprintf(`{"access_token":%q,"expires_in":60}`, testJWT(testNow.Add(time.Hour))),
			testNow.Add(time.Hour), "jwt-exp"},
		{"expires_in after a token that is not a JWT", []string{"jwt-exp", "expires_in"},
			`{"access_token":"EXAMPLE-ACCESS-1","expires_in":3600}`,
			testNow.Add(time.Hour), "expires_in"},
		{"expires_in as a string", []string{"expires_in"},
			`{"access_token":"EXAMPLE-ACCESS-1","expires_in":"3600"}`,
			testNow.Add(time.Hour), "expires_in"},
		{"expires_in first wins over a JWT", []string{"expires_in", "jwt-exp"},
			fmt.Sprintf(`{"access_token":%q,"expires_in":120}`, testJWT(testNow.Add(time.Hour))),
			testNow.Add(2 * time.Minute), "expires_in"},
		{"expires_in zero gives no value", []string{"expires_in", "30m"},
			`{"access_token":"EXAMPLE-ACCESS-1","expires_in":0}`,
			testNow.Add(30 * time.Minute), "fixed"},
		{"expired JWT falls back to expires_in", []string{"jwt-exp", "expires_in"},
			fmt.Sprintf(`{"access_token":%q,"expires_in":3600}`, testJWT(testNow.Add(-time.Hour))),
			testNow.Add(time.Hour), "expires_in"},
		{"JWT inside the margin falls back to expires_in", []string{"jwt-exp", "expires_in"},
			fmt.Sprintf(`{"access_token":%q,"expires_in":3600}`, testJWT(testNow.Add(time.Minute))),
			testNow.Add(time.Hour), "expires_in"},
		{"expired JWT and no other source gives default", []string{"jwt-exp"},
			fmt.Sprintf(`{"access_token":%q}`, testJWT(testNow.Add(-time.Hour))),
			testNow.Add(DefaultLifetime), "default"},
		{"fixed", []string{"2h"},
			`{"access_token":"EXAMPLE-ACCESS-1","expires_in":60}`,
			testNow.Add(2 * time.Hour), "fixed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(reply(200, c.body))
			defer srv.Close()
			p := profileFor(srv)
			p.Lifetime = c.lifetime
			res, err := exchange(t, srv, p)
			if err != nil {
				t.Fatal(err)
			}
			if !res.Expires.Equal(c.want) || res.Source != c.source {
				t.Errorf("Expires %v Source %q, want %v %q", res.Expires, res.Source, c.want, c.source)
			}
		})
	}
}

func TestLifetimeFallbackDefault(t *testing.T) {
	srv := httptest.NewTLSServer(reply(200, `{"access_token":"EXAMPLE-ACCESS-1"}`))
	defer srv.Close()
	res, err := exchange(t, srv, profileFor(srv))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Expires.Equal(testNow.Add(10*time.Minute)) || res.Source != "default" {
		t.Errorf("Expires %v Source %q", res.Expires, res.Source)
	}
}

func TestExchangePermanent(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		code   string
		text   string
	}{
		{"400 invalid_grant", 400, `{"error":"invalid_grant","error_description":"detail text"}`, "invalid_grant", "refresh refused: status 400 invalid_grant"},
		{"401 no body", 401, ``, "", "refresh refused: status 401"},
		{"400 object code", 400, `{"error":{"code":"refresh_token_reused","message":"detail text"}}`, "refresh_token_reused", "refresh refused: status 400 refresh_token_reused"},
		{"400 code not matching", 400, `{"error":"Bad Thing!"}`, "", "refresh refused: status 400"},
		{"400 code too long", 400, `{"error":"` + strings.Repeat("a", 65) + `"}`, "", "refresh refused: status 400"},
		{"400 not JSON", 400, `<html>detail text</html>`, "", "refresh refused: status 400"},
		{"400 code not allowed", 400, `{"error":"example_canary_code"}`, "", "refresh refused: status 400"},
		{"401 object code not allowed", 401, `{"error":{"code":"example_canary_code"}}`, "", "refresh refused: status 401"},
		{"400 invalid_client", 400, `{"error":"invalid_client"}`, "invalid_client", "refresh refused: status 400 invalid_client"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(reply(c.status, c.body))
			defer srv.Close()
			_, err := exchange(t, srv, profileFor(srv))
			var pe *PermanentError
			if !errors.As(err, &pe) {
				t.Fatalf("error %v is not a *PermanentError", err)
			}
			if pe.Status != c.status || pe.Code != c.code {
				t.Errorf("Status %d Code %q, want %d %q", pe.Status, pe.Code, c.status, c.code)
			}
			if err.Error() != c.text {
				t.Errorf("Error() = %q, want %q", err.Error(), c.text)
			}
		})
	}
}

// transientCases are the responses that are neither a valid 200 nor a
// 400 or 401. Every body carries text that no error may repeat.
func transientCases() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"500": reply(500, `{"error":"server_error","detail":"body-canary-1"}`),
		"429": reply(429, `{"error":"slow_down","detail":"body-canary-1"}`),
		"302": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) },
		"201": reply(201, `{"access_token":"EXAMPLE-ACCESS-1"}`),
		"cut": func(w http.ResponseWriter, _ *http.Request) {
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
		},
		"no access_token":    reply(200, `{"detail":"body-canary-1"}`),
		"empty access_token": reply(200, `{"access_token":""}`),
		"not JSON":           reply(200, `body-canary-1`),
		"control byte":       reply(200, `{"access_token":"a\nb"}`),
		"leading space":      reply(200, `{"access_token":" EXAMPLE-ACCESS-1"}`),
		"trailing space":     reply(200, `{"access_token":"EXAMPLE-ACCESS-1 "}`),
		"access_token wrong": reply(200, `{"access_token":42}`),
		"bad new refresh":    reply(200, "{\"access_token\":\"EXAMPLE-ACCESS-1\",\"refresh_token\":\"\xff\"}"),
	}
}

func TestExchangeTransient(t *testing.T) {
	for name, h := range transientCases() {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(h)
			defer srv.Close()
			_, err := exchange(t, srv, profileFor(srv))
			if err == nil {
				t.Fatal("no error")
			}
			var pe *PermanentError
			if errors.As(err, &pe) {
				t.Errorf("error %v is permanent", err)
			}
		})
	}
}

func TestExchangeNoRedirect(t *testing.T) {
	var second atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		second.Add(1)
		reply(200, `{"access_token":"EXAMPLE-ACCESS-1"}`)(w, r)
	}))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	// The client must come from NewHTTPClient for the redirect rule; only
	// its roots are swapped for the test servers'.
	hc := NewHTTPClient()
	hc.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec // test servers only
	_, err := Exchange(context.Background(), hc, profileFor(srv), "EXAMPLE-REFRESH-1", testNow)
	if err == nil {
		t.Fatal("no error for a 307")
	}
	if n := second.Load(); n != 0 {
		t.Errorf("redirect target got %d requests", n)
	}
}

func TestNewHTTPClient(t *testing.T) {
	hc := NewHTTPClient()
	tr, ok := hc.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport is %T", hc.Transport)
	}
	if hc.Timeout != 30*time.Second {
		t.Errorf("Timeout = %v", hc.Timeout)
	}
	if tr.Proxy != nil {
		t.Error("Proxy is set")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 || tr.TLSClientConfig.RootCAs != nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Errorf("TLS config %+v", tr.TLSClientConfig)
	}
	if hc.CheckRedirect == nil || !errors.Is(hc.CheckRedirect(nil, nil), http.ErrUseLastResponse) {
		t.Error("redirects are followed")
	}
}

func TestExchangeResponseCap(t *testing.T) {
	big := `{"access_token":"EXAMPLE-ACCESS-1","pad":"` + strings.Repeat("x", 1<<20) + `"}`
	srv := httptest.NewTLSServer(reply(200, big))
	defer srv.Close()
	_, err := exchange(t, srv, profileFor(srv))
	if err == nil {
		t.Fatal("no error for a 1 MiB body")
	}
	var pe *PermanentError
	if errors.As(err, &pe) {
		t.Errorf("error %v is permanent", err)
	}

	// A 400 with an oversized body is transient too.
	srv2 := httptest.NewTLSServer(reply(400, `{"error":"invalid_grant","pad":"`+strings.Repeat("x", 1<<20)+`"}`))
	defer srv2.Close()
	_, err = exchange(t, srv2, profileFor(srv2))
	if err == nil || errors.As(err, &pe) {
		t.Errorf("oversized 400: %v", err)
	}
}

func TestExchangeErrorsCarryNoValues(t *testing.T) {
	cases := transientCases()
	cases["400"] = reply(400, `{"error":"invalid_grant","error_description":"body-canary-1 EXAMPLE-REFRESH-1"}`)
	cases["401"] = reply(401, `body-canary-1 EXAMPLE-REFRESH-1`)
	cases["echo"] = func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		reply(500, string(b))(w, r)
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(h)
			defer srv.Close()
			_, err := exchange(t, srv, profileFor(srv))
			if err == nil {
				t.Fatal("no error")
			}
			for _, bad := range []string{"EXAMPLE-REFRESH-1", "body-canary-1", "EXAMPLE-ACCESS-1"} {
				if strings.Contains(err.Error(), bad) {
					t.Errorf("error %q contains %q", err, bad)
				}
			}
		})
	}
}

func TestExchangeRefreshTokenAnyUTF8(t *testing.T) {
	srv := httptest.NewTLSServer(reply(200, `{"access_token":"EXAMPLE-ACCESS-1","refresh_token":" EXAMPLE-REFRESH-2\n "}`))
	defer srv.Close()
	res, err := exchange(t, srv, profileFor(srv))
	if err != nil {
		t.Fatal(err)
	}
	if res.RefreshToken != " EXAMPLE-REFRESH-2\n " {
		t.Errorf("RefreshToken = %q", res.RefreshToken)
	}
}

func TestExchangeNilClient(t *testing.T) {
	srv := httptest.NewTLSServer(reply(200, `{"access_token":"EXAMPLE-ACCESS-1"}`))
	defer srv.Close()
	if _, err := Exchange(context.Background(), nil, profileFor(srv), "EXAMPLE-REFRESH-1", testNow); err == nil {
		t.Fatal("no error for a nil client")
	}
}

func TestExchangeRefusesNonHTTPS(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		reply(200, `{"access_token":"EXAMPLE-ACCESS-1"}`)(w, r)
	}))
	defer srv.Close()
	for _, u := range []string{srv.URL + "/oauth/token", "", "ftp://example.com/x", "://bad"} {
		p := policy.Profile{ClientID: "example-client", Encoding: "json", Scheme: "Bearer", Lifetime: []string{"expires_in"}, TokenURL: u}
		_, err := Exchange(context.Background(), srv.Client(), p, "EXAMPLE-REFRESH-1", testNow)
		if err == nil {
			t.Errorf("no error for %q", u)
		} else if strings.Contains(err.Error(), "EXAMPLE-REFRESH-1") {
			t.Errorf("error carries the token: %v", err)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("server got %d requests", n)
	}
}

// rawTLSServer answers every connection with the given bytes, whatever the
// request, and returns a profile for it and a client that trusts it.
func rawTLSServer(t *testing.T, reply string) (policy.Profile, *http.Client) {
	t.Helper()
	cert := httptest.NewUnstartedServer(nil)
	cert.StartTLS()
	cfg := &tls.Config{Certificates: cert.TLS.Certificates, MinVersion: tls.VersionTLS12}
	hc := cert.Client()
	cert.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				c.Read(buf)
				io.WriteString(c, reply)
			}()
		}
	}()
	return policy.Profile{
		TokenURL: "https://" + ln.Addr().String() + "/oauth/token",
		ClientID: "example-client", Encoding: "json", Scheme: "Bearer", Lifetime: []string{"expires_in"},
	}, hc
}

func TestExchangeMalformedStatusLineCarriesNoText(t *testing.T) {
	for _, line := range []string{
		"HTTP/1.1 body-canary-1\r\n\r\n",
		"HTTP/1.1 200 OK\r\nbody-canary-1\r\n\r\n",
		"body-canary-1 EXAMPLE-REFRESH-1\r\n\r\n",
		"HTTP/1.1 99999 body-canary-1\r\n\r\n",
	} {
		p, hc := rawTLSServer(t, line)
		_, err := Exchange(context.Background(), hc, p, "EXAMPLE-REFRESH-1", testNow)
		if err == nil {
			t.Fatalf("%q: no error", line)
		}
		for _, bad := range []string{"canary", "EXAMPLE-REFRESH-1"} {
			if strings.Contains(err.Error(), bad) {
				t.Errorf("%q: error %q contains %q", line, err, bad)
			}
		}
		if err.Error() != "refresh: request failed" {
			t.Errorf("%q: error %q", line, err)
		}
	}
}

func TestExchangeTransportErrorTexts(t *testing.T) {
	// timeout: the server never answers
	hang := make(chan struct{})
	slow := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hang }))
	// the certificate step below makes the server log a handshake error
	slow.Config.ErrorLog = log.New(io.Discard, "", 0)
	slow.StartTLS()
	defer slow.Close()
	defer close(hang)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := Exchange(ctx, slow.Client(), profileFor(slow), "EXAMPLE-REFRESH-1", testNow)
	if err == nil || err.Error() != "refresh: request timed out: context deadline exceeded" || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("timeout: %v", err)
	}

	// canceled
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	_, err = Exchange(ctx2, slow.Client(), profileFor(slow), "EXAMPLE-REFRESH-1", testNow)
	if err == nil || err.Error() != "refresh: request canceled: context canceled" || !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}

	// client timeout without a context deadline
	short := slow.Client()
	short.Timeout = 50 * time.Millisecond
	_, err = Exchange(context.Background(), short, profileFor(slow), "EXAMPLE-REFRESH-1", testNow)
	if err == nil || !strings.HasPrefix(err.Error(), "refresh: request timed out") {
		t.Errorf("client timeout: %v", err)
	}

	// certificate rejected: system roots do not know the test CA
	_, err = Exchange(context.Background(), NewHTTPClient(), profileFor(slow), "EXAMPLE-REFRESH-1", testNow)
	if err == nil || err.Error() != "refresh: certificate rejected" {
		t.Errorf("certificate: %v", err)
	}

	// connection failed: nothing listens
	dead := httptest.NewTLSServer(nil)
	p := profileFor(dead)
	dead.Close()
	_, err = Exchange(context.Background(), NewHTTPClient(), p, "EXAMPLE-REFRESH-1", testNow)
	if err == nil || err.Error() != "refresh: connection failed" {
		t.Errorf("connection: %v", err)
	}
}

func TestTransportErrorMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"dns", &net.DNSError{Err: "body-canary-1", Name: "credenza-host.invalid"}, "refresh: name resolution failed"},
		{"dns timeout", &net.DNSError{Err: "x", IsTimeout: true}, "refresh: request timed out"},
		{"dial", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("body-canary-1")}, "refresh: connection failed"},
		{"read", &net.OpError{Op: "read", Net: "tcp", Err: errors.New("body-canary-1")}, "refresh: request failed"},
		{"other", errors.New("body-canary-1"), "refresh: request failed"},
	}
	for _, c := range cases {
		if got := transportError(c.err).Error(); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
