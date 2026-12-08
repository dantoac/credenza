// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"net/url"
	"strings"
	"testing"
)

// doc returns a one-grant scope with the given grant fields (raw JSON
// members) replacing the defaults of the same name.
func doc(fields map[string]string) string {
	g := map[string]string{
		"env":    `"EXAMPLE_TOKEN"`,
		"secret": `"example-token"`,
		"ttl":    `"1h"`,
		"allow":  `[{"host": "api.example.com", "methods": ["GET"], "paths": ["/x/"]}]`,
	}
	for k, v := range fields {
		g[k] = v
	}
	var members []string
	for _, k := range []string{"env", "secret", "ttl", "token_prefix", "allow"} {
		if v, ok := g[k]; ok {
			members = append(members, `"`+k+`": `+v)
		}
	}
	return `{"grants": [{` + strings.Join(members, ", ") + `}]}`
}

// rule returns a one-rule allow list with the given raw JSON members.
func rule(host, methods, paths string) string {
	return `[{"host": ` + host + `, "methods": ` + methods + `, "paths": ` + paths + `}]`
}

func TestParseScopeRejectsGrant(t *testing.T) {
	okHost, okMethods, okPaths := `"api.example.com"`, `["GET"]`, `["/x/"]`
	tests := []struct {
		name, doc, want string
	}{
		{"unknown field", `{"hosts": [], "grants": []}`, `"hosts"`},
		{"case-variant key", doc(map[string]string{"allow": `[{"host": "api.example.com", "methods": ["GET"], "paths": ["/x/"], "Paths": ["/"]}]`}), `"Paths"`},
		{"duplicate key", doc(map[string]string{"allow": `[{"host": "api.example.com", "methods": ["GET"], "paths": ["/x/"], "paths": ["/"]}]`}), "duplicate"},
		{"trailing data", doc(nil) + ` {}`, "after top-level value"},
		{"env lowercase", doc(map[string]string{"env": `"gh_token"`}), `grants[0].env`},
		{"duplicate env", `{"grants": [` +
			`{"env": "A", "secret": "s", "ttl": "1h", "allow": ` + rule(okHost, okMethods, okPaths) + `},` +
			`{"env": "A", "secret": "t", "ttl": "1h", "allow": ` + rule(okHost, okMethods, okPaths) + `}]}`,
			`grants[1].env`},
		{"secret uppercase", doc(map[string]string{"secret": `"Bad"`}), `grants[0].secret`},
		{"ttl zero", doc(map[string]string{"ttl": `"0s"`}), `grants[0].ttl: must be > 0 and <= 24h`},
		{"ttl 25h", doc(map[string]string{"ttl": `"25h"`}), `grants[0].ttl: must be > 0 and <= 24h`},
		{"ttl negative", doc(map[string]string{"ttl": `"-1h"`}), `grants[0].ttl`},
		{"ttl abc", doc(map[string]string{"ttl": `"abc"`}), `grants[0].ttl`},
		{"token_prefix space", doc(map[string]string{"token_prefix": `"a b"`}), `grants[0].token_prefix`},
		{"token_prefix too long", doc(map[string]string{"token_prefix": `"` + strings.Repeat("a", 33) + `"`}), `grants[0].token_prefix`},
		{"empty allow", doc(map[string]string{"allow": `[]`}), `grants[0].allow`},
		{"host uppercase", doc(map[string]string{"allow": rule(`"API.example.com"`, okMethods, okPaths)}), `grants[0].allow[0].host`},
		{"host with port", doc(map[string]string{"allow": rule(`"api.example.com:443"`, okMethods, okPaths)}), `allow[0].host`},
		{"host without dot", doc(map[string]string{"allow": rule(`"localhost"`, okMethods, okPaths)}), `allow[0].host`},
		{"host IPv4 literal", doc(map[string]string{"allow": rule(`"192.0.2.6"`, okMethods, okPaths)}), `allow[0].host`},
		{"method CONNECT", doc(map[string]string{"allow": rule(okHost, `["GET", "CONNECT"]`, okPaths)}), `grants[0].allow[0].methods[1]`},
		{"method lowercase", doc(map[string]string{"allow": rule(okHost, `["get"]`, okPaths)}), `allow[0].methods[0]`},
		{"empty methods", doc(map[string]string{"allow": rule(okHost, `[]`, okPaths)}), `allow[0].methods`},
		{"empty paths", doc(map[string]string{"allow": rule(okHost, okMethods, `[]`)}), `allow[0].paths`},
		{"path relative", doc(map[string]string{"allow": rule(okHost, okMethods, `["repos/x"]`)}), `grants[0].allow[0].paths[0]`},
		{"path dotdot", doc(map[string]string{"allow": rule(okHost, okMethods, `["/ok/", "/a/../b"]`)}), `allow[0].paths[1]`},
		{"path dot", doc(map[string]string{"allow": rule(okHost, okMethods, `["/a/./b"]`)}), `allow[0].paths[0]`},
		{"path trailing dotdot", doc(map[string]string{"allow": rule(okHost, okMethods, `["/a/.."]`)}), `allow[0].paths[0]`},
		{"path double slash", doc(map[string]string{"allow": rule(okHost, okMethods, `["/a//b"]`)}), `allow[0].paths[0]`},
		{"path query", doc(map[string]string{"allow": rule(okHost, okMethods, `["/a?b"]`)}), `allow[0].paths[0]`},
		{"path fragment", doc(map[string]string{"allow": rule(okHost, okMethods, `["/a#b"]`)}), `allow[0].paths[0]`},
		{"path percent", doc(map[string]string{"allow": rule(okHost, okMethods, `["/a%2Fb"]`)}), `allow[0].paths[0]`},
		{"path backslash", doc(map[string]string{"allow": rule(okHost, okMethods, `["/a\\b"]`)}), `allow[0].paths[0]`},
		{"path semicolon", doc(map[string]string{"allow": rule(okHost, okMethods, `["/a;b"]`)}), `allow[0].paths[0]`},
		{"path control", doc(map[string]string{"allow": rule(okHost, okMethods, `["/a\u0000b"]`)}), `allow[0].paths[0]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sc, err := ParseScope([]byte(tt.doc))
			if err == nil {
				t.Fatalf("ParseScope succeeded (%+v), want error containing %q", sc, tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
			if !strings.HasPrefix(err.Error(), "policy: ") {
				t.Errorf("error %q lacks the policy: prefix", err)
			}
		})
	}
}

func TestParseScopeAcceptsBoundaries(t *testing.T) {
	tests := []struct {
		name string
		doc  string
	}{
		{"ttl 24h", doc(map[string]string{"ttl": `"24h"`})},
		{"ttl 1ns", doc(map[string]string{"ttl": `"1ns"`})},
		{"token_prefix 32", doc(map[string]string{"token_prefix": `"` + strings.Repeat("a", 32) + `"`})},
		{"env 64", doc(map[string]string{"env": `"_` + strings.Repeat("A", 63) + `"`})},
		{"root prefix path", doc(map[string]string{"allow": rule(`"api.example.com"`, `["GET"]`, `["/"]`)})},
		{"all methods", doc(map[string]string{"allow": rule(`"a.b"`, `["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]`, `["/x"]`)})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseScope([]byte(tt.doc)); err != nil {
				t.Errorf("ParseScope: %v", err)
			}
		})
	}
}

func TestRuleAllows(t *testing.T) {
	r := Rule{Host: "api.example.com", Methods: []string{"GET", "POST"}, Paths: []string{"/repos/example/app/", "/repos/example/app", "/graphql"}}
	cases := []struct {
		host, method, path string
		want               bool
	}{
		{"api.example.com", "GET", "/repos/example/app/pulls", true},
		{"api.example.com", "GET", "/repos/example/app", true},
		{"api.example.com", "POST", "/graphql", true},
		{"api.example.com", "GET", "/repos/example/app-evil/pulls", false},
		{"api.example.com", "GET", "/repos/example/appx", false},
		{"api.example.com", "GET", "/graphql/x", false},
		{"api.example.com", "DELETE", "/repos/example/app/pulls", false},
		{"example.com", "GET", "/repos/example/app/pulls", false},
	}
	for _, c := range cases {
		if got := r.Allows(c.host, c.method, c.path); got != c.want {
			t.Errorf("Allows(%q, %q, %q) = %v, want %v", c.host, c.method, c.path, got, c.want)
		}
	}
}

func TestCleanRequestPath(t *testing.T) {
	tests := []struct {
		raw  string
		want bool
	}{
		{"/a/b", true},
		{"/a/b/", true},
		{"/a/b?x=..", true},
		{"/a/../b", false},
		{"/a/%2e%2e/b", false},
		{"/a/%2E%2E", false},
		{"/a%2Fb", false},
		{"/a%2fb", false},
		{"/a%5cb", false},
		{"/a%5Cb", false},
		{"/a//b", false},
		{"/./a", false},
		{"/a/.", false},
		{"/a/..;/b", false},
		{"/a/%252e%252e/b", false},
		{"/a/%252F/b", false},
		{"/a/..%00/b", false},
		{"/a/%7F", false},
		{"/a/b%20c", true},
		{"", false},
	}
	for _, tt := range tests {
		u, err := url.Parse("https://h" + tt.raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tt.raw, err)
		}
		got, ok := CleanRequestPath(u)
		if ok != tt.want {
			t.Errorf("CleanRequestPath(%q) ok = %v, want %v", tt.raw, ok, tt.want)
		}
		if ok && got != u.Path {
			t.Errorf("CleanRequestPath(%q) = %q, want %q", tt.raw, got, u.Path)
		}
	}
	// Build the URL directly so the decoded path holds a raw backslash.
	if _, ok := CleanRequestPath(&url.URL{Path: `/a\b`}); ok {
		t.Error(`CleanRequestPath(/a\b) ok = true, want false`)
	}
}

func TestValidHost(t *testing.T) {
	tests := []struct {
		s    string
		want bool
	}{
		{"api.example.com", true},
		{"example.com", true},
		{"a-b.c9.io", true},
		{"API.example.com", false},
		{"api.example.com:443", false},
		{"localhost", false},
		{"192.0.2.6", false},
		{"127.1", false},
		{"1.2.3", false},
		{"a.b1", true},
		{"::1", false},
		{"[::1]", false},
		{"example.com.", false},
		{".example.com", false},
		{"a..b", false},
		{"-a.com", false},
		{"a-.com", false},
		{"a_b.com", false},
		{"*.example.com", false},
		{strings.Repeat("a", 64) + ".com", false},
		{strings.Repeat("a", 63) + ".com", true},
		{strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 61), true},  // 253 bytes
		{strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 62), false}, // 254 bytes
		{"", false},
	}
	for _, tt := range tests {
		if got := ValidHost(tt.s); got != tt.want {
			t.Errorf("ValidHost(%q) = %v, want %v", tt.s, got, tt.want)
		}
	}
}
