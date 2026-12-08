// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"strings"
	"testing"
	"time"
)

// secretsOf returns a lookup over the given bindings.
func secretsOf(m map[string]Binding) func(string) (Binding, bool) {
	return func(name string) (Binding, bool) {
		b, ok := m[name]
		return b, ok
	}
}

func oneGrant(secret string, rules ...Rule) Scope {
	return Scope{Grants: []Grant{{Env: "API_TOKEN", Secret: secret, TTLText: "1h", Allow: rules}}}
}

func getRule(host string, paths ...string) Rule {
	return Rule{Host: host, Methods: []string{"GET"}, Paths: paths}
}

func TestScopeRuleHostOutsideBinding(t *testing.T) {
	secrets := secretsOf(map[string]Binding{
		"svc": {Hosts: []string{"api.example.com"}, Header: "Authorization"},
	})
	s := oneGrant("svc", getRule("upload.example.com", "/"))
	err := s.Validate(secrets)
	if err == nil || !strings.Contains(err.Error(), "not a host of secret") {
		t.Fatalf("Validate error = %v, want \"not a host of secret\"", err)
	}
	ok := oneGrant("svc", getRule("api.example.com", "/"))
	if err := ok.Validate(secrets); err != nil {
		t.Errorf("rule on a bound host: %v", err)
	}
}

func TestScopeRuleInsideDenyPath(t *testing.T) {
	secrets := secretsOf(map[string]Binding{
		"svc": {Hosts: []string{"api.example.com"}, Header: "Authorization", DenyPaths: []string{"/tokens/", "/admin"}},
	})
	for _, p := range []string{"/tokens/new", "/tokens/", "/tokens", "/admin", "/admin/x", "/Admin"} {
		s := oneGrant("svc", getRule("api.example.com", p))
		err := s.Validate(secrets)
		if err == nil || !strings.Contains(err.Error(), "deny") {
			t.Errorf("path %q: Validate error = %v, want a deny path error", p, err)
		}
	}
	for _, p := range []string{"/tokensx", "/administrator", "/v1/", "/"} {
		s := oneGrant("svc", getRule("api.example.com", p))
		if err := s.Validate(secrets); err != nil {
			t.Errorf("path %q: %v", p, err)
		}
	}
}

func TestScopeBroadRuleAllowedDenyAtRequest(t *testing.T) {
	b := Binding{Hosts: []string{"api.example.com"}, Header: "Authorization", DenyPaths: []string{"/tokens/"}}
	s := oneGrant("svc", getRule("api.example.com", "/"))
	if err := s.Validate(secretsOf(map[string]Binding{"svc": b})); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !b.Denies("/tokens/x") {
		t.Error(`Denies("/tokens/x") = false, want true`)
	}
}

func TestScopeSecretWithoutHosts(t *testing.T) {
	secrets := secretsOf(map[string]Binding{"svc": {Header: "Authorization"}})
	s := oneGrant("svc", getRule("api.example.com", "/"))
	err := s.Validate(secrets)
	if err == nil || !strings.Contains(err.Error(), "has no destination host") {
		t.Fatalf("Validate error = %v, want \"has no destination host\"", err)
	}
}

func TestScopeValidateRejects(t *testing.T) {
	secrets := secretsOf(map[string]Binding{
		"svc": {Hosts: []string{"api.example.com"}, Header: "Authorization"},
	})
	rule := getRule("api.example.com", "/")
	tests := []struct {
		name string
		s    Scope
		want string
	}{
		{"no grants", Scope{}, "at least one grant"},
		{"missing secret", oneGrant("nope", rule), "does not exist"},
		{"duplicate env", Scope{Grants: []Grant{
			{Env: "A_B", Secret: "svc", TTLText: "1h", Allow: []Rule{rule}},
			{Env: "A_B", Secret: "svc", TTLText: "1h", Allow: []Rule{rule}},
		}}, "duplicate env"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.s.Validate(secrets)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate error = %v, want %q", err, tt.want)
			}
			if !strings.HasPrefix(err.Error(), "policy: ") {
				t.Errorf("error %q lacks the policy: prefix", err)
			}
		})
	}
}

func TestScopeNameGrammar(t *testing.T) {
	ok := []string{"pool/owner/repo", "laptop-dev", "a", "pool/a/b/c", "A.b_c-d", strings.Repeat("a", 64)}
	for _, s := range ok {
		if !ValidScopeName(s) {
			t.Errorf("ValidScopeName(%q) = false, want true", s)
		}
	}
	bad := []string{"pool//a", "/a", "a/", strings.Repeat("a", 65), "", "-a", ".a", "a b", "a/b/c/d/e", "a\n", "a/.b/../c"}
	for _, s := range bad {
		if ValidScopeName(s) {
			t.Errorf("ValidScopeName(%q) = true, want false", s)
		}
	}
}

func TestParseScope(t *testing.T) {
	good := `{"grants":[{"env":"API_TOKEN","secret":"svc","ttl":"8h","allow":[` +
		`{"host":"api.example.com","methods":["GET"],"paths":["/v1/"]}],` +
		`"unset":["OLD_TOKEN"],"local_login":["~/.config/example/login.json"]}]}`
	s, err := ParseScope([]byte(good))
	if err != nil {
		t.Fatalf("ParseScope: %v", err)
	}
	g := s.Grants[0]
	if g.TTL != 8*time.Hour || g.Unset[0] != "OLD_TOKEN" || g.LocalLogin[0] != "~/.config/example/login.json" {
		t.Errorf("grant = %+v", g)
	}

	rejects := []struct{ name, doc, want string }{
		{"unknown member", `{"grants":[],"extra":1}`, `"extra"`},
		{"trailing data", `{"grants":[]} {}`, "after top-level value"},
		{"case variant", `{"grants":[],"Grants":[]}`, `"Grants"`},
		{"bad env", strings.Replace(good, `"API_TOKEN"`, `"api"`, 1), "grants[0].env"},
		{"bad ttl", strings.Replace(good, `"8h"`, `"25h"`, 1), "grants[0].ttl"},
		{"unset lowercase", strings.Replace(good, `"OLD_TOKEN"`, `"old"`, 1), "grants[0].unset[0]"},
		{"unset own env", strings.Replace(good, `"OLD_TOKEN"`, `"API_TOKEN"`, 1), "grants[0].unset: names the grant's own env API_TOKEN"},
		{"login not home", strings.Replace(good, `~/.config/example/login.json`, `/etc/passwd`, 1), "grants[0].local_login[0]"},
		{"login dotdot", strings.Replace(good, `~/.config/example/login.json`, `~/../etc/x`, 1), "grants[0].local_login[0]"},
		{"login bare home", strings.Replace(good, `~/.config/example/login.json`, `~/`, 1), "grants[0].local_login[0]"},
	}
	for _, tt := range rejects {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseScope([]byte(tt.doc))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ParseScope error = %v, want %q", err, tt.want)
			}
			if !strings.HasPrefix(err.Error(), "policy: ") {
				t.Errorf("error %q lacks the policy: prefix", err)
			}
		})
	}
}

func TestDefaultTokenPrefix(t *testing.T) {
	if DefaultTokenPrefix != "crz_" {
		t.Errorf("DefaultTokenPrefix = %q, want crz_", DefaultTokenPrefix)
	}
	if got := strings.Join(CredentialHeaders, ","); got != "Authorization,X-Api-Key,X-Auth-Key" {
		t.Errorf("CredentialHeaders = %s", got)
	}
}

func TestLocalLoginRejectsDotAndEmpty(t *testing.T) {
	for _, p := range []string{"~/a//b", "~/./a", "~/a/.", "~/a/", "~//a", "~/a/../b"} {
		if ValidLocalLogin(p) {
			t.Errorf("ValidLocalLogin(%q) = true, want false", p)
		}
	}
	for _, p := range []string{"~/.config/gh/hosts.yml", "~/.netrc", "~/a/b"} {
		if !ValidLocalLogin(p) {
			t.Errorf("ValidLocalLogin(%q) = false, want true", p)
		}
	}
}
