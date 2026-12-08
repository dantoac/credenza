// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func validProfile() Profile {
	return Profile{
		TokenURL: "https://auth.example.com/oauth/token",
		ClientID: "example-client",
		Encoding: "form",
		Scheme:   "Bearer",
		Lifetime: []string{"expires_in"},
	}
}

func TestProfileValidate(t *testing.T) {
	cases := []struct {
		name string
		edit func(p *Profile)
		ok   bool
	}{
		{"base", func(p *Profile) {}, true},
		{"http scheme", func(p *Profile) { p.TokenURL = "http://auth.example.com/oauth/token" }, false},
		{"ip host", func(p *Profile) { p.TokenURL = "https://192.0.2.1/oauth/token" }, false},
		{"port", func(p *Profile) { p.TokenURL = "https://auth.example.com:8443/oauth/token" }, false},
		{"user", func(p *Profile) { p.TokenURL = "https://u@auth.example.com/oauth/token" }, false},
		{"query", func(p *Profile) { p.TokenURL = "https://auth.example.com/oauth/token?a=b" }, false},
		{"empty query", func(p *Profile) { p.TokenURL = "https://auth.example.com/oauth/token?" }, false},
		{"fragment", func(p *Profile) { p.TokenURL = "https://auth.example.com/oauth/token#x" }, false},
		{"empty client id", func(p *Profile) { p.ClientID = "" }, false},
		{"client id control", func(p *Profile) { p.ClientID = "a\nb" }, false},
		{"client id too long", func(p *Profile) { p.ClientID = strings.Repeat("a", 129) }, false},
		{"client id 128", func(p *Profile) { p.ClientID = strings.Repeat("a", 128) }, true},
		{"encoding json", func(p *Profile) { p.Encoding = "json" }, true},
		{"encoding xml", func(p *Profile) { p.Encoding = "xml" }, false},
		{"extra ok", func(p *Profile) { p.Extra = map[string]string{"audience": "example"} }, true},
		{"extra refresh_token", func(p *Profile) { p.Extra = map[string]string{"refresh_token": "x"} }, false},
		{"extra grant_type", func(p *Profile) { p.Extra = map[string]string{"grant_type": "x"} }, false},
		{"extra client_id", func(p *Profile) { p.Extra = map[string]string{"client_id": "x"} }, false},
		{"extra nine", func(p *Profile) {
			p.Extra = map[string]string{}
			for i := range 9 {
				p.Extra[string(rune('a'+i))] = "x"
			}
		}, false},
		{"scheme empty", func(p *Profile) { p.Scheme = "" }, false},
		{"scheme space", func(p *Profile) { p.Scheme = "Bearer x" }, false},
		{"scheme digit first", func(p *Profile) { p.Scheme = "1Bearer" }, false},
		{"lifetime empty", func(p *Profile) { p.Lifetime = nil }, false},
		{"lifetime all", func(p *Profile) { p.Lifetime = []string{"jwt-exp", "expires_in", "1h"} }, true},
		{"lifetime zero", func(p *Profile) { p.Lifetime = []string{"0s"} }, false},
		{"lifetime 25h", func(p *Profile) { p.Lifetime = []string{"25h"} }, false},
		{"lifetime unknown", func(p *Profile) { p.Lifetime = []string{"forever"} }, false},
		{"margin 0s", func(p *Profile) { p.MarginText = "0s" }, false},
		{"margin 2h", func(p *Profile) { p.MarginText = "2h" }, false},
		{"margin bad", func(p *Profile) { p.MarginText = "soon" }, false},
		{"margin 1h", func(p *Profile) { p.MarginText = "1h" }, true},
		{"stub without path", func(p *Profile) { p.AgentRefresh = "stub" }, false},
		{"stub with path", func(p *Profile) { p.AgentRefresh, p.AgentRefreshPath = "stub", "/oauth/token" }, true},
		{"deny with path", func(p *Profile) { p.AgentRefresh, p.AgentRefreshPath = "deny", "/oauth/token" }, true},
		{"path without mode", func(p *Profile) { p.AgentRefreshPath = "/oauth/token" }, false},
		{"unknown mode", func(p *Profile) { p.AgentRefresh, p.AgentRefreshPath = "pass", "/oauth/token" }, false},
		{"path trailing slash", func(p *Profile) { p.AgentRefresh, p.AgentRefreshPath = "stub", "/oauth/" }, false},
		{"path dot segment", func(p *Profile) { p.AgentRefresh, p.AgentRefreshPath = "stub", "/a/../token" }, false},
		{"meta ok", func(p *Profile) { p.Meta = []string{"account_id", "plan_type"} }, true},
		{"meta duplicate", func(p *Profile) { p.Meta = []string{"account_id", "account_id"} }, false},
		{"meta bad key", func(p *Profile) { p.Meta = []string{"Account"} }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := validProfile()
			c.edit(&p)
			err := p.Validate()
			if (err == nil) != c.ok {
				t.Fatalf("Validate() = %v, want ok=%v", err, c.ok)
			}
		})
	}
}

func TestProfileMarginDefault(t *testing.T) {
	p := validProfile()
	if got := p.Margin(); got != 5*time.Minute {
		t.Fatalf("Margin() = %v, want %v", got, DefaultMargin)
	}
	p.MarginText = "90s"
	if got := p.Margin(); got != 90*time.Second {
		t.Fatalf("Margin() = %v, want 90s", got)
	}
}

func TestBuiltinChatGPTCodex(t *testing.T) {
	p, ok := BuiltinProfile("chatgpt-codex")
	if !ok {
		t.Fatal("chatgpt-codex not built in")
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := p.TokenHost(); got != "auth.openai.com" {
		t.Errorf("TokenHost() = %q", got)
	}
	if p.Encoding != "json" || p.Scheme != "Bearer" || p.AgentRefresh != "stub" || p.AgentRefreshPath != "/oauth/token" {
		t.Errorf("profile = %+v", p)
	}
	if !slices.Equal(p.Meta, []string{"account_id"}) {
		t.Errorf("Meta = %q", p.Meta)
	}
	if !slices.Equal(p.Lifetime, []string{"jwt-exp", "expires_in"}) {
		t.Errorf("Lifetime = %q", p.Lifetime)
	}
	if p.Margin() != 5*time.Minute {
		t.Errorf("Margin() = %v", p.Margin())
	}
	if len(p.Extra) != 0 {
		t.Errorf("Extra = %v", p.Extra)
	}
	// The returned profile is a copy.
	p.Meta[0] = "changed"
	if again, _ := BuiltinProfile("chatgpt-codex"); again.Meta[0] != "account_id" {
		t.Error("BuiltinProfile shares memory with its caller")
	}
	if _, ok := BuiltinProfile("nope"); ok {
		t.Error(`BuiltinProfile("nope") found`)
	}
	if got := BuiltinProfileNames(); !slices.Equal(got, []string{"chatgpt-codex"}) {
		t.Errorf("BuiltinProfileNames() = %q", got)
	}
}

func TestValidProfileName(t *testing.T) {
	for _, s := range []string{"chatgpt-codex", "a", "example.com_1", strings.Repeat("a", 64)} {
		if !ValidProfileName(s) {
			t.Errorf("ValidProfileName(%q) = false", s)
		}
	}
	for _, s := range []string{"", "-a", "A", "a/b", "a b", strings.Repeat("a", 65)} {
		if ValidProfileName(s) {
			t.Errorf("ValidProfileName(%q) = true", s)
		}
	}
}

func TestParseProfile(t *testing.T) {
	good := `{"token_url":"https://auth.example.com/token","client_id":"example-client","encoding":"json","scheme":"Bearer","lifetime":["expires_in"],"margin":"2m","meta":["account_id"]}`
	p, err := ParseProfile([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if p.MarginText != "2m" || p.Margin() != 2*time.Minute || !slices.Equal(p.Meta, []string{"account_id"}) {
		t.Errorf("profile = %+v", p)
	}
	for _, bad := range []string{
		`{"token_url":"https://auth.example.com/token","client_id":"x","encoding":"json","scheme":"Bearer","lifetime":["expires_in"],"other":1}`,
		`{"token_url":"https://auth.example.com/token","client_id":"x","encoding":"json","scheme":"Bearer","lifetime":["expires_in"]} {}`,
		`{"token_url":"https://auth.example.com/token","Client_Id":"x","encoding":"json","scheme":"Bearer","lifetime":["expires_in"]}`,
		`{"token_url":"http://auth.example.com/token","client_id":"x","encoding":"json","scheme":"Bearer","lifetime":["expires_in"]}`,
	} {
		if _, err := ParseProfile([]byte(bad)); err == nil {
			t.Errorf("ParseProfile(%s) succeeded", bad)
		}
	}
}

func TestValidMetaKeyAndCheckMeta(t *testing.T) {
	for _, s := range []string{"account_id", "a", "a1_b"} {
		if !ValidMetaKey(s) {
			t.Errorf("ValidMetaKey(%q) = false", s)
		}
	}
	for _, s := range []string{"", "1a", "_a", "A", "a-b", strings.Repeat("a", 33)} {
		if ValidMetaKey(s) {
			t.Errorf("ValidMetaKey(%q) = true", s)
		}
	}
	if err := CheckMeta(map[string]string{"account_id": "acct-example-1"}); err != nil {
		t.Error(err)
	}
	if err := CheckMeta(nil); err != nil {
		t.Error(err)
	}
	nine := map[string]string{}
	for i := range 9 {
		nine[string(rune('a'+i))] = "x"
	}
	for _, m := range []map[string]string{
		nine,
		{"Bad": "x"},
		{"account_id": ""},
		{"account_id": strings.Repeat("a", 257)},
		{"account_id": "a\nb"},
	} {
		if err := CheckMeta(m); err == nil {
			t.Errorf("CheckMeta(%q) = nil", m)
		}
	}
}
