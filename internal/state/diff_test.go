// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"slices"
	"strings"
	"testing"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/store"
)

// Proxy secrets are 43 base64url characters; these canaries are shaped so
// to pass client validation and are obviously not real.
const (
	proxyCanary1 = "canaryproxysecret1canaryproxysecret1canaryA"
	proxyCanary2 = "canaryproxysecret2canaryproxysecret2canaryA"
)

func TestDiffNeverShowsValues(t *testing.T) {
	before := baseData()
	before.Clients["laptop"] = client.Client{
		Key:         "a2V5",
		ProxySecret: proxyCanary1,
		Perms:       []client.Perm{client.Proxy},
	}
	after := before.Clone()
	sec := after.Secrets["example-token"]
	sec.Value = "canary-3"
	after.Secrets["example-token"] = sec
	after.Secrets["new-token"] = store.Secret{Value: "canary-4", Binding: policy.Binding{Header: "X-Api-Key"}}
	cl := after.Clients["laptop"]
	cl.ProxySecret = proxyCanary2
	after.Clients["laptop"] = cl
	after.Clients["worker-1"] = client.Client{ProxySecret: "canary-5", Perms: []client.Perm{client.Proxy}}

	diff := Diff(before, after)
	for _, l := range diff {
		for _, v := range []string{"canary-1", "canary-3", "canary-4", "canary-5", "canary", proxyCanary1[:8], proxyCanary2[:8]} {
			if strings.Contains(l, v) {
				t.Errorf("line %q contains %q", l, v)
			}
		}
	}
	want := []string{
		"~ secret example-token value=changed",
		"~ client laptop proxy_secret=changed",
	}
	for _, w := range want {
		if !slices.Contains(diff, w) {
			t.Errorf("diff = %q, want line %q", diff, w)
		}
	}
	if !slices.ContainsFunc(diff, func(l string) bool { return strings.HasPrefix(l, "+ secret new-token {") }) {
		t.Errorf("diff = %q, want a + secret new-token line", diff)
	}
	if !slices.ContainsFunc(diff, func(l string) bool { return strings.HasPrefix(l, "+ client worker-1 {") }) {
		t.Errorf("diff = %q, want a + client worker-1 line", diff)
	}
}

func TestDiffLines(t *testing.T) {
	before := baseData()
	before.Scopes["pool/a"] = exampleScope("example-token")
	before.Scopes["pool/b"] = exampleScope("example-token")
	after := before.Clone()
	delete(after.Scopes, "pool/a")
	sec := after.Secrets["example-token"]
	sec.Hosts = []string{"api.example.com", "example.com"}
	sec.Header = "X-Api-Key"
	after.Secrets["example-token"] = sec
	after.Clients["laptop"] = client.Client{Key: "a2V5", Perms: []client.Perm{client.Mint}, Mint: []string{"pool/b"}}

	got := Diff(before, after)
	want := []string{
		`~ secret example-token header=X-Api-Key hosts=["api.example.com","example.com"]`,
		"- scope pool/a",
		`+ client laptop {"accept":null,"created_by":"","default_scope":"","direct":false,"from":null,"host_prefix":"","key":"a2V5","max_conns":0,"mint":["pool/b"],"perms":["mint"],"scope_prefix":"","scope_secrets":null}`,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Diff =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if d := Diff(before, before.Clone()); len(d) != 0 {
		t.Fatalf("Diff of equal data = %q", d)
	}
}

func TestDiffQuotesUnsafeStrings(t *testing.T) {
	before := baseData()
	before.Clients["laptop"] = client.Client{Key: "a2V5", Perms: []client.Perm{client.Mint}}
	after := before.Clone()
	cl := after.Clients["laptop"]
	cl.CreatedBy = "a b\nc"
	after.Clients["laptop"] = cl
	got := Diff(before, after)
	want := []string{`~ client laptop created_by="a b\nc"`}
	if !slices.Equal(got, want) {
		t.Fatalf("Diff = %q, want %q", got, want)
	}
}

func TestDiffIdentityAndCA(t *testing.T) {
	before := baseData()
	before.CA = &store.CA{CertPEM: "canary-6", KeyPEM: "canary-7"}
	after := before.Clone()
	after.CA.KeyPEM = "canary-8"
	after.Identity = &store.Identity{KeyPEM: "canary-9"}
	got := Diff(before, after)
	want := []string{"+ identity", "~ ca"}
	if !slices.Equal(got, want) {
		t.Fatalf("Diff = %q, want %q", got, want)
	}
}

func TestDiffProxyCA(t *testing.T) {
	before := baseData()
	after := before.Clone()
	after.ProxyCA = &store.CA{CertPEM: "canary-10", KeyPEM: "canary-11"}
	if got, want := Diff(before, after), []string{"+ proxy-ca"}; !slices.Equal(got, want) {
		t.Fatalf("Diff = %q, want %q", got, want)
	}
	again := after.Clone()
	again.ProxyCA.KeyPEM = "canary-12"
	if got, want := Diff(after, again), []string{"~ proxy-ca"}; !slices.Equal(got, want) {
		t.Fatalf("Diff = %q, want %q", got, want)
	}
}

func TestDiffTruncated(t *testing.T) {
	before := baseData()
	after := before.Clone()
	for i := range 200 {
		name := "pool/scope-" + strings.Repeat("x", 20) + string(rune('a'+i%26)) + string(rune('a'+i/26))
		after.Scopes[name] = exampleScope("example-token")
	}
	got := Diff(before, after)
	total := 0
	for i, l := range got {
		if i > 0 {
			total++
		}
		total += len(l)
	}
	if total > maxDiffBytes {
		t.Fatalf("diff is %d bytes, want at most %d", total, maxDiffBytes)
	}
	if last := got[len(got)-1]; !strings.HasSuffix(last, " ...(truncated)") {
		t.Fatalf("last line %q lacks the truncation marker", last)
	}
}

func TestDiffNeverShowsRefreshToken(t *testing.T) {
	before := baseData()
	before.Secrets["example-codex"] = store.Secret{
		Type:         store.TypeRefresh,
		RefreshToken: "canary-r1",
		Profile:      "chatgpt-codex",
		Meta:         map[string]string{"account_id": "acct-example-1"},
		Binding:      policy.Binding{Hosts: []string{"example.com"}, Header: "Authorization"},
	}
	after := before.Clone()
	sec := after.Secrets["example-codex"]
	sec.RefreshToken = "canary-r2"
	sec.Meta["account_id"] = "acct-example-2"
	after.Secrets["example-codex"] = sec
	after.Secrets["example-new"] = store.Secret{
		Type:         store.TypeRefresh,
		RefreshToken: "canary-r3",
		Profile:      "chatgpt-codex",
		Meta:         map[string]string{"account_id": "acct-example-3"},
		Binding:      policy.Binding{Header: "Authorization"},
	}

	diff := Diff(before, after)
	for _, l := range diff {
		if strings.Contains(l, "canary") {
			t.Errorf("line %q contains a refresh token", l)
		}
	}
	want := []string{
		`~ secret example-codex meta={"account_id":"acct-example-2"} refresh_token=changed`,
		`+ secret example-new {"header":"Authorization","hosts":null,"meta":{"account_id":"acct-example-3"},"profile":"chatgpt-codex","type":"refresh"}`,
	}
	if !slices.Equal(diff, want) {
		t.Fatalf("Diff =\n%s\nwant\n%s", strings.Join(diff, "\n"), strings.Join(want, "\n"))
	}
}

func TestDiffProfiles(t *testing.T) {
	p := policy.Profile{
		TokenURL: "https://auth.example.com/oauth/token",
		ClientID: "example-client",
		Encoding: "form",
		Scheme:   "Bearer",
		Lifetime: []string{"expires_in"},
	}
	before := baseData()
	before.Profiles = map[string]policy.Profile{"example-a": p, "example-b": p}
	after := before.Clone()
	delete(after.Profiles, "example-a")
	changed := after.Profiles["example-b"]
	changed.MarginText = "2m"
	after.Profiles["example-b"] = changed
	after.Profiles["example-c"] = p

	got := Diff(before, after)
	want := []string{
		"- profile example-a",
		"~ profile example-b margin=2m",
		`+ profile example-c {"client_id":"example-client","encoding":"form","lifetime":["expires_in"],"scheme":"Bearer","token_url":"https://auth.example.com/oauth/token"}`,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Diff =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestDiffHidesProfileExtra(t *testing.T) {
	p := policy.Profile{
		TokenURL: "https://auth.example.com/oauth/token",
		ClientID: "example-client",
		Encoding: "form",
		Extra:    map[string]string{"audience": "canary-e1"},
		Scheme:   "Bearer",
		Lifetime: []string{"expires_in"},
	}
	before := baseData()
	before.Profiles = map[string]policy.Profile{"example-a": p}
	after := before.Clone()
	after.Profiles["example-a"].Extra["audience"] = "canary-e2"
	after.Profiles["example-b"] = p
	got := Diff(before, after)
	for _, l := range got {
		if strings.Contains(l, "canary") {
			t.Errorf("line %q contains an extra value", l)
		}
	}
	if !slices.Contains(got, "~ profile example-a extra=changed") {
		t.Fatalf("Diff = %q, want extra=changed", got)
	}
}
