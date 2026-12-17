// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/ca"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/store"
)

// Placeholder material that must never leave the store through the
// secret metadata; none imitates a real credential format.
const (
	metaRefreshCanary = "EXAMPLE-NOT-A-SECRET-REFRESH"
	metaExtraCanary   = "EXAMPLE-NOT-A-SECRET-EXTRA"
	metaValueCanary   = "EXAMPLE-NOT-A-SECRET-VALUE"
)

// metaProfile is a stored refresh profile on an example host with an
// agent refresh stub and a confidential extra member.
func metaProfile(agentRefresh string) policy.Profile {
	pr := policy.Profile{
		TokenURL: "https://auth.example.com/oauth/token", ClientID: "example-client",
		Encoding: "form", Scheme: "Bearer", Lifetime: []string{"expires_in"},
		Extra: map[string]string{"client_secret": metaExtraCanary},
		Meta:  []string{"account_id"},
	}
	if agentRefresh != "" {
		pr.AgentRefresh, pr.AgentRefreshPath = agentRefresh, "/oauth/token"
	}
	return pr
}

// withExampleRefresh stores the profile example-profile and the renewable
// secret example-refresh on it, assigned to backend.
func withExampleRefresh(agentRefresh string) func(d *store.Data) {
	return func(d *store.Data) {
		d.Profiles = map[string]policy.Profile{"example-profile": metaProfile(agentRefresh)}
		d.Secrets["example-refresh"] = store.Secret{
			Type: store.TypeRefresh, RefreshToken: metaRefreshCanary, Profile: "example-profile",
			Meta:    map[string]string{"account_id": "public-id"},
			Binding: policy.Binding{Hosts: []string{"api.example.com"}, Header: "Authorization", DenyPaths: []string{"/admin/"}},
		}
		c := d.Clients["backend"]
		c.ScopeSecrets = []string{"example-refresh", "example-token"}
		d.Clients["backend"] = c
	}
}

func infoNamed(t *testing.T, infos []SecretInfo, name string) SecretInfo {
	t.Helper()
	for _, i := range infos {
		if i.Name == name {
			return i
		}
	}
	t.Fatalf("no secret %q in %+v", name, infos)
	return SecretInfo{}
}

func TestSecretMetadataIncludesDenyPaths(t *testing.T) {
	e := newEnvWith(t, func(d *store.Data) {
		sec := d.Secrets["example-token"]
		sec.DenyPaths = []string{"/admin/", "/billing"}
		d.Secrets["example-token"] = sec
	})
	got := infoNamed(t, e.svc.SecretInfos(as("backend")), "example-token")
	if !slices.Equal(got.DenyPaths, []string{"/admin/", "/billing"}) {
		t.Fatalf("DenyPaths = %q", got.DenyPaths)
	}
	// The projection is a copy: changing it leaves the store as it was.
	got.DenyPaths[0] = "/changed"
	got.Hosts[0] = "changed.example.com"
	if now := e.svc.State.View().Secrets["example-token"]; now.DenyPaths[0] != "/admin/" || now.Hosts[0] != "api.example.com" {
		t.Fatalf("the projection shares slices with the store: %+v", now.Binding)
	}
	if got := infoNamed(t, e.svc.SecretInfos(as("backend")), "example-token"); got.DenyPaths[0] != "/admin/" {
		t.Fatalf("second read DenyPaths = %q", got.DenyPaths)
	}
}

func TestSecretMetadataIncludesPublicProfileRouting(t *testing.T) {
	e := newEnvWith(t, withExampleRefresh("stub"))
	got := infoNamed(t, e.svc.SecretInfos(as("backend")), "example-refresh")
	want := &SecretRouting{
		AgentRefresh: "stub", TokenURL: "https://auth.example.com/oauth/token", AgentRefreshPath: "/oauth/token",
	}
	if got.Type != store.TypeRefresh || got.Profile != "example-profile" || got.Meta["account_id"] != "public-id" ||
		!reflect.DeepEqual(got.Routing, want) || !slices.Equal(got.DenyPaths, []string{"/admin/"}) {
		t.Fatalf("SecretInfo = %+v routing %+v", got, got.Routing)
	}
	got.Meta["account_id"] = "changed"
	if e.svc.State.View().Secrets["example-refresh"].Meta["account_id"] != "public-id" {
		t.Fatal("the projection shares meta with the store")
	}
	// A deny profile is routed as well: the agent's refresh is refused,
	// which a consumer needs to know to send it to credenza.
	e = newEnvWith(t, withExampleRefresh("deny"))
	if r := infoNamed(t, e.svc.SecretInfos(as("backend")), "example-refresh").Routing; r == nil || r.AgentRefresh != "deny" {
		t.Fatalf("deny routing = %+v", r)
	}
}

func TestSecretMetadataNeverContainsSecretMaterial(t *testing.T) {
	e := newEnvWith(t, func(d *store.Data) {
		withExampleRefresh("stub")(d)
		sec := d.Secrets["example-token"]
		sec.Value = metaValueCanary
		d.Secrets["example-token"] = sec
	})
	// The projection has exactly the public fields; a new field must be
	// added here on purpose.
	var names []string
	for f := range reflect.TypeFor[SecretInfo]().Fields() {
		names = append(names, f.Name)
	}
	if want := []string{"Name", "Hosts", "Header", "DenyPaths", "Type", "Profile", "Meta", "Routing"}; !slices.Equal(names, want) {
		t.Fatalf("SecretInfo fields %q, want %q", names, want)
	}
	names = nil
	for f := range reflect.TypeFor[SecretRouting]().Fields() {
		names = append(names, f.Name)
	}
	if want := []string{"AgentRefresh", "TokenURL", "AgentRefreshPath"}; !slices.Equal(names, want) {
		t.Fatalf("SecretRouting fields %q, want %q", names, want)
	}
	for _, infos := range [][]SecretInfo{e.svc.SecretInfos(as("backend")), e.svc.SecretList(OwnerPrincipal)} {
		raw, err := json.Marshal(infos)
		if err != nil {
			t.Fatal(err)
		}
		for _, leak := range []string{metaRefreshCanary, metaExtraCanary, metaValueCanary, "canary-", "client_secret", "example-client"} {
			if strings.Contains(string(raw), leak) {
				t.Fatalf("secret metadata carries %q: %s", leak, raw)
			}
		}
	}
}

func TestSecretMetadataStaticOmitsRouting(t *testing.T) {
	e := newEnvWith(t, withExampleRefresh("stub"))
	got := infoNamed(t, e.svc.SecretInfos(as("backend")), "example-token")
	if got.Type != store.TypeStatic || got.Routing != nil || got.Profile != "" || got.Meta != nil {
		t.Fatalf("static SecretInfo = %+v", got)
	}
}

func TestSecretMetadataRefreshWithoutAgentRefreshOmitsRouting(t *testing.T) {
	e := newEnvWith(t, withExampleRefresh(""))
	got := infoNamed(t, e.svc.SecretInfos(as("backend")), "example-refresh")
	if got.Type != store.TypeRefresh || got.Profile != "example-profile" || got.Routing != nil {
		t.Fatalf("refresh SecretInfo without agent refresh = %+v routing %+v", got, got.Routing)
	}
}

// testCAs returns a new interception CA and a new proxy CA, as PEM.
func testCAs(t *testing.T) (interception, proxy []byte) {
	t.Helper()
	interception, _, err := ca.New(ca.DefaultName, []string{"example.com"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	proxy, _, err = ca.NewProxy([]string{"proxy.example.test"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return interception, proxy
}

// wantGeneration is the CA generation as docs/spec.md defines it,
// written out independently of the code under test.
func wantGeneration(interception, proxy, name string) string {
	h := sha256.New()
	for _, f := range []string{interception, proxy, name} {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(f))))
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestCAMetadataLabeledAndGenerationStable(t *testing.T) {
	interception, proxy := testCAs(t)
	m, err := CAMetadataOf(interception, proxy, "proxy.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if m.InterceptionCA != string(interception) || m.ProxyCA != string(proxy) || m.ProxyName != "proxy.example.test" {
		t.Fatalf("CAMetadata labels the PEM wrongly: %+v", m)
	}
	if m.Generation != wantGeneration(string(interception), string(proxy), "proxy.example.test") {
		t.Fatalf("generation %s", m.Generation)
	}
	again, err := CAMetadataOf(interception, proxy, "proxy.example.test")
	if err != nil || again != m {
		t.Fatalf("second read %+v (%v), want %+v", again, err, m)
	}
	// Each input changes the generation, and swapping the labels too.
	other, _ := testCAs(t)
	for name, in := range map[string][3]string{
		"interception": {string(other), string(proxy), "proxy.example.test"},
		"proxy name":   {string(interception), string(proxy), "other.example.test"},
		"swapped":      {string(proxy), string(interception), "proxy.example.test"},
	} {
		if wantGeneration(in[0], in[1], in[2]) == m.Generation {
			t.Fatalf("%s: same generation", name)
		}
		got, err := CAMetadataOf([]byte(in[0]), []byte(in[1]), in[2])
		if name == "swapped" {
			if err == nil {
				t.Fatalf("swapped CAs accepted: %+v", got)
			}
			continue
		}
		if err != nil || got.Generation == m.Generation {
			t.Fatalf("%s: %+v (%v)", name, got, err)
		}
	}
}

func TestCAMetadataRejectsExtraOrMissingPEM(t *testing.T) {
	interception, proxy := testCAs(t)
	other, _ := testCAs(t)
	notCert := []byte("-----BEGIN " + "PRIVATE KEY-----\nAAAA\n-----END " + "PRIVATE KEY-----\n")
	cases := map[string][3]string{
		"two interception": {string(interception) + string(other), string(proxy), "proxy.example.test"},
		"two proxy":        {string(interception), string(proxy) + string(interception), "proxy.example.test"},
		"no interception":  {"", string(proxy), "proxy.example.test"},
		"no proxy":         {string(interception), "", "proxy.example.test"},
		"not a cert":       {string(notCert), string(proxy), "proxy.example.test"},
		"garbage":          {string(interception) + "trailing", string(proxy), "proxy.example.test"},
		"not PEM":          {"EXAMPLE-CA-PEM\n", string(proxy), "proxy.example.test"},
		"same CA twice":    {string(interception), string(interception), "proxy.example.test"},
		"no proxy name":    {string(interception), string(proxy), ""},
		"IP proxy name":    {string(interception), string(proxy), "192.0.2.1"},
	}
	for name, in := range cases {
		if m, err := CAMetadataOf([]byte(in[0]), []byte(in[1]), in[2]); err == nil {
			t.Errorf("%s: accepted %+v", name, m)
		}
	}
}

// TestSecretRoutingAgreesWithDependencyHash checks that the routing
// GET /v1/secrets publishes is the one the snapshot generation counts:
// store.Data.Routing, which DependencyHash uses, gives the same values as
// SecretInfos for every kind of secret and profile.
func TestSecretRoutingAgreesWithDependencyHash(t *testing.T) {
	for _, mode := range []string{"", "stub", "deny"} {
		e := newEnvWith(t, func(d *store.Data) {
			withExampleRefresh(mode)(d)
			withCodex(d)
			c := d.Clients["backend"]
			c.ScopeSecrets = append(c.ScopeSecrets, "codex")
			d.Clients["backend"] = c
		})
		d := e.svc.State.View()
		infos := e.svc.SecretInfos(as("backend"))
		if len(infos) != 3 {
			t.Fatalf("mode %q: SecretInfos %+v", mode, infos)
		}
		for _, info := range infos {
			got := d.Routing(d.Secrets[info.Name])
			switch {
			case info.Routing == nil && got == nil:
			case info.Routing == nil || got == nil:
				t.Fatalf("mode %q, secret %s: published routing %+v, counted %+v", mode, info.Name, info.Routing, got)
			case got.AgentRefresh != info.Routing.AgentRefresh || got.TokenURL != info.Routing.TokenURL ||
				got.AgentRefreshPath != info.Routing.AgentRefreshPath:
				t.Fatalf("mode %q, secret %s: published routing %+v, counted %+v", mode, info.Name, *info.Routing, *got)
			}
		}
	}
}
