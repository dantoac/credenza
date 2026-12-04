package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func newKey(t *testing.T) (string, ed25519.PublicKey) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub), pub
}

func TestValidNameReservesOwner(t *testing.T) {
	cases := map[string]bool{
		"owner":                 false,
		"worker-1":              true,
		"Laptop":                false,
		"laptop":                true,
		"":                      false,
		"-x":                    false,
		"a.b_c-d":               true,
		strings.Repeat("a", 64): true,
		strings.Repeat("a", 65): false,
		"has space":             false,
		"pool/worker":           false,
		"owner2":                true,
	}
	for name, want := range cases {
		if got := ValidName(name); got != want {
			t.Errorf("ValidName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestValidateProxyNeedsSecret(t *testing.T) {
	c := Client{Perms: []Perm{Proxy}}
	if err := c.Validate(); err == nil {
		t.Fatal("proxy without ProxySecret must fail")
	}
	secret, err := NewProxySecret()
	if err != nil {
		t.Fatal(err)
	}
	c.ProxySecret = secret
	if err := c.Validate(); err != nil {
		t.Fatalf("valid proxy client: %v", err)
	}
	for _, bad := range []string{
		secret[:42],
		secret + "A",
		strings.Repeat("+", 43),
		strings.Repeat("=", 43),
	} {
		c.ProxySecret = bad
		if err := c.Validate(); err == nil {
			t.Errorf("ProxySecret %q must fail", bad)
		}
	}
}

func TestValidateDirectNeedsProxy(t *testing.T) {
	key, _ := newKey(t)
	c := Client{Key: key, Perms: []Perm{Mint}, Direct: true}
	if err := c.Validate(); err == nil {
		t.Fatal("direct without proxy must fail")
	}
	secret, _ := NewProxySecret()
	c = Client{Perms: []Perm{Proxy}, ProxySecret: secret, Direct: true}
	if err := c.Validate(); err != nil {
		t.Fatalf("direct with proxy: %v", err)
	}
}

func TestValidatePerms(t *testing.T) {
	key, _ := newKey(t)
	secret, _ := NewProxySecret()
	tests := []struct {
		name string
		c    Client
		ok   bool
	}{
		{"empty", Client{}, true},
		{"unknown perm", Client{Key: key, Perms: []Perm{"root"}}, false},
		{"repeated perm", Client{Key: key, Perms: []Perm{Mint, Mint}}, false},
		{"mint needs key", Client{Perms: []Perm{Mint}}, false},
		{"scopes needs key", Client{Perms: []Perm{Scopes}}, false},
		{"hosts needs key", Client{Perms: []Perm{Hosts}}, false},
		{"mint with key", Client{Key: key, Perms: []Perm{Mint}}, true},
		{"scope prefix needs scopes", Client{Key: key, Perms: []Perm{Mint}, ScopePrefix: "pool/"}, false},
		{"scope secrets needs scopes", Client{Key: key, Perms: []Perm{Mint}, ScopeSecrets: []string{"s"}}, false},
		{"scope prefix with scopes", Client{Key: key, Perms: []Perm{Scopes}, ScopePrefix: "pool/", ScopeSecrets: []string{"s"}}, true},
		{"host prefix needs hosts", Client{Key: key, Perms: []Perm{Mint}, HostPrefix: "api."}, false},
		{"host prefix with hosts", Client{Key: key, Perms: []Perm{Hosts}, HostPrefix: "api."}, true},
		{"max conns negative", Client{Perms: []Perm{Proxy}, ProxySecret: secret, MaxConns: -1}, false},
		{"max conns 256", Client{Perms: []Perm{Proxy}, ProxySecret: secret, MaxConns: 256}, true},
		{"max conns 257", Client{Perms: []Perm{Proxy}, ProxySecret: secret, MaxConns: 257}, false},
	}
	for _, tc := range tests {
		err := tc.c.Validate()
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestHas(t *testing.T) {
	c := Client{Perms: []Perm{Mint, Hosts}}
	if !c.Has(Mint) || !c.Has(Hosts) || c.Has(Proxy) || c.Has(Scopes) {
		t.Fatal("Has mismatch")
	}
}

func TestAllowsAddrFrom(t *testing.T) {
	c := Client{From: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	if !c.AllowsAddr(netip.MustParseAddr("192.0.2.7")) {
		t.Error("192.0.2.7 must be allowed")
	}
	if c.AllowsAddr(netip.MustParseAddr("198.51.100.1")) {
		t.Error("198.51.100.1 must be denied")
	}
	if !(Client{}).AllowsAddr(netip.MustParseAddr("198.51.100.1")) {
		t.Error("empty From allows everything")
	}
	// IPv4-mapped IPv6 form of an allowed address.
	if !c.AllowsAddr(netip.MustParseAddr("::ffff:192.0.2.7")) {
		t.Error("4in6 form of an allowed address must be allowed")
	}
}

func TestAcceptsSelfAndListed(t *testing.T) {
	c := Client{Accept: []string{"worker-1"}}
	if !c.Accepts("laptop", "laptop") {
		t.Error("self must be accepted")
	}
	if !c.Accepts("worker-1", "laptop") {
		t.Error("listed owner must be accepted")
	}
	if c.Accepts("other", "laptop") {
		t.Error("unlisted owner must be rejected")
	}
}

func TestPublicKey(t *testing.T) {
	key, pub := newKey(t)
	got, err := Client{Key: key}.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Equal(got) {
		t.Fatal("decoded key differs")
	}
	short := base64.StdEncoding.EncodeToString(pub[:31])
	for _, bad := range []string{"", "!!!", short} {
		if _, err := (Client{Key: bad}).PublicKey(); err == nil {
			t.Errorf("Key %q must fail", bad)
		}
	}
}

func TestApplyKeepsIdentity(t *testing.T) {
	c := Client{Key: "k", ProxySecret: "s", CreatedBy: "owner"}
	spec := Spec{
		Perms:        []Perm{Scopes},
		From:         []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		Mint:         []string{"pool/"},
		DefaultScope: "pool/a",
		Accept:       []string{"worker-1"},
		ScopePrefix:  "pool/",
		ScopeSecrets: []string{"s1"},
		HostPrefix:   "api.",
		Direct:       true,
		MaxConns:     8,
	}
	c.Apply(spec)
	if c.Key != "k" || c.ProxySecret != "s" || c.CreatedBy != "owner" {
		t.Fatal("Apply must not touch Key, ProxySecret or CreatedBy")
	}
	want := Client{Key: "k", ProxySecret: "s", CreatedBy: "owner",
		Perms: spec.Perms, From: spec.From, Mint: spec.Mint, DefaultScope: spec.DefaultScope,
		Accept: spec.Accept, ScopePrefix: spec.ScopePrefix, ScopeSecrets: spec.ScopeSecrets,
		HostPrefix: spec.HostPrefix, Direct: spec.Direct, MaxConns: spec.MaxConns}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("got %+v, want %+v", c, want)
	}
	// Apply copies: mutating the spec afterwards must not change the client.
	spec.Perms[0] = Mint
	spec.From[0] = netip.MustParsePrefix("198.51.100.0/24")
	spec.Accept[0] = "x"
	if c.Perms[0] != Scopes || c.From[0].String() != "192.0.2.0/24" || c.Accept[0] != "worker-1" {
		t.Fatal("Apply must copy slices")
	}
}

func TestNewProxySecret(t *testing.T) {
	a, err := NewProxySecret()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewProxySecret()
	if len(a) != 43 || a == b {
		t.Fatalf("bad secret %q / %q", a, b)
	}
	raw, err := base64.RawURLEncoding.DecodeString(a)
	if err != nil || len(raw) != 32 {
		t.Fatalf("decode: %v len=%d", err, len(raw))
	}
}

func TestJSONRoundTrip(t *testing.T) {
	c := Client{
		Key:      "k",
		Perms:    []Perm{Mint},
		From:     []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		MaxConns: 4,
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"key"`, `"proxy_secret"`, `"perms"`, `"from":["192.0.2.0/24"]`,
		`"mint"`, `"default_scope"`, `"accept"`, `"scope_prefix"`, `"scope_secrets"`,
		`"host_prefix"`, `"direct"`, `"max_conns":4`, `"created_by"`} {
		if !strings.Contains(string(data), field) {
			t.Errorf("JSON missing %s: %s", field, data)
		}
	}
	var back Client
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c, back) {
		t.Fatalf("round trip: got %+v, want %+v", back, c)
	}
}
