// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package token

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/policy"
)

var t0 = time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)

// clock is a fake time source safe for concurrent use.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

func ghGrant() policy.Grant {
	return policy.Grant{
		Env:    "GH_TOKEN",
		Secret: "gh-app",
		TTL:    time.Hour,
		Allow: []policy.Rule{
			{Host: "api.example.com", Methods: []string{"GET", "POST"}, Paths: []string{"/repos/example/app/"}},
			{Host: "api.example.com", Methods: []string{"GET"}, Paths: []string{"/example/app.git/"}},
		},
	}
}

func keyGrant() policy.Grant {
	return policy.Grant{
		Env:         "API_KEY",
		Secret:      "api-key",
		TTL:         2 * time.Hour,
		TokenPrefix: "canary-",
		Allow: []policy.Rule{
			{Host: "example.com", Methods: []string{"POST"}, Paths: []string{"/v1/messages"}},
		},
	}
}

func bindings() map[string]policy.Binding {
	return map[string]policy.Binding{
		"gh-app":  {Hosts: []string{"api.example.com"}, Header: "Authorization", DenyPaths: []string{"/admin/"}},
		"api-key": {Hosts: []string{"example.com"}, Header: "X-Api-Key"},
	}
}

// spec is a lease of owner for scope pool/app presented by worker-1.
func spec(owner string, grants ...policy.Grant) MintSpec {
	return MintSpec{
		Owner: owner, Scope: "pool/app", Presenters: []string{"worker-1"},
		Grants: grants, Bindings: bindings(),
	}
}

// mint mints s or fails the test.
func mint(t *testing.T, r *Registry, s MintSpec) (string, []Issued) {
	t.Helper()
	lease, _, issued, err := r.Mint(s)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	return lease, issued
}

func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

const maxSession = 24 * time.Hour

func TestMintFormatAndOrder(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	gh, key := ghGrant(), keyGrant()
	lease, expires, got, err := r.Mint(spec("laptop", gh, key))
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if !regexp.MustCompile(`^ls_[A-Za-z0-9_-]{22}$`).MatchString(lease) {
		t.Fatalf("lease = %q, want ls_ and 16 bytes base64url", lease)
	}
	if !expires.Equal(t0.Add(time.Hour)) {
		t.Fatalf("expires = %v, want the earliest token expiry %v", expires, t0.Add(time.Hour))
	}
	if len(got) != 2 || got[0].Env != "API_KEY" || got[1].Env != "GH_TOKEN" {
		t.Fatalf("Mint order = %+v, want [API_KEY GH_TOKEN]", got)
	}
	formats := []struct {
		re    *regexp.Regexp
		grant policy.Grant
	}{
		{regexp.MustCompile(`^canary-[A-Za-z0-9_-]{43}$`), key},
		{regexp.MustCompile(`^crz_[A-Za-z0-9_-]{43}$`), gh},
	}
	for i, f := range formats {
		if !f.re.MatchString(got[i].Token) {
			t.Errorf("token %d = %q, want match %s", i, got[i].Token, f.re)
		}
		s, ok := r.Lookup(got[i].Token)
		if !ok {
			t.Fatalf("Lookup(%s token) = false, want true", got[i].Env)
		}
		b := bindings()[f.grant.Secret]
		want := Scope{
			Lease: lease, Owner: "laptop", ScopeName: "pool/app", Env: f.grant.Env, Secret: f.grant.Secret,
			Header: b.Header, DenyPaths: b.DenyPaths, Presenters: []string{"worker-1"},
			Rules: f.grant.Allow, Expires: t0.Add(f.grant.TTL), Started: t0,
		}
		if s.Done == nil {
			t.Errorf("Lookup(%s token) has no Done channel", got[i].Env)
		}
		want.Done = s.Done
		if !reflect.DeepEqual(s, want) {
			t.Errorf("Lookup(%s token) = %+v, want %+v", got[i].Env, s, want)
		}
	}
}

func TestDefaultPrefixCrz(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	g := ghGrant()
	g.TokenPrefix = ""
	_, got := mint(t, r, spec("laptop", g))
	if !strings.HasPrefix(got[0].Token, policy.DefaultTokenPrefix) || policy.DefaultTokenPrefix != "crz_" {
		t.Fatalf("token %q, want prefix crz_", got[0].Token)
	}
}

func TestMintSelfFixedTTL(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	g := ghGrant()
	g.TTL = 5 * time.Minute
	s := MintSpec{
		Owner: "laptop", Scope: "pool/app", Presenters: []string{"laptop"},
		Grants: []policy.Grant{g, keyGrant()}, Bindings: bindings(),
		Self: true, SelfTTL: 12 * time.Hour,
	}
	lease, expires, got, err := r.Mint(s)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	want := t0.Add(12 * time.Hour)
	if !expires.Equal(want) {
		t.Fatalf("expires = %v, want %v", expires, want)
	}
	for _, is := range got {
		sc, ok := r.Lookup(is.Token)
		if !ok || !sc.Expires.Equal(want) || !sc.Self || sc.Lease != lease {
			t.Fatalf("Lookup(%s) = %+v, %v; want Self and Expires %v", is.Env, sc, ok, want)
		}
	}
}

func TestMintTwiceTwoLeases(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	grants := []policy.Grant{ghGrant(), keyGrant()}
	seen := map[string]bool{}
	leases := map[string]bool{}
	for range 2 {
		lease, got := mint(t, r, spec("laptop", grants...))
		leases[lease] = true
		for _, is := range got {
			seen[is.Token] = true
		}
	}
	if len(seen) != 4 || len(leases) != 2 {
		t.Fatalf("distinct tokens = %d, leases = %d; want 4 and 2", len(seen), len(leases))
	}
	for tok := range seen {
		if _, ok := r.Lookup(tok); !ok {
			t.Errorf("Lookup(%q) = false after a second Mint, want true", tok)
		}
	}
	if n := len(r.Leases("laptop")); n != 2 {
		t.Fatalf("Leases(laptop) = %d, want 2", n)
	}
}

// TestMintRejects: Mint refuses input that would put an unvalidated value
// into a Scope, and issues no token.
func TestMintRejects(t *testing.T) {
	zeroTTL := ghGrant()
	zeroTTL.TTL = 0
	unbound := keyGrant()
	unbound.Secret = "missing"
	self := func(presenters []string, ttl time.Duration) MintSpec {
		s := spec("laptop", ghGrant())
		s.Presenters, s.Self, s.SelfTTL = presenters, true, ttl
		return s
	}
	with := func(f func(*MintSpec)) MintSpec {
		s := spec("laptop", ghGrant())
		f(&s)
		return s
	}
	cases := []struct {
		name string
		spec MintSpec
	}{
		{"no owner", with(func(s *MintSpec) { s.Owner = "" })},
		{"bad scope", with(func(s *MintSpec) { s.Scope = "pool//app" })},
		{"no presenters", with(func(s *MintSpec) { s.Presenters = nil })},
		{"empty presenter", with(func(s *MintSpec) { s.Presenters = []string{"worker-1", ""} })},
		{"no grants", with(func(s *MintSpec) { s.Grants = nil })},
		{"zero TTL", with(func(s *MintSpec) { s.Grants = []policy.Grant{keyGrant(), zeroTTL} })},
		{"no binding", with(func(s *MintSpec) { s.Grants = []policy.Grant{ghGrant(), unbound} })},
		{"self for another", self([]string{"worker-1"}, time.Hour)},
		{"self shared", self([]string{"laptop", "worker-1"}, time.Hour)},
		{"self no TTL", self([]string{"laptop"}, 0)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRegistry((&clock{now: t0}).Now)
			lease, _, got, err := r.Mint(tc.spec)
			if err == nil || got != nil || lease != "" {
				t.Fatalf("Mint = %q, %v, %v; want nothing and an error", lease, got, err)
			}
			if r.HostAllowed("example.com") || r.Prune() != 0 || r.RevokeOwner("laptop") != 0 {
				t.Fatalf("a refused Mint left tokens in the registry")
			}
		})
	}
}

// TestMintPresentersDeduplicated: the presenters of a lease are a sorted
// set, so DropPresenter removes a name once and for all.
func TestMintPresentersDeduplicated(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	s := spec("laptop", ghGrant())
	s.Presenters = []string{"worker-1", "laptop", "worker-1"}
	_, got := mint(t, r, s)
	sc, _ := r.Lookup(got[0].Token)
	if !reflect.DeepEqual(sc.Presenters, []string{"laptop", "worker-1"}) {
		t.Fatalf("Presenters = %v, want [laptop worker-1]", sc.Presenters)
	}
}

func TestRevoke(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	lease, mine := mint(t, r, spec("laptop", ghGrant(), keyGrant()))
	_, other := mint(t, r, spec("laptop", ghGrant()))
	if n, err := r.Revoke(lease, "worker-1"); !errors.Is(err, ErrNotOwner) || n != 0 {
		t.Fatalf("Revoke by another client = %d, %v; want 0, ErrNotOwner", n, err)
	}
	if n, err := r.Revoke(lease, "laptop"); err != nil || n != 2 {
		t.Fatalf("Revoke = %d, %v; want 2, nil", n, err)
	}
	for _, is := range mine {
		if _, ok := r.Lookup(is.Token); ok {
			t.Errorf("Lookup(%s) after Revoke = true", is.Env)
		}
	}
	if _, ok := r.Lookup(other[0].Token); !ok {
		t.Fatal("Revoke of one lease dropped another lease of the same owner")
	}
	if n, err := r.Revoke(lease, "laptop"); err != nil || n != 0 {
		t.Fatalf("second Revoke = %d, %v; want 0, nil", n, err)
	}
	if n, err := r.Revoke("ls_nope", "laptop"); err != nil || n != 0 {
		t.Fatalf("Revoke of an unknown lease = %d, %v; want 0, nil", n, err)
	}
}

func TestRevokeOwnerClosesDone(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	_, a := mint(t, r, spec("laptop", ghGrant()))
	_, b := mint(t, r, spec("laptop", ghGrant(), keyGrant()))
	_, other := mint(t, r, spec("laptop-2", ghGrant()))
	sa, _ := r.Lookup(a[0].Token)
	sb, _ := r.Lookup(b[1].Token)
	so, _ := r.Lookup(other[0].Token)
	if closed(sa.Done) || closed(sb.Done) || closed(so.Done) {
		t.Fatal("Done closed before RevokeOwner")
	}
	// "laptop-2" shares the prefix "laptop": the owner must match exactly.
	if n := r.RevokeOwner("laptop"); n != 3 {
		t.Fatalf("RevokeOwner = %d, want 3", n)
	}
	if !closed(sa.Done) || !closed(sb.Done) || closed(so.Done) {
		t.Fatal("RevokeOwner(laptop) must close the Done channels of its leases and only those")
	}
	if len(r.Leases("laptop")) != 0 || len(r.Leases("laptop-2")) != 1 {
		t.Fatal("RevokeOwner left leases of the owner or took another owner's")
	}
	if n := r.RevokeOwner("laptop"); n != 0 {
		t.Fatalf("second RevokeOwner = %d, want 0", n)
	}
	_, again := mint(t, r, spec("laptop", ghGrant()))
	if s, _ := r.Lookup(again[0].Token); closed(s.Done) {
		t.Fatal("a mint after RevokeOwner got a closed channel")
	}
}

func TestDropPresenterRevokesOrphans(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	_, solo := mint(t, r, spec("laptop", ghGrant()))
	shared := spec("laptop", keyGrant())
	shared.Presenters = []string{"worker-1", "worker-2"}
	_, both := mint(t, r, shared)
	ss, _ := r.Lookup(solo[0].Token)
	sb, _ := r.Lookup(both[0].Token)
	if n := r.DropPresenter("w1"); n != 0 {
		t.Fatalf("DropPresenter of an unknown name = %d, want 0", n)
	}
	if n := r.DropPresenter("worker-1"); n != 1 {
		t.Fatalf("DropPresenter(worker-1) = %d, want 1", n)
	}
	if !closed(ss.Done) {
		t.Fatal("the lease left with no presenters kept its Done open")
	}
	if _, ok := r.Lookup(solo[0].Token); ok {
		t.Fatal("the lease left with no presenters is still live")
	}
	after, ok := r.Lookup(both[0].Token)
	if !ok || !reflect.DeepEqual(after.Presenters, []string{"worker-2"}) {
		t.Fatalf("shared lease after DropPresenter = %+v, %v; want live with [worker-2]", after, ok)
	}
	// The dropped presenter's requests in flight end; new ones under the
	// narrowed lease get an open channel.
	if !closed(sb.Done) || closed(after.Done) {
		t.Fatal("DropPresenter must close the shared lease's old Done and give an open new one")
	}
	if r.HostAllowedFor("worker-1", "example.com") || !r.HostAllowedFor("worker-2", "example.com") {
		t.Fatal("HostAllowedFor does not follow DropPresenter")
	}
}

// TestDropPresenterSelfLease: a Self lease goes when its owner, its only
// presenter, is dropped.
func TestDropPresenterSelfLease(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	s := spec("laptop", ghGrant(), keyGrant())
	s.Presenters, s.Self, s.SelfTTL = []string{"laptop"}, true, 12*time.Hour
	_, got := mint(t, r, s)
	sc, _ := r.Lookup(got[0].Token)
	if n := r.DropPresenter("laptop"); n != 2 {
		t.Fatalf("DropPresenter(laptop) = %d, want 2", n)
	}
	if !closed(sc.Done) || len(r.Leases("laptop")) != 0 {
		t.Fatal("the Self lease survived its owner")
	}
}

func TestHostAllowedForPresenter(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	mint(t, r, spec("laptop", ghGrant()))
	cases := []struct {
		presenter, host string
		want            bool
	}{
		{"worker-1", "api.example.com", true},
		{"laptop", "api.example.com", false}, // the owner is not a presenter
		{"worker-1", "example.com", false},
		{"", "api.example.com", false},
	}
	for _, tc := range cases {
		if got := r.HostAllowedFor(tc.presenter, tc.host); got != tc.want {
			t.Errorf("HostAllowedFor(%q, %q) = %v, want %v", tc.presenter, tc.host, got, tc.want)
		}
	}
}

func TestExpiry(t *testing.T) {
	c := &clock{now: t0}
	r := NewRegistry(c.Now)
	_, got := mint(t, r, spec("laptop", ghGrant()))
	tok := got[0].Token
	c.Set(t0.Add(59 * time.Minute))
	if _, ok := r.Lookup(tok); !ok {
		t.Fatalf("Lookup at +59m = false, want true")
	}
	if !r.HostAllowed("api.example.com") || !r.HostAllowedFor("worker-1", "api.example.com") {
		t.Fatalf("HostAllowed at +59m = false, want true")
	}
	if n := r.Prune(); n != 0 {
		t.Fatalf("Prune at +59m = %d, want 0", n)
	}
	c.Set(t0.Add(60 * time.Minute))
	if _, ok := r.Lookup(tok); ok {
		t.Fatalf("Lookup at +60m = true, want false")
	}
	if r.HostAllowed("api.example.com") || r.HostAllowedFor("worker-1", "api.example.com") {
		t.Fatalf("HostAllowed after expiry = true, want false")
	}
	if len(r.Leases("laptop")) != 0 {
		t.Fatal("Leases lists an expired lease")
	}
	if n := r.Prune(); n != 1 {
		t.Fatalf("Prune = %d, want 1", n)
	}
	if n := r.Prune(); n != 0 {
		t.Fatalf("second Prune = %d, want 0", n)
	}
}

// TestMixedExpiry: one expired token must not hide a live one for the
// same host, nor take it along on Prune.
func TestMixedExpiry(t *testing.T) {
	c := &clock{now: t0}
	r := NewRegistry(c.Now)
	long := ghGrant()
	long.Env, long.TTL = "GH_TOKEN_LONG", 2*time.Hour
	_, got := mint(t, r, spec("laptop", ghGrant(), long))
	c.Set(t0.Add(90 * time.Minute))
	if !r.HostAllowed("api.example.com") {
		t.Fatalf("HostAllowed with one live token = false, want true")
	}
	if ls := r.Leases("laptop"); len(ls) != 1 || !ls[0].Expires.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("Leases = %+v, want one expiring with its live token", ls)
	}
	if n := r.Prune(); n != 1 {
		t.Fatalf("Prune = %d, want 1", n)
	}
	for _, is := range got {
		_, ok := r.Lookup(is.Token)
		if want := is.Env == "GH_TOKEN_LONG"; ok != want {
			t.Errorf("Lookup(%s) at +90m = %v, want %v", is.Env, ok, want)
		}
	}
}

func TestHostAllowed(t *testing.T) {
	empty := NewRegistry((&clock{now: t0}).Now)
	r := NewRegistry((&clock{now: t0}).Now)
	mint(t, r, spec("laptop", ghGrant()))
	cases := []struct {
		name string
		reg  *Registry
		host string
		want bool
	}{
		{"api.example.com", r, "api.example.com", true},
		{"other host", r, "example.com", false},
		{"empty registry", empty, "api.example.com", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.reg.HostAllowed(tc.host); got != tc.want {
				t.Fatalf("HostAllowed(%q) = %v, want %v", tc.host, got, tc.want)
			}
		})
	}
}

func TestLeases(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	a, _ := mint(t, r, spec("laptop", ghGrant(), keyGrant()))
	other := spec("laptop", keyGrant())
	other.Scope = "pool/other"
	b, _ := mint(t, r, other)
	mint(t, r, spec("laptop-2", ghGrant()))
	want := []LeaseInfo{
		{Lease: a, Scope: "pool/app", Presenters: []string{"worker-1"}, Expires: t0.Add(time.Hour), Created: t0},
		{Lease: b, Scope: "pool/other", Presenters: []string{"worker-1"}, Expires: t0.Add(2 * time.Hour), Created: t0},
	}
	got := r.Leases("laptop")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Leases = %+v, want %+v", got, want)
	}
	got[0].Presenters[0] = "changed"
	if r.Leases("laptop")[0].Presenters[0] != "worker-1" {
		t.Fatal("Leases returned the stored presenters slice")
	}
	if got := r.Leases("nobody"); len(got) != 0 {
		t.Fatalf("Leases(nobody) = %+v, want none", got)
	}
}

// TestScopeIsolated: neither the caller's slices nor a Lookup result can
// change a stored token.
func TestScopeIsolated(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	s := spec("laptop", ghGrant())
	_, got := mint(t, r, s)
	s.Grants[0].Allow[0].Host = "evil.example.com"
	s.Grants[0].Allow[0].Paths[0] = "/"
	s.Presenters[0] = "laptop"
	s.Bindings["gh-app"].DenyPaths[0] = "/other/"
	sc, _ := r.Lookup(got[0].Token)
	sc.Rules[1].Methods[0] = "DELETE"
	sc.Presenters[0] = "laptop"
	sc.DenyPaths[0] = "/other/"
	sc, _ = r.Lookup(got[0].Token)
	if !reflect.DeepEqual(sc.Rules, ghGrant().Allow) {
		t.Fatalf("stored rules = %+v, want %+v", sc.Rules, ghGrant().Allow)
	}
	if !reflect.DeepEqual(sc.Presenters, []string{"worker-1"}) || !reflect.DeepEqual(sc.DenyPaths, []string{"/admin/"}) {
		t.Fatalf("stored presenters %v, deny paths %v changed", sc.Presenters, sc.DenyPaths)
	}
	if r.HostAllowed("evil.example.com") || r.HostAllowedFor("laptop", "api.example.com") {
		t.Fatalf("the registry follows a change to the caller's spec")
	}
}

func TestNilClockUsesTimeNow(t *testing.T) {
	r := NewRegistry(nil)
	_, got := mint(t, r, spec("laptop", ghGrant()))
	s, ok := r.Lookup(got[0].Token)
	if !ok {
		t.Fatalf("Lookup = false, want true")
	}
	if d := time.Until(s.Expires); d <= 0 || d > time.Hour {
		t.Fatalf("Expires in %v, want within (0, 1h]", d)
	}
}

// TestConcurrentUse runs under -race: Lookup and the host checks against
// concurrent Mint, Renew, Revoke, DropPresenter and Prune.
func TestConcurrentUse(t *testing.T) {
	c := &clock{now: t0}
	r := NewRegistry(c.Now)
	grants := []policy.Grant{ghGrant(), keyGrant()}
	var wg sync.WaitGroup
	for w := range 4 {
		owner := fmt.Sprintf("laptop-%d", w)
		wg.Go(func() {
			for i := range 200 {
				s := spec(owner, grants...)
				s.Presenters = []string{owner, "worker-1"}
				lease, _, got, err := r.Mint(s)
				if err != nil {
					t.Errorf("Mint: %v", err)
					return
				}
				r.Lookup(got[0].Token)
				r.HostAllowed("api.example.com")
				r.HostAllowedFor(owner, "api.example.com")
				r.Leases(owner)
				if i%7 == 0 {
					r.Renew(lease, owner, grants, bindings(), time.Hour)
				}
				if i%10 == 0 {
					r.Revoke(lease, owner)
				}
				if i%13 == 0 {
					r.DropPresenter(owner)
				}
				if i%17 == 0 {
					r.RevokeOwner(owner)
				}
			}
		})
	}
	wg.Go(func() {
		for i := range 200 {
			c.Set(t0.Add(time.Duration(i) * time.Minute))
			r.Prune()
			r.DropPresenter("worker-1")
		}
	})
	wg.Wait()
}

func TestMintCap(t *testing.T) {
	if r := NewRegistry(nil); r.max != MaxLive || MaxLive != 1024 {
		t.Fatalf("cap = %d (MaxLive %d), want 1024", r.max, MaxLive)
	}
	c := &clock{now: t0}
	r := NewRegistry(c.Now)
	r.max = 3
	_, first := mint(t, r, spec("laptop", ghGrant(), keyGrant()))
	if err := r.Room(1); err != nil {
		t.Fatalf("Room(1) = %v, want nil", err)
	}
	if err := r.Room(2); !errors.Is(err, ErrFull) {
		t.Fatalf("Room(2) = %v, want ErrFull", err)
	}
	lease, _, got, err := r.Mint(spec("laptop-2", ghGrant(), keyGrant()))
	if !errors.Is(err, ErrFull) || got != nil || lease != "" {
		t.Fatalf("Mint beyond the cap = %q, %v, %v; want ErrFull", lease, got, err)
	}
	if n := r.RevokeOwner("laptop-2"); n != 0 {
		t.Fatalf("a refused Mint added %d tokens", n)
	}
	// Expired tokens that Prune has not dropped yet do not count.
	c.Set(t0.Add(3 * time.Hour))
	mint(t, r, spec("laptop-2", ghGrant(), keyGrant()))
	if _, ok := r.Lookup(first[0].Token); ok {
		t.Fatal("expired token still live")
	}
}

// TestPruneClosesDone: an expired token's requests in flight end when
// Prune drops it; a live token of the same lease is untouched.
func TestPruneClosesDone(t *testing.T) {
	c := &clock{now: t0}
	r := NewRegistry(c.Now)
	long := ghGrant()
	long.Env, long.TTL = "GH_TOKEN_LONG", 2*time.Hour
	_, got := mint(t, r, spec("laptop", ghGrant(), long))
	done := map[string]<-chan struct{}{}
	for _, is := range got {
		s, _ := r.Lookup(is.Token)
		done[is.Env] = s.Done
	}
	c.Set(t0.Add(90 * time.Minute))
	if closed(done["GH_TOKEN"]) {
		t.Fatal("Done closed before Prune")
	}
	if n := r.Prune(); n != 1 {
		t.Fatalf("Prune = %d, want 1", n)
	}
	if !closed(done["GH_TOKEN"]) || closed(done["GH_TOKEN_LONG"]) {
		t.Fatal("Prune must close the expired token's Done and only that one")
	}
}

func TestRenewExtendsExpiry(t *testing.T) {
	c := &clock{now: t0}
	r := NewRegistry(c.Now)
	lease, got := mint(t, r, spec("laptop", ghGrant(), keyGrant()))
	c.Set(t0.Add(50 * time.Minute))
	exp, err := r.Renew(lease, "laptop", []policy.Grant{ghGrant(), keyGrant()}, bindings(), maxSession)
	if want := t0.Add(110 * time.Minute); err != nil || !exp.Equal(want) {
		t.Fatalf("Renew = %v, %v; want %v, nil", exp, err, want)
	}
	for _, is := range got {
		s, ok := r.Lookup(is.Token)
		if !ok {
			t.Fatalf("Lookup(%s) after Renew = false", is.Env)
		}
		ttl := ghGrant().TTL
		if is.Env == "API_KEY" {
			ttl = keyGrant().TTL
		}
		if want := t0.Add(50*time.Minute + ttl); !s.Expires.Equal(want) {
			t.Errorf("%s Expires = %v, want %v", is.Env, s.Expires, want)
		}
		if !s.Started.Equal(t0) {
			t.Errorf("%s Started = %v, want %v (renew keeps it)", is.Env, s.Started, t0)
		}
	}
	// Past the first expiry, the renewed tokens still work.
	c.Set(t0.Add(70 * time.Minute))
	for _, is := range got {
		if _, ok := r.Lookup(is.Token); !ok {
			t.Errorf("Lookup(%s) past the first expiry = false", is.Env)
		}
	}
	if n := r.Prune(); n != 0 {
		t.Fatalf("Prune after Renew = %d, want 0", n)
	}
}

func TestRenewOnlyOwner(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	lease, got := mint(t, r, spec("a", ghGrant()))
	before, _ := r.Lookup(got[0].Token)
	if _, err := r.Renew(lease, "b", []policy.Grant{ghGrant()}, bindings(), maxSession); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("Renew by b = %v, want ErrNotOwner", err)
	}
	if after, ok := r.Lookup(got[0].Token); !ok || !after.Expires.Equal(before.Expires) {
		t.Fatalf("a refused Renew changed the lease: %+v, %v", after, ok)
	}
}

func TestRenewSelfLeaseRefused(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	s := spec("laptop", ghGrant())
	s.Presenters, s.Self, s.SelfTTL = []string{"laptop"}, true, 12*time.Hour
	lease, got := mint(t, r, s)
	if _, err := r.Renew(lease, "laptop", []policy.Grant{ghGrant()}, bindings(), maxSession); !errors.Is(err, ErrSelfLease) {
		t.Fatalf("Renew of a Self lease = %v, want ErrSelfLease", err)
	}
	if sc, ok := r.Lookup(got[0].Token); !ok || !sc.Expires.Equal(t0.Add(12*time.Hour)) {
		t.Fatalf("a refused Renew changed the Self lease: %+v, %v", sc, ok)
	}
}

func TestRenewAfterExpiryFails(t *testing.T) {
	c := &clock{now: t0}
	r := NewRegistry(c.Now)
	lease, got := mint(t, r, spec("laptop", ghGrant()))
	s, _ := r.Lookup(got[0].Token)
	c.Set(t0.Add(time.Hour))
	if _, err := r.Renew(lease, "laptop", []policy.Grant{ghGrant()}, bindings(), maxSession); !errors.Is(err, ErrNoTokens) {
		t.Fatalf("Renew after expiry = %v; want ErrNoTokens", err)
	}
	if _, ok := r.Lookup(got[0].Token); ok {
		t.Fatal("an expired token came back to life")
	}
	if !closed(s.Done) {
		t.Fatal("Renew left the expired token's Done open")
	}
	if _, err := r.Renew("ls_nope", "laptop", []policy.Grant{ghGrant()}, bindings(), maxSession); !errors.Is(err, ErrNoTokens) {
		t.Fatalf("Renew of an unknown lease = %v; want ErrNoTokens", err)
	}
}

// TestRenewAppliesCurrentScope: renew replaces the rules and the binding
// with the current ones, so a rule removed from the scope stops working.
func TestRenewAppliesCurrentScope(t *testing.T) {
	c := &clock{now: t0}
	r := NewRegistry(c.Now)
	two := ghGrant()
	two.Allow = append(two.Allow, policy.Rule{Host: "example.com", Methods: []string{"GET"}, Paths: []string{"/"}})
	lease, got := mint(t, r, spec("laptop", two))
	tight := ghGrant()
	tight.Allow = tight.Allow[:1]
	tight.Allow[0].Methods = []string{"GET"}
	tight.TTL = 5 * time.Minute
	b := bindings()
	b["gh-app"] = policy.Binding{Hosts: []string{"api.example.com"}, Header: "X-Api-Key", DenyPaths: []string{"/x/"}}
	if _, err := r.Renew(lease, "laptop", []policy.Grant{tight}, b, maxSession); err != nil {
		t.Fatal(err)
	}
	s, ok := r.Lookup(got[0].Token)
	if !ok {
		t.Fatal("token gone after Renew")
	}
	if !reflect.DeepEqual(s.Rules, tight.Allow) || s.Header != "X-Api-Key" || !reflect.DeepEqual(s.DenyPaths, []string{"/x/"}) {
		t.Fatalf("scope after Renew = %+v, want rules %+v and the new binding", s, tight.Allow)
	}
	if r.HostAllowed("example.com") {
		t.Fatal("HostAllowed(example.com) after the rule was removed")
	}
	if want := t0.Add(5 * time.Minute); !s.Expires.Equal(want) {
		t.Fatalf("Expires = %v, want %v (the new TTL)", s.Expires, want)
	}
	// The caller's grant cannot change the stored rules afterwards.
	tight.Allow[0].Host = "evil.example.com"
	if r.HostAllowed("evil.example.com") {
		t.Fatal("Renew kept a reference to the caller's rules")
	}
}

func TestRenewDropsRemovedGrant(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	lease, got := mint(t, r, spec("laptop", ghGrant(), keyGrant()))
	scopes := map[string]Scope{}
	for _, is := range got {
		scopes[is.Env], _ = r.Lookup(is.Token)
	}
	exp, err := r.Renew(lease, "laptop", []policy.Grant{keyGrant()}, bindings(), maxSession)
	if err != nil || !exp.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("Renew = %v, %v; want %v, nil", exp, err, t0.Add(2*time.Hour))
	}
	for _, is := range got {
		_, ok := r.Lookup(is.Token)
		if want := is.Env == "API_KEY"; ok != want {
			t.Errorf("Lookup(%s) = %v, want %v", is.Env, ok, want)
		}
	}
	if !closed(scopes["GH_TOKEN"].Done) || closed(scopes["API_KEY"].Done) {
		t.Fatal("Renew must close the dropped token's Done and only that one")
	}
	// A grant whose secret lost its binding is dropped too.
	if _, err := r.Renew(lease, "laptop", []policy.Grant{keyGrant()}, nil, maxSession); !errors.Is(err, ErrNoTokens) {
		t.Fatalf("Renew with no bindings = %v; want ErrNoTokens", err)
	}
	if !closed(scopes["API_KEY"].Done) || len(r.Leases("laptop")) != 0 {
		t.Fatal("a lease left with no tokens is still listed")
	}
}

func TestRenewMaxSession(t *testing.T) {
	c := &clock{now: t0}
	r := NewRegistry(c.Now)
	renew := func(lease string, max time.Duration) error {
		_, err := r.Renew(lease, "laptop", []policy.Grant{ghGrant()}, bindings(), max)
		return err
	}
	lease, got := mint(t, r, spec("laptop", ghGrant()))
	// Near the cap, the lease ends at Started+max, not now+TTL.
	c.Set(t0.Add(50 * time.Minute))
	if err := renew(lease, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	c.Set(t0.Add(100 * time.Minute))
	if err := renew(lease, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	if s, _ := r.Lookup(got[0].Token); !s.Expires.Equal(t0.Add(2 * time.Hour)) {
		t.Fatalf("Expires = %v, want Started+max %v", s.Expires, t0.Add(2*time.Hour))
	}
	c.Set(t0.Add(119 * time.Minute))
	if err := renew(lease, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	// The renewed lease ends at the bound; at the bound, renew reports
	// the limit, not a lapsed lease.
	c.Set(t0.Add(2 * time.Hour))
	if _, ok := r.Lookup(got[0].Token); ok {
		t.Fatal("token live at Started+max")
	}
	if err := renew(lease, 2*time.Hour); !errors.Is(err, ErrMaxSession) {
		t.Fatalf("Renew at Started+max = %v, want ErrMaxSession", err)
	}
	lease, got = mint(t, r, spec("laptop", ghGrant()))
	s, _ := r.Lookup(got[0].Token)
	c.Set(t0.Add(3*time.Hour - time.Minute))
	// A shorter max later still cuts at its own bound.
	if err := renew(lease, 30*time.Minute); !errors.Is(err, ErrMaxSession) {
		t.Fatalf("Renew past max = %v; want ErrMaxSession", err)
	}
	if _, ok := r.Lookup(got[0].Token); ok {
		t.Fatal("token live after ErrMaxSession")
	}
	if !closed(s.Done) {
		t.Fatal("ErrMaxSession must close Done")
	}
	if n := r.RevokeOwner("laptop"); n != 0 {
		t.Fatalf("ErrMaxSession left %d tokens", n)
	}
}

// TestRenewOtherLeaseUntouched: renew changes only the tokens of its lease.
func TestRenewOtherLeaseUntouched(t *testing.T) {
	c := &clock{now: t0}
	r := NewRegistry(c.Now)
	lease, _ := mint(t, r, spec("laptop", ghGrant()))
	_, other := mint(t, r, spec("laptop", ghGrant()))
	c.Set(t0.Add(30 * time.Minute))
	if _, err := r.Renew(lease, "laptop", nil, bindings(), maxSession); !errors.Is(err, ErrNoTokens) {
		t.Fatalf("Renew = %v, want ErrNoTokens", err)
	}
	if s, ok := r.Lookup(other[0].Token); !ok || !s.Expires.Equal(t0.Add(time.Hour)) || closed(s.Done) {
		t.Fatalf("other lease changed by Renew: %+v, %v", s, ok)
	}
}

// TestRenewScopeChangeClosesDone: a renew that changes a token's rules,
// secret or binding ends the requests in flight under the old scope; one
// that changes nothing keeps them.
func TestRenewScopeChangeClosesDone(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	lease, got := mint(t, r, spec("laptop", ghGrant()))
	renew := func(g policy.Grant, b map[string]policy.Binding) Scope {
		t.Helper()
		if _, err := r.Renew(lease, "laptop", []policy.Grant{g}, b, maxSession); err != nil {
			t.Fatal(err)
		}
		s, _ := r.Lookup(got[0].Token)
		return s
	}
	before, _ := r.Lookup(got[0].Token)
	same := renew(ghGrant(), bindings())
	if closed(before.Done) || same.Done != before.Done {
		t.Fatal("an unchanged renew replaced or closed Done")
	}
	tight := ghGrant()
	tight.Allow = tight.Allow[:1]
	after := renew(tight, bindings())
	if !closed(before.Done) || closed(after.Done) {
		t.Fatal("a rule change must close the old Done and give an open new one")
	}
	moved := tight
	moved.Secret = "api-key"
	last := renew(moved, bindings())
	if !closed(after.Done) || closed(last.Done) || last.Secret != "api-key" || last.Header != "X-Api-Key" {
		t.Fatalf("a secret change must close Done and switch the secret: %+v", last)
	}
	b := bindings()
	b["api-key"] = policy.Binding{Hosts: []string{"example.com"}, Header: "X-Api-Key", DenyPaths: []string{"/admin/"}}
	denied := renew(moved, b)
	if !closed(last.Done) || closed(denied.Done) {
		t.Fatal("a deny path change must close the old Done")
	}
	// Revoke closes the current channel without a double close.
	if n, err := r.Revoke(lease, "laptop"); err != nil || n != 1 {
		t.Fatalf("Revoke = %d, %v", n, err)
	}
	if !closed(denied.Done) {
		t.Fatal("Revoke left the current Done open")
	}
}

func TestRevokeScope(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	_, a := mint(t, r, spec("laptop", ghGrant()))
	_, b := mint(t, r, spec("backend", keyGrant()))
	other := spec("laptop", ghGrant())
	other.Scope = "pool/other"
	_, c := mint(t, r, other)
	sa, _ := r.Lookup(a[0].Token)
	sb, _ := r.Lookup(b[0].Token)
	if n := r.RevokeScope("pool/app"); n != 2 {
		t.Fatalf("RevokeScope removed %d tokens, want 2", n)
	}
	if !closed(sa.Done) || !closed(sb.Done) {
		t.Fatal("RevokeScope left Done open")
	}
	if _, ok := r.Lookup(c[0].Token); !ok {
		t.Fatal("RevokeScope removed a lease of another scope")
	}
	if n := r.RevokeScope("pool/app"); n != 0 {
		t.Fatalf("second RevokeScope removed %d", n)
	}
}

func TestRevokeSecret(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	_, both := mint(t, r, spec("laptop", ghGrant(), keyGrant()))
	_, gh := mint(t, r, spec("backend", ghGrant()))
	_, key := mint(t, r, spec("backend", keyGrant()))
	// The whole lease of a token for the secret goes, its other tokens too.
	if n := r.RevokeSecret("gh-app"); n != 3 {
		t.Fatalf("RevokeSecret removed %d tokens, want 3", n)
	}
	for _, is := range append(both, gh...) {
		if _, ok := r.Lookup(is.Token); ok {
			t.Fatalf("token %s still live", is.Env)
		}
	}
	if _, ok := r.Lookup(key[0].Token); !ok {
		t.Fatal("RevokeSecret removed a lease without the secret")
	}
}

func TestRevokeOwnerScope(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	_, mine := mint(t, r, spec("laptop", ghGrant()))
	_, theirs := mint(t, r, spec("backend", ghGrant()))
	other := spec("laptop", ghGrant())
	other.Scope = "pool/other"
	_, mineOther := mint(t, r, other)
	if n := r.RevokeOwnerScope("laptop", "pool/app"); n != 1 {
		t.Fatalf("RevokeOwnerScope removed %d tokens, want 1", n)
	}
	if _, ok := r.Lookup(mine[0].Token); ok {
		t.Fatal("lease of laptop in pool/app still live")
	}
	if _, ok := r.Lookup(theirs[0].Token); !ok {
		t.Fatal("lease of another owner revoked")
	}
	if _, ok := r.Lookup(mineOther[0].Token); !ok {
		t.Fatal("lease of laptop in another scope revoked")
	}
}

func TestSecretLive(t *testing.T) {
	c := &clock{now: t0}
	r := NewRegistry(c.Now)
	if r.SecretLive("gh-app") {
		t.Fatal("SecretLive with no lease = true")
	}
	lease, _ := mint(t, r, spec("laptop", ghGrant()))
	if !r.SecretLive("gh-app") {
		t.Fatal("SecretLive with a live lease = false")
	}
	if r.SecretLive("api-key") {
		t.Fatal("SecretLive of a secret no lease holds = true")
	}
	if _, err := r.Revoke(lease, "laptop"); err != nil {
		t.Fatal(err)
	}
	if r.SecretLive("gh-app") {
		t.Fatal("SecretLive after Revoke = true")
	}
	mint(t, r, spec("laptop", ghGrant()))
	c.Set(t0.Add(ghGrant().TTL))
	if r.SecretLive("gh-app") {
		t.Fatal("SecretLive with an expired lease = true")
	}
}

func TestSecretsFor(t *testing.T) {
	c := &clock{now: t0}
	r := NewRegistry(c.Now)
	lease, _ := mint(t, r, spec("laptop", ghGrant(), keyGrant()))
	if got := r.SecretsFor("worker-1"); !slices.Equal(got, []string{"api-key", "gh-app"}) {
		t.Fatalf("SecretsFor(worker-1) = %q, want [api-key gh-app]", got)
	}
	if got := r.SecretsFor("laptop"); len(got) != 0 {
		t.Fatalf("SecretsFor(laptop) = %q, want none: the owner is not a presenter", got)
	}
	c.Set(t0.Add(ghGrant().TTL))
	if got := r.SecretsFor("worker-1"); !slices.Equal(got, []string{"api-key"}) {
		t.Fatalf("SecretsFor(worker-1) after gh-app expired = %q, want [api-key]", got)
	}
	if _, err := r.Revoke(lease, "laptop"); err != nil {
		t.Fatal(err)
	}
	if got := r.SecretsFor("worker-1"); len(got) != 0 {
		t.Fatalf("SecretsFor(worker-1) after Revoke = %q, want none", got)
	}
}

const (
	opA = "0123456789abcdef0123456789abcdef"
	opB = "fedcba9876543210fedcba9876543210"
)

// opMint runs one mint under the operation id op of owner with body, as
// the service does: BeginOp, Mint, CommitOp. A replay is returned as is.
func opMint(t *testing.T, r *Registry, owner, op, body string) (string, *OpReplay) {
	t.Helper()
	replay, err := r.BeginOp(owner, op, body)
	if err != nil {
		t.Fatalf("BeginOp: %v", err)
	}
	if replay != nil {
		return replay.Lease, replay
	}
	s := spec(owner, ghGrant())
	s.OperationID = op
	lease, _ := mint(t, r, s)
	r.CommitOp(owner, op, lease, maxSession, "payload")
	return lease, nil
}

func TestOpReplayReturnsSameLease(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	lease, replay := opMint(t, r, "laptop", opA, "body-1")
	if replay != nil {
		t.Fatal("the first mint of an operation id was a replay")
	}
	got, replay := opMint(t, r, "laptop", opA, "body-1")
	if replay == nil || got != lease {
		t.Fatalf("replay = %+v, want lease %s", replay, lease)
	}
	if len(replay.Tokens) != 1 || replay.Tokens[0].Env != "GH_TOKEN" || !replay.Expires.Equal(t0.Add(time.Hour)) || replay.Payload != "payload" {
		t.Fatalf("replay = %+v, want the lease's token, expiry and payload", replay)
	}
	if sc, ok := r.Lookup(replay.Tokens[0].Token); !ok || sc.Lease != lease {
		t.Fatal("the replayed token is not the live token of the lease")
	}
	// Another owner's operation id is another key.
	if _, replay := opMint(t, r, "laptop-2", opA, "body-1"); replay != nil {
		t.Fatal("an operation id of another owner replayed the lease")
	}
	if n := len(r.Leases("laptop")); n != 1 {
		t.Fatalf("laptop has %d leases, want 1", n)
	}
}

func TestOpConflict(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	opMint(t, r, "laptop", opA, "body-1")
	if _, err := r.BeginOp("laptop", opA, "body-2"); !errors.Is(err, ErrOpConflict) {
		t.Fatalf("BeginOp with another body = %v, want ErrOpConflict", err)
	}
	// An operation in flight with another body is a conflict too, at once.
	if replay, err := r.BeginOp("laptop", opB, "body-1"); replay != nil || err != nil {
		t.Fatalf("BeginOp = %+v, %v", replay, err)
	}
	if _, err := r.BeginOp("laptop", opB, "body-2"); !errors.Is(err, ErrOpConflict) {
		t.Fatalf("BeginOp in flight with another body = %v, want ErrOpConflict", err)
	}
}

func TestOpGoneAfterRevokeOrExpiry(t *testing.T) {
	c := &clock{now: t0}
	r := NewRegistry(c.Now)
	lease, _ := opMint(t, r, "laptop", opA, "body-1")
	if _, err := r.Revoke(lease, "laptop"); err != nil {
		t.Fatal(err)
	}
	if replay, err := r.BeginOp("laptop", opA, "body-1"); !errors.Is(err, ErrOpGone) || replay != nil {
		t.Fatalf("BeginOp after revoke = %+v, %v; want ErrOpGone", replay, err)
	}
	opMint(t, r, "laptop", opB, "body-1")
	c.Set(t0.Add(2 * time.Hour))
	if replay, err := r.BeginOp("laptop", opB, "body-1"); !errors.Is(err, ErrOpGone) || replay != nil {
		t.Fatalf("BeginOp after expiry = %+v, %v; want ErrOpGone", replay, err)
	}
}

func TestOpAbortFreesID(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	if _, err := r.BeginOp("laptop", opA, "body-1"); err != nil {
		t.Fatal(err)
	}
	r.AbortOp("laptop", opA)
	if replay, err := r.BeginOp("laptop", opA, "body-2"); replay != nil || err != nil {
		t.Fatalf("BeginOp after abort = %+v, %v; want a new operation", replay, err)
	}
}

// TestOpConcurrentWaits: a second BeginOp of an operation in flight waits
// for it and then replays its lease, or starts again after an abort.
func TestOpConcurrentWaits(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	if _, err := r.BeginOp("laptop", opA, "body-1"); err != nil {
		t.Fatal(err)
	}
	type result struct {
		replay *OpReplay
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		replay, err := r.BeginOp("laptop", opA, "body-1")
		ch <- result{replay, err}
	}()
	select {
	case res := <-ch:
		t.Fatalf("BeginOp of an operation in flight returned at once: %+v", res)
	case <-time.After(50 * time.Millisecond):
	}
	s := spec("laptop", ghGrant())
	s.OperationID = opA
	lease, _ := mint(t, r, s)
	r.CommitOp("laptop", opA, lease, maxSession, nil)
	res := <-ch
	if res.err != nil || res.replay == nil || res.replay.Lease != lease {
		t.Fatalf("waiting BeginOp = %+v, %v; want a replay of %s", res.replay, res.err, lease)
	}

	if _, err := r.BeginOp("laptop", opB, "body-1"); err != nil {
		t.Fatal(err)
	}
	go func() {
		replay, err := r.BeginOp("laptop", opB, "body-1")
		ch <- result{replay, err}
	}()
	time.Sleep(20 * time.Millisecond)
	r.AbortOp("laptop", opB)
	if res := <-ch; res.err != nil || res.replay != nil {
		t.Fatalf("BeginOp after the abort = %+v, %v; want a new operation", res.replay, res.err)
	}
}

// TestOpRecordTTL: a record lives until its lease's start plus the keep
// given to CommitOp; after that the id starts a new operation.
func TestOpRecordTTL(t *testing.T) {
	c := &clock{now: t0}
	r := NewRegistry(c.Now)
	opMint(t, r, "laptop", opA, "body-1")
	c.Set(t0.Add(maxSession - time.Second))
	if _, err := r.BeginOp("laptop", opA, "body-1"); !errors.Is(err, ErrOpGone) {
		t.Fatalf("BeginOp inside the keep = %v, want ErrOpGone", err)
	}
	c.Set(t0.Add(maxSession))
	if replay, err := r.BeginOp("laptop", opA, "body-2"); replay != nil || err != nil {
		t.Fatalf("BeginOp after the keep = %+v, %v; want a new operation", replay, err)
	}
	r.mu.RLock()
	n := len(r.ops)
	r.mu.RUnlock()
	if n != 1 {
		t.Fatalf("%d records, want the expired one dropped", n)
	}
}

// TestMintRegistryBounded: the records stay within the cap. Records of
// ended leases go first; when every record is in flight or holds a live
// lease, a new operation is ErrFull.
func TestMintRegistryBounded(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	r.max = 3
	for i := range 10 {
		op := fmt.Sprintf("%032x", i)
		lease, _ := opMint(t, r, "laptop", op, "body")
		if _, err := r.Revoke(lease, "laptop"); err != nil {
			t.Fatal(err)
		}
		r.mu.RLock()
		n := len(r.ops)
		r.mu.RUnlock()
		if n > 3 {
			t.Fatalf("%d records after %d operations, want at most 3", n, i+1)
		}
	}
	for i := range 3 {
		if _, err := r.BeginOp("laptop", fmt.Sprintf("%032x", 100+i), "body"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.BeginOp("laptop", opA, "body"); !errors.Is(err, ErrFull) {
		t.Fatalf("BeginOp with every record in flight = %v, want ErrFull", err)
	}
}

func TestLeasesCarryOperationAndStart(t *testing.T) {
	r := NewRegistry((&clock{now: t0}).Now)
	s := spec("laptop", ghGrant())
	s.OperationID = opA
	s.ScopeHash = "hash-1"
	lease, _ := mint(t, r, s)
	got := r.Leases("laptop")
	if len(got) != 1 || got[0].Lease != lease || got[0].OperationID != opA || !got[0].Created.Equal(t0) || got[0].ScopeHash != "hash-1" {
		t.Fatalf("Leases = %+v, want the operation id, start and scope hash", got)
	}
}
