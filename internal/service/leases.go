// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"time"

	"github.com/dantoac/credenza/internal/audit"
	"github.com/dantoac/credenza/internal/client"
	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/store"
	"github.com/dantoac/credenza/internal/token"
)

// MaxMintEnvs is the most env names a mint may list to narrow its grants.
const MaxMintEnvs = 3

// MintRequest asks for a lease on Scope (empty: the client's
// DefaultScope), narrowed to the grants of Envs when not empty, for the
// clients in Presenters (empty: the minting client itself).
type MintRequest struct {
	Scope      string
	Envs       []string
	Presenters []string
}

// MintResult is a minted lease: its id, the earliest expiry of its
// tokens, the tokens sorted by env, the public description of the secret
// behind each env, and the union of the Unset and LocalLogin lists of
// the grants minted.
type MintResult struct {
	Lease      string
	Expires    time.Time
	Tokens     []token.Issued
	Secrets    map[string]SecretMeta // by env
	Unset      []string
	LocalLogin []string
}

// SecretMeta is what a client may know of the secret behind a token so
// it can prepare the tool that uses it: its type and, for a renewable
// secret, its profile and public metadata. Never a value.
type SecretMeta struct {
	Type    string // store.TypeStatic or store.TypeRefresh
	Profile string
	Meta    map[string]string
}

// metaOf returns the public description of sec, sharing no memory with it.
func metaOf(sec store.Secret) SecretMeta {
	if !sec.Renewable() {
		return SecretMeta{Type: store.TypeStatic}
	}
	return SecretMeta{Type: store.TypeRefresh, Profile: sec.Profile, Meta: maps.Clone(sec.Meta)}
}

// secretMetas returns the description of the secret of every grant, by env.
func secretMetas(d *store.Data, grants []policy.Grant) map[string]SecretMeta {
	out := make(map[string]SecretMeta, len(grants))
	for _, g := range grants {
		out[g.Env] = metaOf(d.Secrets[g.Secret])
	}
	return out
}

// needsLogin returns the first renewable secret of grants that waits for
// a new login and its refusal: ErrConflict with the same line the proxy
// answers, written to the audit log as a deny "needs-login".
func (s *Service) needsLogin(d *store.Data, grants []policy.Grant) (string, error) {
	for _, g := range grants {
		if !d.Secrets[g.Secret].Renewable() || s.refreshStatus(g.Secret).State != "needs-login" {
			continue
		}
		return g.Secret, &deniedError{reason: "needs-login", err: &kindError{
			kind: ErrConflict, msg: fmt.Sprintf("secret %s needs a new login", g.Secret),
		}}
	}
	return "", nil
}

// Mint opens a lease for p. p needs the mint permission and the scope in
// its Mint list. A lease for p itself (no presenters, or only p) needs
// the proxy permission and lasts MaxSelf; otherwise p may not be among
// the presenters (ErrUsage), each presenter must exist, hold proxy and
// accept p, and the lease follows the grants' TTL.
// Every rule host must pass the CA. A grant whose renewable secret waits
// for a new login refuses the mint with ErrConflict. Refusals are
// written to the audit log as "mint" denies with reason "perm", "scope",
// "env", "presenter" or "needs-login" (naming the secret); a mint writes
// one allow per grant, with the lease id, after the registry insert, and
// a failed write revokes the lease. The result describes the secret of
// each env (SecretMeta).
func (s *Service) Mint(p Principal, r MintRequest) (MintResult, error) {
	ev := audit.Event{Event: "mint", Actor: p.Name, Scope: r.Scope}
	d := s.State.View()
	c, err := caller(d, p, client.Mint)
	if err != nil {
		return MintResult{}, s.refused(ev, err)
	}
	name := r.Scope
	if name == "" {
		name = c.DefaultScope
	}
	ev.Scope = name
	if name == "" {
		return MintResult{}, usage("no scope given and the client has no default scope")
	}
	if !policy.ValidScopeName(name) {
		return MintResult{}, usage("invalid scope name %q", name)
	}
	if err := checkEnvs(r.Envs); err != nil {
		return MintResult{}, err
	}
	sc, ok := d.Scopes[name]
	if !ok || !slices.Contains(c.Mint, name) {
		return MintResult{}, s.refused(ev, deny("scope", "client %q may not mint scope %q", p.Name, name))
	}
	grants := sc.Grants
	if len(r.Envs) > 0 {
		var missing string
		if grants, missing = selectGrants(grants, r.Envs); missing != "" {
			return MintResult{}, s.refused(ev, deny("env", "scope %q has no grant for %s", name, missing))
		}
	}
	presenters, self, err := presentersFor(d, p.Name, c, r.Presenters)
	if err != nil {
		return MintResult{}, s.refused(ev, err)
	}
	if secret, err := s.needsLogin(d, grants); err != nil {
		ev.Secret = secret
		return MintResult{}, s.refused(ev, err)
	}
	bindings := bindingsFor(d, grants)
	metas := secretMetas(d, grants)
	if err := s.checkHosts(grants); err != nil {
		return MintResult{}, err
	}
	id, exp, issued, err := s.Tokens.Mint(token.MintSpec{
		Owner: p.Name, Scope: name, Presenters: presenters,
		Grants: grants, Bindings: bindings, Self: self, SelfTTL: s.maxSelf(),
	})
	if errors.Is(err, token.ErrFull) {
		return MintResult{}, conflict("%v", err)
	}
	if err != nil {
		return MintResult{}, err
	}
	// A change saved since the view was read (a client, presenter, scope
	// or secret binding changed or removed) revoked its leases before this
	// one existed: check again against the view now, which a later change
	// cannot miss, since it revokes after it publishes.
	if err := recheckMint(s.State.View(), p, name, sc, grants, bindings, metas, presenters, self); err != nil {
		s.Tokens.Revoke(id, p.Name)
		return MintResult{}, s.refused(ev, err)
	}
	for _, g := range grants {
		allow := audit.Event{Event: "mint", Actor: p.Name, Lease: id, Scope: name, Secret: g.Secret, Decision: "allow"}
		if err := s.Audit.Write(allow); err != nil {
			s.Tokens.Revoke(id, p.Name)
			return MintResult{}, err
		}
	}
	res := MintResult{Lease: id, Expires: exp, Tokens: issued, Secrets: metas}
	for _, g := range grants {
		res.Unset = appendNew(res.Unset, g.Unset)
		res.LocalLogin = appendNew(res.LocalLogin, g.LocalLogin)
	}
	return res, nil
}

// Renew extends the lease of p: it re-reads the scope, applies its grants
// to the live tokens and moves their expiry (token.Registry.Renew). A
// lease p does not own is ErrNotFound, like an unknown one, so a client
// cannot probe lease ids. When p lost the mint permission or the scope,
// or a presenter no longer exists, lost proxy or no longer accepts p, the
// lease is revoked and the renew refused. A Self lease cannot be
// renewed (ErrConflict); a lease at its max session is revoked
// (ErrNotFound).
func (s *Service) Renew(p Principal, lease string) (time.Time, error) {
	ev := audit.Event{Event: "renew", Actor: p.Name, Lease: lease}
	leases := s.Tokens.Leases(p.Name)
	i := slices.IndexFunc(leases, func(l token.LeaseInfo) bool { return l.Lease == lease })
	if i < 0 {
		return time.Time{}, s.gone(ev, "gone", "lease %q", lease)
	}
	ev.Scope = leases[i].Scope
	d := s.State.View()
	c, err := caller(d, p, client.Mint)
	if err == nil {
		if _, ok := d.Scopes[ev.Scope]; !ok || !slices.Contains(c.Mint, ev.Scope) {
			err = deny("scope", "client %q may no longer mint scope %q", p.Name, ev.Scope)
		}
	}
	// The presenters are checked again: one that lost proxy or no longer
	// accepts p ends the lease instead of extending it.
	if err == nil && !slices.Equal(leases[i].Presenters, []string{p.Name}) {
		err = checkPresenters(d, p.Name, leases[i].Presenters)
	}
	if err != nil {
		s.Tokens.Revoke(lease, p.Name)
		return time.Time{}, s.refused(ev, err)
	}
	grants := d.Scopes[ev.Scope].Grants
	if err := s.checkHosts(grants); err != nil {
		return time.Time{}, err
	}
	exp, err := s.Tokens.Renew(lease, p.Name, grants, bindingsFor(d, grants), s.maxSession())
	switch {
	case errors.Is(err, token.ErrSelfLease):
		return time.Time{}, conflict("%v", err)
	case errors.Is(err, token.ErrMaxSession):
		return time.Time{}, s.gone(ev, "max-session", "lease %q: %v", lease, err)
	case err != nil:
		// ErrNoTokens and ErrNotOwner: the lease ended meanwhile.
		return time.Time{}, s.gone(ev, "gone", "lease %q", lease)
	}
	ev.Decision = "allow"
	// The lease is already extended; a failed write reports an error for
	// a renew in force.
	if err := s.Audit.Write(ev); err != nil {
		return exp, err
	}
	return exp, nil
}

// gone writes ev as a deny with reason and returns ErrNotFound.
func (s *Service) gone(ev audit.Event, reason, format string, args ...any) error {
	ev.Decision, ev.Reason = "deny", reason
	if err := s.Audit.Write(ev); err != nil {
		return err
	}
	return notFound(format, args...)
}

// Revoke ends the lease of p and all its tokens. A lease p does not own
// is ErrNotFound, like an unknown one. The tokens are gone before the
// audit write, so a failed write leaves the safe side.
func (s *Service) Revoke(p Principal, lease string) error {
	n, err := s.Tokens.Revoke(lease, p.Name)
	if errors.Is(err, token.ErrNotOwner) || err == nil && n == 0 {
		return notFound("lease %q", lease)
	}
	if err != nil {
		return err
	}
	return s.Audit.Write(audit.Event{Event: "revoke", Actor: p.Name, Lease: lease, Decision: "allow"})
}

// Leases returns the live leases of p.
func (s *Service) Leases(p Principal) []token.LeaseInfo {
	return s.Tokens.Leases(p.Name)
}

// recheckMint repeats the checks of Mint on d for a lease of p on scope,
// minted from content sc, with grants, their bindings and the secret
// descriptions, for presenters. A scope, binding or secret description
// that changed meanwhile is ErrConflict: the request may be retried.
func recheckMint(d *store.Data, p Principal, scope string, sc policy.Scope, grants []policy.Grant, bindings map[string]policy.Binding, metas map[string]SecretMeta, presenters []string, self bool) error {
	c, err := caller(d, p, client.Mint)
	if err != nil {
		return err
	}
	now, ok := d.Scopes[scope]
	if !ok || !slices.Contains(c.Mint, scope) {
		return deny("scope", "client %q may not mint scope %q", p.Name, scope)
	}
	if !reflect.DeepEqual(now, sc) || !reflect.DeepEqual(bindingsFor(d, grants), bindings) ||
		!reflect.DeepEqual(secretMetas(d, grants), metas) {
		return conflict("scope %q or one of its secrets changed during the mint; retry", scope)
	}
	asked := presenters
	if self {
		asked = nil
	}
	_, _, err = presentersFor(d, p.Name, c, asked)
	return err
}

// presentersFor returns the presenters of a lease minted by name, with
// client record c, and whether it is a lease for name itself.
func presentersFor(d *store.Data, name string, c client.Client, asked []string) ([]string, bool, error) {
	ps := slices.Clone(asked)
	slices.Sort(ps)
	ps = slices.Compact(ps)
	if len(ps) == 0 || len(ps) == 1 && ps[0] == name {
		if !c.Has(client.Proxy) {
			return nil, false, deny("presenter", "a lease for %q itself needs the proxy permission", name)
		}
		return []string{name}, true, nil
	}
	// A lease for name itself is Self, with its fixed lifetime; mixing
	// name with other presenters would give it a renewable one.
	if slices.Contains(ps, name) {
		return nil, false, usage("a lease for %q itself cannot have other presenters", name)
	}
	if err := checkPresenters(d, name, ps); err != nil {
		return nil, false, err
	}
	return ps, false, nil
}

// checkPresenters refuses a presenter that does not exist, lacks proxy or
// does not accept tokens from owner.
func checkPresenters(d *store.Data, owner string, ps []string) error {
	for _, n := range ps {
		pc, ok := d.Clients[n]
		// One message for every case, so the answer does not tell which
		// clients exist.
		if !ok || !pc.Has(client.Proxy) || !slices.Contains(pc.Accept, owner) {
			return deny("presenter", "client %q does not accept tokens from %q", n, owner)
		}
	}
	return nil
}

// bindingsFor returns the binding of every secret the grants name.
func bindingsFor(d *store.Data, grants []policy.Grant) map[string]policy.Binding {
	out := make(map[string]policy.Binding, len(grants))
	for _, g := range grants {
		if sec, ok := d.Secrets[g.Secret]; ok {
			out[g.Secret] = sec.Binding
		}
	}
	return out
}

// checkHosts refuses grants with a rule host the CA cannot serve.
func (s *Service) checkHosts(grants []policy.Grant) error {
	checked := map[string]bool{}
	for _, g := range grants {
		for _, r := range g.Allow {
			if checked[r.Host] {
				continue
			}
			checked[r.Host] = true
			if err := s.CA.CheckHost(r.Host); err != nil {
				return fmt.Errorf("host %q not permitted by the CA: %v", r.Host, err)
			}
		}
	}
	return nil
}

// checkEnvs refuses more than MaxMintEnvs env names, an invalid one or a
// repeated one.
func checkEnvs(envs []string) error {
	if len(envs) > MaxMintEnvs {
		return usage("at most %d env names", MaxMintEnvs)
	}
	for i, e := range envs {
		if !policy.ValidEnv(e) {
			return usage("invalid env name")
		}
		if slices.Contains(envs[:i], e) {
			return usage("env %s repeated", e)
		}
	}
	return nil
}

// selectGrants returns the grants whose env is in envs, in scope order,
// or the first env of envs that no grant has.
func selectGrants(grants []policy.Grant, envs []string) ([]policy.Grant, string) {
	for _, e := range envs {
		if !slices.ContainsFunc(grants, func(g policy.Grant) bool { return g.Env == e }) {
			return nil, e
		}
	}
	var sel []policy.Grant
	for _, g := range grants {
		if slices.Contains(envs, g.Env) {
			sel = append(sel, g)
		}
	}
	return sel, ""
}

// appendNew appends the items of add not already in list.
func appendNew(list, add []string) []string {
	for _, a := range add {
		if !slices.Contains(list, a) {
			list = append(list, a)
		}
	}
	return list
}
