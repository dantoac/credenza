// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/store"
	"github.com/dantoac/credenza/v4/internal/token"
)

// MaxMintEnvs is the most env names a mint may list to narrow its grants.
const MaxMintEnvs = 3

// MintRequest asks for a lease on Scope (empty: the client's
// DefaultScope), narrowed to the grants of Envs when not empty, for the
// clients in Presenters (empty: the minting client itself). OperationID,
// when not empty, is 32 lowercase hex digits that make the mint
// idempotent (see Mint).
type MintRequest struct {
	Scope       string
	Envs        []string
	Presenters  []string
	OperationID string
}

var operationID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// mintBody is the canonical form of a mint request, the one an operation
// id is bound to: the scope after the default is resolved, the env names
// sorted and the presenters as presentersFor returns them (sorted, and
// [owner] for a Self lease however it was asked).
func mintBody(scope string, envs, presenters []string) string {
	envs = slices.Clone(envs)
	slices.Sort(envs)
	raw, _ := json.Marshal(struct {
		Scope      string   `json:"scope"`
		Envs       []string `json:"envs"`
		Presenters []string `json:"presenters"`
	}{scope, envs, presenters})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// mintPayload is what a replay of an operation id hands out again
// besides the lease's live tokens.
type mintPayload struct {
	secrets           map[string]SecretMeta
	unset, localLogin []string
}

// opKeep is how long the record of an operation id lasts after its mint:
// as long as the longest lease may live.
func (s *Service) opKeep() time.Duration {
	return max(s.maxSession(), s.maxSelf())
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
// for a new login refuses the mint with ErrConflict. A retired scope
// (store.Data.Retired) takes no new lease. Refusals are written to the
// audit log as "mint" denies with reason "perm", "scope", "env",
// "presenter", "retired" or "needs-login" (naming the secret); a mint
// writes one allow per grant, with the lease id, after the registry
// insert, and a failed write revokes the lease. The result describes the
// secret of each env (SecretMeta).
//
// With an OperationID the mint is idempotent for p (token.BeginOp): the
// same id with the same canonical request (mintBody) hands out the lease
// it minted again, with its live tokens, while it lives (an allow with
// reason "replay"), also on a scope retired since, as it opens no lease;
// with another request it is an "operation" conflict;
// after the lease was revoked or ran out it is ErrNotFound (a deny
// "gone"), never a dead token. Concurrent mints of one id mint once. The
// record is written only once the mint is checked and audited, and lasts
// as long as the longest lease may (opKeep); a restart forgets it.
//
// The registry insert and the check against the published store happen
// while the mint holds the registry (token.Registry.HoldMints), so a
// change that keeps or removes scopes by their leases sees the lease or
// is seen by the check.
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
	if r.OperationID != "" && !operationID.MatchString(r.OperationID) {
		return MintResult{}, usage("operation_id must be 32 lowercase hex digits")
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
	if r.OperationID == "" {
		return s.mintNew(ev, p, name, sc, grants, bindings, metas, presenters, self, "")
	}
	replay, err := s.Tokens.BeginOp(p.Name, r.OperationID, mintBody(name, r.Envs, presenters))
	switch {
	case errors.Is(err, token.ErrOpConflict):
		return MintResult{}, s.refused(ev, denyConflict("operation", "operation id %s was used with another request", r.OperationID))
	case errors.Is(err, token.ErrOpGone):
		return MintResult{}, s.gone(ev, "gone", "the lease of operation id %s has ended; mint under a new operation id", r.OperationID)
	case errors.Is(err, token.ErrFull):
		return MintResult{}, conflict("%v", err)
	case err != nil:
		return MintResult{}, err
	case replay != nil:
		return s.replayMint(ev, replay)
	}
	committed := false
	defer func() {
		if !committed {
			s.Tokens.AbortOp(p.Name, r.OperationID)
		}
	}()
	res, err := s.mintNew(ev, p, name, sc, grants, bindings, metas, presenters, self, r.OperationID)
	if err != nil {
		return MintResult{}, err
	}
	s.Tokens.CommitOp(p.Name, r.OperationID, res.Lease, s.opKeep(),
		mintPayload{secrets: res.Secrets, unset: res.Unset, localLogin: res.LocalLogin})
	committed = true
	return res, nil
}

// refuseRetired refuses a new lease on the scope name when its writer
// retired it (a "retired" deny).
func refuseRetired(d *store.Data, name string) error {
	if !d.Retired[name] {
		return nil
	}
	return deny("retired", "scope %q is retired: it stays only for the leases it has", name)
}

// mintNew is the second half of Mint: the refusal of a retired scope, the
// registry insert, the check against the published store and the audit
// allows.
func (s *Service) mintNew(ev audit.Event, p Principal, name string, sc policy.Scope, grants []policy.Grant, bindings map[string]policy.Binding, metas map[string]SecretMeta, presenters []string, self bool, op string) (MintResult, error) {
	if err := refuseRetired(s.State.View(), name); err != nil {
		return MintResult{}, s.refused(ev, err)
	}
	release := s.Tokens.HoldMints()
	id, exp, issued, err := s.Tokens.Mint(token.MintSpec{
		Owner: p.Name, Scope: name, Presenters: presenters,
		Grants: grants, Bindings: bindings, Self: self, SelfTTL: s.maxSelf(),
		OperationID: op, ScopeHash: store.ScopeHash(sc),
	})
	if errors.Is(err, token.ErrFull) {
		release()
		return MintResult{}, conflict("%v", err)
	}
	if err != nil {
		release()
		return MintResult{}, err
	}
	// A change saved since the view was read (a client, presenter, scope
	// or secret binding changed or removed) revoked its leases before this
	// one existed: check again against the view now, which a later change
	// cannot miss, since it revokes after it publishes. A change that
	// keeps or removes scopes by their leases waits for release.
	err = recheckMint(s.State.View(), p, name, sc, grants, bindings, metas, presenters, self)
	release()
	if err != nil {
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

// replayMint hands out again the live lease of an operation id and writes
// an allow with reason "replay"; a failed write hands out nothing.
func (s *Service) replayMint(ev audit.Event, replay *token.OpReplay) (MintResult, error) {
	ev.Lease, ev.Decision, ev.Reason = replay.Lease, "allow", "replay"
	if err := s.Audit.Write(ev); err != nil {
		return MintResult{}, err
	}
	pl, _ := replay.Payload.(mintPayload)
	return MintResult{
		Lease: replay.Lease, Expires: replay.Expires, Tokens: replay.Tokens,
		Secrets: maps.Clone(pl.secrets), Unset: slices.Clone(pl.unset), LocalLogin: slices.Clone(pl.localLogin),
	}, nil
}

// Renew extends the lease of p: it re-reads the scope, applies its grants
// to the live tokens and moves their expiry (token.Registry.Renew). A
// lease p does not own is ErrNotFound, like an unknown one, so a client
// cannot probe lease ids. When p lost the mint permission or the scope,
// or a presenter no longer exists, lost proxy or no longer accepts p, the
// lease is revoked and the renew refused. A scope whose content hash is
// not the one the lease was minted from is a "revision" conflict that
// also revokes the lease: a revision in use never changes under it. The
// lease of a retired scope renews as any other. A
// Self lease cannot be renewed (ErrConflict); a lease at its max session
// is revoked (ErrNotFound). The store is read and the lease extended
// while the renew holds the registry (token.Registry.HoldMints), so no
// change of the scope lands between the check and the renew.
func (s *Service) Renew(p Principal, lease string) (time.Time, error) {
	ev := audit.Event{Event: "renew", Actor: p.Name, Lease: lease}
	leases := s.Tokens.Leases(p.Name)
	i := slices.IndexFunc(leases, func(l token.LeaseInfo) bool { return l.Lease == lease })
	if i < 0 {
		return time.Time{}, s.gone(ev, "gone", "lease %q", lease)
	}
	ev.Scope = leases[i].Scope
	// The CA check may issue a leaf: it runs before the registry is held.
	if sc, ok := s.State.View().Scopes[ev.Scope]; ok {
		if err := s.checkHosts(sc.Grants); err != nil {
			return time.Time{}, err
		}
	}
	release := s.Tokens.HoldMints()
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
	if err == nil && store.ScopeHash(d.Scopes[ev.Scope]) != leases[i].ScopeHash {
		err = denyConflict("revision", "scope %q changed since the lease was minted; mint a new lease", ev.Scope)
	}
	if err != nil {
		release()
		s.Tokens.Revoke(lease, p.Name)
		return time.Time{}, s.refused(ev, err)
	}
	// The content is the one minted, whose hosts the CA covered then and
	// above; the CA only widens.
	grants := d.Scopes[ev.Scope].Grants
	exp, err := s.Tokens.Renew(lease, p.Name, grants, bindingsFor(d, grants), s.maxSession())
	release()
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

// LeaseRef names a lease the owner revoked: its id, the scope it was
// minted from and the client that owned it.
type LeaseRef struct {
	Lease  string `json:"lease"`
	Scope  string `json:"scope"`
	Client string `json:"client"`
}

// liveLeases returns every live lease of every client match accepts,
// sorted by lease id.
func (s *Service) liveLeases(match func(token.LeaseInfo) bool) []LeaseRef {
	var out []LeaseRef
	for name := range s.State.View().Clients {
		for _, l := range s.Tokens.Leases(name) {
			if match(l) {
				out = append(out, LeaseRef{Lease: l.Lease, Scope: l.Scope, Client: name})
			}
		}
	}
	slices.SortFunc(out, func(a, b LeaseRef) int { return strings.Compare(a.Lease, b.Lease) })
	return out
}

// ownerRevoke ends the lease ref and all its tokens and writes one
// revoke event as p with reason. It reports false when the lease ended
// meanwhile. The tokens are gone before the audit write, so a failed
// write leaves the safe side.
func (s *Service) ownerRevoke(p Principal, ref LeaseRef, reason string) (bool, error) {
	n, err := s.Tokens.Revoke(ref.Lease, ref.Client)
	if errors.Is(err, token.ErrNotOwner) || err == nil && n == 0 {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, s.Audit.Write(audit.Event{
		Event: "revoke", Actor: p.Name, Lease: ref.Lease, Scope: ref.Scope, Decision: "allow",
		Reason: reason + " client=" + ref.Client,
	})
}

// OwnerRevoke ends the live lease id of any client and all its tokens.
// Only the owner may; the audit reason is "by-id client=<owner of the
// lease>". An unknown lease, one already revoked and one whose tokens
// have all expired are ErrNotFound naming the id.
func (s *Service) OwnerRevoke(p Principal, id string) (LeaseRef, error) {
	if err := ownerOnly(p); err != nil {
		return LeaseRef{}, err
	}
	refs := s.liveLeases(func(l token.LeaseInfo) bool { return l.Lease == id })
	if len(refs) == 1 {
		ok, err := s.ownerRevoke(p, refs[0], "by-id")
		if err != nil {
			return LeaseRef{}, err
		}
		if ok {
			return refs[0], nil
		}
	}
	return LeaseRef{}, notFound("no live lease %q", id)
}

// ScopeRevoke is the result of OwnerRevokeScope: whether the scope is
// retired (it exists and carries the mark, set now or before) and the
// leases revoked, sorted by id.
type ScopeRevoke struct {
	Retired bool
	Revoked []LeaseRef
}

// OwnerRevokeScope retires scope, then ends every live lease minted from
// it, of every client. Only the owner may.
//
// The retired mark is the one a snapshot apply sets on a scope it keeps
// for its leases (store.Data.Retired): no new lease is minted from the
// scope (a "retired" deny), a lease of it still renews. It is saved
// first, as a "scope" event of the owner with the reason "retire" and the
// diff "~ scope <name> retired=true", and raises the generation; a scope
// already retired saves nothing again, and one that does not exist is
// not marked. Mints and renews wait while the command runs
// (token.Registry.Freeze), so a mint that started before the mark is
// published either ends before and its lease is revoked here, or checks
// the published mark and is refused: no lease minted during the command
// outlives it.
//
// Each lease is then revoked and audited on its own, with the reason
// "by-scope client=<owner of the lease>", also when the mark could not
// be saved; that error is returned after the revocations. A scope with
// no live lease, unknown or not, revokes nothing and is not an error; an
// invalid name is ErrUsage. The owner clears the mark with ScopePut (scope set), or the
// writer of a scope under its prefix by naming it again in a snapshot.
func (s *Service) OwnerRevokeScope(p Principal, scope string) (ScopeRevoke, error) {
	if err := ownerOnly(p); err != nil {
		return ScopeRevoke{}, err
	}
	if !policy.ValidScopeName(scope) {
		return ScopeRevoke{}, usage("invalid scope name")
	}
	defer s.Tokens.Freeze()()
	res := ScopeRevoke{Revoked: []LeaseRef{}}
	// A mark that could not be saved still lets the leases go: the
	// revocation is the safe side, and the error tells the owner to run
	// the command again.
	var firstErr error
	res.Retired, firstErr = s.retire(p, scope)
	for _, ref := range s.liveLeases(func(l token.LeaseInfo) bool { return l.Scope == scope }) {
		ok, err := s.ownerRevoke(p, ref, "by-scope")
		if ok {
			res.Revoked = append(res.Revoked, ref)
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return res, firstErr
}

// retire marks the scope name retired as p, with a "scope" event, reason
// "retire", and reports whether it is retired now. A scope already
// retired, or one that does not exist, saves nothing. A save whose later
// step failed (state.Saved) keeps the mark and is returned with true.
// The caller holds the registry frozen.
func (s *Service) retire(p Principal, name string) (bool, error) {
	d := s.State.View()
	if _, ok := d.Scopes[name]; !ok {
		return false, nil
	}
	if d.Retired[name] {
		return true, nil
	}
	ev := audit.Event{Event: "scope", Actor: p.Name, Scope: name, Reason: "retire"}
	_, err := s.change(&ev, func(d *store.Data) error {
		if _, ok := d.Scopes[name]; !ok {
			return notFound("scope %q", name)
		}
		if d.Retired == nil {
			d.Retired = map[string]bool{}
		}
		d.Retired[name] = true
		return nil
	}, nil)
	if err != nil && !s.State.View().Retired[name] {
		return false, err
	}
	return true, err
}

// OwnerLease is a live lease as the owner lists it: its id, the client
// that owns it, the scope it was minted from, its operation id (empty
// when minted without one), its mint time and the earliest expiry of its
// live tokens. Never a token.
type OwnerLease struct {
	Lease       string
	Client      string
	Scope       string
	OperationID string
	Created     time.Time
	Expires     time.Time
}

// OwnerLeases returns every live lease of every client, sorted by client,
// then mint time, then id. Only the owner may. A lease whose tokens have
// all expired is left out.
func (s *Service) OwnerLeases(p Principal) ([]OwnerLease, error) {
	if err := ownerOnly(p); err != nil {
		return nil, err
	}
	out := []OwnerLease{}
	for name := range s.State.View().Clients {
		for _, l := range s.Tokens.Leases(name) {
			out = append(out, OwnerLease{
				Lease: l.Lease, Client: name, Scope: l.Scope, OperationID: l.OperationID,
				Created: l.Created, Expires: l.Expires,
			})
		}
	}
	slices.SortFunc(out, func(a, b OwnerLease) int {
		if c := strings.Compare(a.Client, b.Client); c != 0 {
			return c
		}
		if c := a.Created.Compare(b.Created); c != 0 {
			return c
		}
		return strings.Compare(a.Lease, b.Lease)
	})
	return out, nil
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
	if err := refuseRetired(d, scope); err != nil {
		return err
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
			if err := s.checkCovered(r.Host); err != nil {
				return err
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
