// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Package token keeps the temporary tokens handed out by mint, in memory
// only. Tokens are grouped in leases: a lease belongs to the client that
// minted it (its owner), names the scope it was minted from and lists the
// clients that may present its tokens. Each token carries one grant of
// that scope: env and secret name, the secret's header and deny paths,
// the grant's rules, its start and an expiry that Renew extends.
package token

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dantoac/credenza/v4/internal/policy"
)

const (
	tokenBytes = 32
	leaseBytes = 16
)

// leasePrefix starts every lease id.
const leasePrefix = "ls_"

// MaxLive caps the live tokens a registry holds. Each repeated mint adds
// tokens until revoke or TTL, so without a cap a looping minter could
// grow the registry, and every audit allow line, without bound.
const MaxLive = 1024

// ErrFull is returned by Room and Mint when the cap would be exceeded.
var ErrFull = fmt.Errorf("token limit reached (%d live tokens); revoke finished leases", MaxLive)

// ErrNoTokens is returned by Renew when the lease has no live token.
var ErrNoTokens = errors.New("no live tokens")

// ErrMaxSession is returned by Renew when the lease reached its absolute
// limit; its tokens are revoked.
var ErrMaxSession = errors.New("max session reached; tokens revoked")

// ErrNotOwner is returned by Renew and Revoke when the caller does not own
// the lease.
var ErrNotOwner = errors.New("lease belongs to another client")

// ErrSelfLease is returned by Renew for a Self lease, which has a fixed
// lifetime.
var ErrSelfLease = errors.New("a lease for its own owner cannot be renewed")

// ErrOpConflict is returned by BeginOp when the operation id was used
// with another request body.
var ErrOpConflict = errors.New("operation id already used with another request")

// ErrOpGone is returned by BeginOp when the lease the operation id
// minted was revoked or ran out: a replay never hands out a dead token.
var ErrOpGone = errors.New("the lease of this operation id has ended")

// Scope is what a token allows: the rules of one grant, sent with the
// secret's header and never to its deny paths, to the lease's presenters,
// until Expires. Started is the mint time and never changes. Self marks a
// lease minted for its own owner. Done is closed when the token leaves the
// registry: on Revoke, RevokeOwner and DropPresenter, when Prune drops it
// expired and when Renew drops or changes it, and is replaced when
// DropPresenter narrows the presenters; requests in flight with the token
// end then.
type Scope struct {
	Lease, Owner, ScopeName, Env, Secret, Header string
	DenyPaths, Presenters                        []string
	Rules                                        []policy.Rule
	Self                                         bool
	Started, Expires                             time.Time
	Done                                         <-chan struct{}
}

// MintSpec is what Mint needs: the owner, the scope name, the clients
// that may present the tokens, the scope's grants (TTL set by validation)
// and the binding of every secret they name. Self is a lease for the
// owner alone (Presenters must be exactly [Owner]): it lasts SelfTTL and
// is never renewed. OperationID and ScopeHash are kept with the lease as
// given: the operation id the mint was asked under ("" for none) and the
// content hash of the scope revision it was minted from.
type MintSpec struct {
	Owner, Scope string
	Presenters   []string
	Grants       []policy.Grant
	Bindings     map[string]policy.Binding
	Self         bool
	SelfTTL      time.Duration
	OperationID  string
	ScopeHash    string
}

// LeaseInfo describes a live lease. Expires is the earliest expiry of its
// live tokens: a renew before it keeps all of them. Created is the mint
// time; OperationID and ScopeHash are those of its MintSpec.
type LeaseInfo struct {
	Lease, Scope           string
	Presenters             []string
	Expires, Created       time.Time
	OperationID, ScopeHash string
}

// lease is what the tokens of one mint share. Its fields change only with
// r.mu held for writing; presenters is replaced, never modified in place.
type lease struct {
	id, owner, scope string
	op, scopeHash    string
	presenters       []string
	self             bool
	started          time.Time
	tokens           map[string]*entry
}

// opKey names an operation: the operation id is the owner's.
type opKey struct{ owner, id string }

// opRecord is what the registry keeps of an operation id: the canonical
// body it was asked with and, once committed, the lease it minted, until
// when the record lasts and the caller's payload. done is closed when an
// operation in flight is committed or aborted.
type opRecord struct {
	body    string
	lease   string
	until   time.Time
	payload any
	done    chan struct{}
}

// OpReplay is the live lease an operation id already minted: its id, the
// earliest expiry and the live tokens sorted by Env, and the payload
// given to CommitOp.
type OpReplay struct {
	Lease   string
	Expires time.Time
	Tokens  []Issued
	Payload any
}

// entry is a stored token: its own part of the scope and the channel
// behind Scope.Done.
type entry struct {
	lease               *lease
	env, secret, header string
	denyPaths           []string
	rules               []policy.Rule
	expires             time.Time
	done                chan struct{}
}

// Issued is one minted token and the env name the client stores it under.
type Issued struct{ Env, Token string }

// Registry maps live tokens to their scope. It is safe for concurrent use.
type Registry struct {
	// gate orders the mints against the changes that decide which scopes
	// hold leases (see HoldMints and Freeze). It is taken before mu.
	gate    sync.RWMutex
	mu      sync.RWMutex
	byToken map[string]*entry
	leases  map[string]*lease
	ops     map[opKey]*opRecord
	now     func() time.Time
	max     int
}

// NewRegistry returns an empty registry that reads the time from now,
// or from time.Now when now is nil.
func NewRegistry(now func() time.Time) *Registry {
	if now == nil {
		now = time.Now
	}
	return &Registry{
		byToken: map[string]*entry{}, leases: map[string]*lease{}, ops: map[opKey]*opRecord{},
		now: now, max: MaxLive,
	}
}

// HoldMints is held by a mint from its registry insert until its last
// check against the published store, and by a renew while it reads the
// store and extends the lease; it returns the release. Many may hold it
// at once. Freeze waits for every holder.
func (r *Registry) HoldMints() (release func()) {
	r.gate.RLock()
	return r.gate.RUnlock
}

// Freeze stops new mints and renews until the release it returns is
// called. A change that reads which scopes hold leases (Leases) and
// removes or keeps them by that holds it from that read until the
// change is published, so a mint either comes before and its lease is
// seen, or comes after and checks the published change.
func (r *Registry) Freeze() (release func()) {
	r.gate.Lock()
	return r.gate.Unlock
}

// Mint opens a lease and issues one token per grant (prefix =
// grant.TokenPrefix or policy.DefaultTokenPrefix, then
// base64.RawURLEncoding of 32 bytes from crypto/rand). Each token expires
// at now + SelfTTL for a Self lease, now + grant.TTL otherwise. It returns
// the lease id ("ls_" + 16 random bytes, base64url), the earliest token
// expiry and the tokens sorted by Env. Other leases of the owner stay
// valid. On error, ErrFull included, nothing is added.
func (r *Registry) Mint(s MintSpec) (string, time.Time, []Issued, error) {
	presenters, err := checkSpec(s)
	if err != nil {
		return "", time.Time{}, nil, err
	}
	now := r.now()
	id, err := randomID(leasePrefix, leaseBytes)
	if err != nil {
		return "", time.Time{}, nil, err
	}
	l := &lease{
		id: id, owner: s.Owner, scope: s.Scope, op: s.OperationID, scopeHash: s.ScopeHash,
		presenters: presenters, self: s.Self, started: now, tokens: map[string]*entry{},
	}
	issued := make([]Issued, 0, len(s.Grants))
	var earliest time.Time
	for _, g := range s.Grants {
		prefix := g.TokenPrefix
		if prefix == "" {
			prefix = policy.DefaultTokenPrefix
		}
		tok, err := randomID(prefix, tokenBytes)
		if err != nil {
			return "", time.Time{}, nil, err
		}
		ttl := g.TTL
		if s.Self {
			ttl = s.SelfTTL
		}
		b := s.Bindings[g.Secret]
		e := &entry{
			lease: l, env: g.Env, secret: g.Secret, header: b.Header,
			denyPaths: slices.Clone(b.DenyPaths), rules: cloneRules(g.Allow),
			expires: now.Add(ttl), done: make(chan struct{}),
		}
		if _, dup := l.tokens[tok]; dup {
			return "", time.Time{}, nil, errors.New("token collision")
		}
		l.tokens[tok] = e
		issued = append(issued, Issued{Env: g.Env, Token: tok})
		if earliest.IsZero() || e.expires.Before(earliest) {
			earliest = e.expires
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.room(now, len(issued)); err != nil {
		return "", time.Time{}, nil, err
	}
	// 128 and 256 random bits never collide in practice; refuse rather
	// than hand one client's lease or token to another.
	if _, dup := r.leases[id]; dup {
		return "", time.Time{}, nil, errors.New("lease collision")
	}
	for tok := range l.tokens {
		if _, dup := r.byToken[tok]; dup {
			return "", time.Time{}, nil, errors.New("token collision")
		}
	}
	r.leases[id] = l
	for tok, e := range l.tokens {
		r.byToken[tok] = e
	}
	sort.Slice(issued, func(i, j int) bool { return issued[i].Env < issued[j].Env })
	return id, earliest, issued, nil
}

// checkSpec validates s and returns its presenters sorted and without
// duplicates.
func checkSpec(s MintSpec) ([]string, error) {
	if s.Owner == "" {
		return nil, errors.New("lease has no owner")
	}
	if !policy.ValidScopeName(s.Scope) {
		return nil, errors.New("invalid scope name")
	}
	if len(s.Presenters) == 0 {
		return nil, errors.New("lease has no presenters")
	}
	if slices.Contains(s.Presenters, "") {
		return nil, errors.New("empty presenter name")
	}
	presenters := slices.Clone(s.Presenters)
	slices.Sort(presenters)
	presenters = slices.Compact(presenters)
	if s.Self {
		if len(presenters) != 1 || presenters[0] != s.Owner {
			return nil, errors.New("a lease for its own owner must have the owner as its only presenter")
		}
		if s.SelfTTL <= 0 {
			return nil, errors.New("a lease for its own owner needs a positive TTL")
		}
	}
	if len(s.Grants) == 0 {
		return nil, errors.New("no grants to mint")
	}
	for _, g := range s.Grants {
		if g.TTL <= 0 {
			return nil, fmt.Errorf("grant %q has no positive TTL", g.Env)
		}
		if _, ok := s.Bindings[g.Secret]; !ok {
			return nil, fmt.Errorf("grant %q: secret %q has no binding", g.Env, g.Secret)
		}
	}
	return presenters, nil
}

// Room returns ErrFull when n more tokens would exceed the cap. A caller
// that serializes its mints can check before writing an audit allow.
func (r *Registry) Room(n int) error {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.room(now, n)
}

// room drops expired tokens when n more would exceed the cap, then
// checks again. r.mu must be held.
func (r *Registry) room(now time.Time, n int) error {
	if len(r.byToken)+n <= r.max {
		return nil
	}
	r.prune(now)
	if len(r.byToken)+n > r.max {
		return ErrFull
	}
	return nil
}

// Revoke removes every token of the lease id, expired or not, closes their
// Done channels and returns the count. Only the owner may revoke
// (ErrNotOwner); an unknown lease gives 0 and no error.
func (r *Registry) Revoke(id, owner string) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.leases[id]
	if !ok {
		return 0, nil
	}
	if l.owner != owner {
		return 0, ErrNotOwner
	}
	return r.dropLease(l), nil
}

// RevokeOwner removes every lease of owner as Revoke does and returns the
// count of tokens removed.
func (r *Registry) RevokeOwner(owner string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, l := range r.leases {
		if l.owner == owner {
			n += r.dropLease(l)
		}
	}
	return n
}

// RevokeScope removes every lease minted from scope, of any owner, as
// Revoke does, and returns the count of tokens removed. Call it when the
// scope is changed or removed: tokens keep the rules they were minted
// with, and a Self lease is never renewed.
func (r *Registry) RevokeScope(scope string) int {
	return r.revokeWhere(func(l *lease) bool { return l.scope == scope })
}

// RevokeOwnerScope removes the leases owner minted from scope, as Revoke
// does, and returns the count of tokens removed.
func (r *Registry) RevokeOwnerScope(owner, scope string) int {
	return r.revokeWhere(func(l *lease) bool { return l.owner == owner && l.scope == scope })
}

// RevokeSecret removes every lease holding a token for secret, all its
// tokens included, as Revoke does, and returns the count of tokens
// removed. Call it when the secret's binding is replaced or the secret
// removed.
func (r *Registry) RevokeSecret(secret string) int {
	return r.revokeWhere(func(l *lease) bool {
		for _, e := range l.tokens {
			if e.secret == secret {
				return true
			}
		}
		return false
	})
}

// revokeWhere removes every lease match accepts and returns the count of
// tokens removed.
func (r *Registry) revokeWhere(match func(*lease) bool) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, l := range r.leases {
		if match(l) {
			n += r.dropLease(l)
		}
	}
	return n
}

// DropPresenter removes name from the presenters of every lease. A lease
// left with no presenter is revoked, a Self lease included when name is
// its owner. A lease that keeps other presenters closes and replaces the
// Done channel of each token, so requests in flight end. It returns the
// count of tokens revoked.
func (r *Registry) DropPresenter(name string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, l := range r.leases {
		i := slices.Index(l.presenters, name)
		if i < 0 {
			continue
		}
		if len(l.presenters) == 1 {
			n += r.dropLease(l)
			continue
		}
		l.presenters = slices.Delete(slices.Clone(l.presenters), i, i+1)
		// Narrowing the presenters is a scope change, as in Renew: the
		// dropped presenter's requests in flight end now.
		for _, e := range l.tokens {
			close(e.done)
			e.done = make(chan struct{})
		}
	}
	return n
}

// dropLease removes the lease and all its tokens, closes their Done
// channels and returns the count. r.mu must be held.
func (r *Registry) dropLease(l *lease) int {
	n := 0
	for tok, e := range l.tokens {
		r.drop(tok, e)
		n++
	}
	return n
}

// drop removes tok, closes its Done channel and removes its lease when
// tok was the last token. r.mu must be held.
func (r *Registry) drop(tok string, e *entry) {
	delete(r.byToken, tok)
	delete(e.lease.tokens, tok)
	close(e.done)
	if len(e.lease.tokens) == 0 {
		delete(r.leases, e.lease.id)
	}
}

// Renew re-applies grants and bindings to the live tokens of the lease id
// and extends them. Each token takes the grant with the same Env and the
// binding of that grant's secret: Secret, Rules, Header and DenyPaths
// become theirs, Expires becomes min(now+grant.TTL, Started+maxSession).
// When any of them changes, the token's Done closes and a new one
// replaces it, so requests in flight under the old scope end and new ones
// are checked against the new rules; an unchanged scope keeps them open.
// A token whose Env has no grant, or whose secret has no binding, is
// dropped, and so is an expired one. It returns the earliest expiry of
// the tokens left. Errors: ErrNoTokens when the lease is unknown or none
// is left; ErrNotOwner when owner does not own it; ErrSelfLease for a
// Self lease; ErrMaxSession, with the lease revoked, when now is at or
// past Started+maxSession: a renewed lease ends at that bound, so the
// check comes before the expiry of its tokens.
func (r *Registry) Renew(id, owner string, grants []policy.Grant, bindings map[string]policy.Binding, maxSession time.Duration) (time.Time, error) {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.leases[id]
	if !ok {
		return time.Time{}, ErrNoTokens
	}
	if l.owner != owner {
		return time.Time{}, ErrNotOwner
	}
	if l.self {
		return time.Time{}, ErrSelfLease
	}
	end := l.started.Add(maxSession)
	if !now.Before(end) {
		r.dropLease(l)
		return time.Time{}, ErrMaxSession
	}
	var earliest time.Time
	for tok, e := range l.tokens {
		if !now.Before(e.expires) {
			r.drop(tok, e)
			continue
		}
		i := slices.IndexFunc(grants, func(g policy.Grant) bool { return g.Env == e.env })
		if i < 0 || grants[i].TTL <= 0 {
			r.drop(tok, e)
			continue
		}
		g := grants[i]
		b, ok := bindings[g.Secret]
		if !ok {
			r.drop(tok, e)
			continue
		}
		if e.secret != g.Secret || e.header != b.Header || !slices.Equal(e.denyPaths, b.DenyPaths) || !sameRules(e.rules, g.Allow) {
			close(e.done)
			e.done = make(chan struct{})
		}
		e.secret, e.header = g.Secret, b.Header
		e.denyPaths = slices.Clone(b.DenyPaths)
		e.rules = cloneRules(g.Allow)
		e.expires = now.Add(g.TTL)
		if end.Before(e.expires) {
			e.expires = end
		}
		if earliest.IsZero() || e.expires.Before(earliest) {
			earliest = e.expires
		}
	}
	if earliest.IsZero() {
		return time.Time{}, ErrNoTokens
	}
	return earliest, nil
}

// Lookup returns the scope of tok, false when tok is unknown or expired.
// Its slices are copies the caller may modify.
func (r *Registry) Lookup(tok string) (Scope, bool) {
	now := r.now()
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.byToken[tok]
	if !ok || !now.Before(e.expires) {
		return Scope{}, false
	}
	l := e.lease
	return Scope{
		Lease: l.id, Owner: l.owner, ScopeName: l.scope, Env: e.env, Secret: e.secret,
		Header: e.header, DenyPaths: slices.Clone(e.denyPaths), Presenters: slices.Clone(l.presenters),
		Rules: cloneRules(e.rules), Self: l.self, Started: l.started, Expires: e.expires, Done: e.done,
	}, true
}

// LiveInPath reports whether s holds a live token anywhere, as a whole
// value or embedded in a longer run. The proxy uses it to refuse a request
// that would forward another live token and to keep it out of the audit
// log.
func (r *Registry) LiveInPath(s string) bool {
	now := r.now()
	r.mu.RLock()
	defer r.mu.RUnlock()
	for tok, e := range r.byToken {
		if !now.Before(e.expires) {
			continue
		}
		if len(tok) <= len(s) && strings.Contains(s, tok) {
			return true
		}
	}
	return false
}

// SecretLive reports whether some live token is for secret: at least one
// session may still use it.
func (r *Registry) SecretLive(secret string) bool {
	now := r.now()
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, e := range r.byToken {
		if e.secret == secret && now.Before(e.expires) {
			return true
		}
	}
	return false
}

// SecretsFor returns the names of the secrets of the live tokens that
// presenter may present, sorted, each once. It reads the presenter list
// alone, not the presenter's Accept list; the proxy's agent refresh
// interception keys on it that way on purpose, so it fails closed.
func (r *Registry) SecretsFor(presenter string) []string {
	now := r.now()
	r.mu.RLock()
	defer r.mu.RUnlock()
	var names []string
	for _, e := range r.byToken {
		if now.Before(e.expires) && slices.Contains(e.lease.presenters, presenter) && !slices.Contains(names, e.secret) {
			names = append(names, e.secret)
		}
	}
	slices.Sort(names)
	return names
}

// HostAllowed reports whether some live token has a rule for host.
func (r *Registry) HostAllowed(host string) bool {
	return r.hostAllowed(func(*lease) bool { return true }, host)
}

// HostAllowedFor reports whether some live token that presenter may
// present has a rule for host.
func (r *Registry) HostAllowedFor(presenter, host string) bool {
	return r.hostAllowed(func(l *lease) bool { return slices.Contains(l.presenters, presenter) }, host)
}

// hostAllowed reports whether a live token of a lease that keep accepts
// has a rule for host.
func (r *Registry) hostAllowed(keep func(*lease) bool, host string) bool {
	now := r.now()
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, e := range r.byToken {
		if !now.Before(e.expires) || !keep(e.lease) {
			continue
		}
		for _, rule := range e.rules {
			if rule.Host == host {
				return true
			}
		}
	}
	return false
}

// Leases returns the leases of owner that have a live token, sorted by
// scope and then lease id.
func (r *Registry) Leases(owner string) []LeaseInfo {
	now := r.now()
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []LeaseInfo
	for _, l := range r.leases {
		if l.owner != owner {
			continue
		}
		var earliest time.Time
		for _, e := range l.tokens {
			if now.Before(e.expires) && (earliest.IsZero() || e.expires.Before(earliest)) {
				earliest = e.expires
			}
		}
		if earliest.IsZero() {
			continue
		}
		out = append(out, LeaseInfo{
			Lease: l.id, Scope: l.scope, Presenters: slices.Clone(l.presenters), Expires: earliest,
			Created: l.started, OperationID: l.op, ScopeHash: l.scopeHash,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Scope != out[j].Scope {
			return out[i].Scope < out[j].Scope
		}
		return out[i].Lease < out[j].Lease
	})
	return out
}

// BeginOp starts the operation id of owner for a mint whose canonical
// request is body. It returns:
//   - nil, nil when the id is new: the caller mints and then calls
//     CommitOp, or AbortOp when the mint fails;
//   - the live lease the id already minted with the same body, for the
//     caller to hand out again;
//   - ErrOpConflict when the id was used with another body;
//   - ErrOpGone when its lease was revoked or ran out;
//   - ErrFull when the registry holds as many records as live tokens it
//     may hold (MaxLive) and none can go.
//
// A BeginOp of an id in flight with the same body waits until that mint
// is committed or aborted, then answers as above. Records last until the
// keep given to CommitOp has passed since their lease's mint; when the
// registry is full, records of ended leases go first, oldest first, and
// their id becomes new again. A restart empties the registry.
func (r *Registry) BeginOp(owner, id, body string) (*OpReplay, error) {
	k := opKey{owner, id}
	for {
		now := r.now()
		r.mu.Lock()
		rec, ok := r.ops[k]
		if ok && rec.lease != "" && !now.Before(rec.until) {
			delete(r.ops, k)
			ok = false
		}
		if !ok {
			if err := r.opRoom(now); err != nil {
				r.mu.Unlock()
				return nil, err
			}
			r.ops[k] = &opRecord{body: body, done: make(chan struct{})}
			r.mu.Unlock()
			return nil, nil
		}
		if rec.body != body {
			r.mu.Unlock()
			return nil, ErrOpConflict
		}
		if rec.lease == "" {
			done := rec.done
			r.mu.Unlock()
			<-done
			continue
		}
		replay, live := r.replay(now, rec)
		r.mu.Unlock()
		if !live {
			return nil, ErrOpGone
		}
		return replay, nil
	}
}

// replay returns the live tokens of the lease of rec, false when none is
// left. r.mu must be held.
func (r *Registry) replay(now time.Time, rec *opRecord) (*OpReplay, bool) {
	l, ok := r.leases[rec.lease]
	if !ok {
		return nil, false
	}
	out := &OpReplay{Lease: l.id, Payload: rec.payload}
	for tok, e := range l.tokens {
		if !now.Before(e.expires) {
			continue
		}
		out.Tokens = append(out.Tokens, Issued{Env: e.env, Token: tok})
		if out.Expires.IsZero() || e.expires.Before(out.Expires) {
			out.Expires = e.expires
		}
	}
	if len(out.Tokens) == 0 {
		return nil, false
	}
	sort.Slice(out.Tokens, func(i, j int) bool { return out.Tokens[i].Env < out.Tokens[j].Env })
	return out, true
}

// opRoom makes room for one more record: it drops the expired records,
// then, at the cap, the records of ended leases, oldest first. ErrFull
// when every record left is in flight or holds a live lease. r.mu must
// be held.
func (r *Registry) opRoom(now time.Time) error {
	if len(r.ops) < r.max {
		return nil
	}
	var ended []opKey
	for k, rec := range r.ops {
		if rec.lease == "" {
			continue
		}
		if !now.Before(rec.until) {
			delete(r.ops, k)
			continue
		}
		if _, live := r.replay(now, rec); !live {
			ended = append(ended, k)
		}
	}
	sort.Slice(ended, func(i, j int) bool { return r.ops[ended[i]].until.Before(r.ops[ended[j]].until) })
	for _, k := range ended {
		if len(r.ops) < r.max {
			break
		}
		delete(r.ops, k)
	}
	if len(r.ops) >= r.max {
		return ErrFull
	}
	return nil
}

// CommitOp records that the operation id of owner, begun with BeginOp,
// minted lease, with payload to hand out again on a replay. The record
// lasts until keep after the lease's mint (after now when the lease is
// already gone). Waiting BeginOp calls then answer. Call it once the mint
// is final: checked and written to the audit log.
func (r *Registry) CommitOp(owner, id, lease string, keep time.Duration, payload any) {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.ops[opKey{owner, id}]
	if !ok || rec.lease != "" {
		return
	}
	start := now
	if l, ok := r.leases[lease]; ok {
		start = l.started
	}
	rec.lease, rec.until, rec.payload = lease, start.Add(keep), payload
	close(rec.done)
}

// AbortOp drops the operation id of owner begun with BeginOp and not
// committed: the mint failed, so the id is new again. Waiting BeginOp
// calls then start it anew.
func (r *Registry) AbortOp(owner, id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := opKey{owner, id}
	rec, ok := r.ops[k]
	if !ok || rec.lease != "" {
		return
	}
	delete(r.ops, k)
	close(rec.done)
}

// Prune drops expired tokens, closes their Done channels and returns how
// many it dropped. Run often: it is what ends the requests in flight of
// an expired token.
func (r *Registry) Prune() int {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.prune(now)
}

// prune is Prune with r.mu held.
func (r *Registry) prune(now time.Time) int {
	n := 0
	for tok, e := range r.byToken {
		if !now.Before(e.expires) {
			r.drop(tok, e)
			n++
		}
	}
	return n
}

// randomID returns prefix followed by n bytes from crypto/rand in
// base64.RawURLEncoding.
func randomID(prefix string, n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("read random id: %w", err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// sameRules reports whether a and b allow the same, rule by rule.
func sameRules(a, b []policy.Rule) bool {
	return slices.EqualFunc(a, b, func(x, y policy.Rule) bool {
		return x.Host == y.Host && slices.Equal(x.Methods, y.Methods) && slices.Equal(x.Paths, y.Paths)
	})
}

func cloneRules(rules []policy.Rule) []policy.Rule {
	out := make([]policy.Rule, len(rules))
	for i, rule := range rules {
		// Copy the whole struct so a field added to Rule is kept, not dropped.
		rule.Methods = slices.Clone(rule.Methods)
		rule.Paths = slices.Clone(rule.Paths)
		out[i] = rule
	}
	return out
}
