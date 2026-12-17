// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Package service holds every permission rule of credenza: who may mint,
// renew and revoke leases, who may change scopes and proxy-only hosts
// under its prefix, the owner's verbs and enrollment. The API and the
// admin socket translate requests onto it.
//
// Every change goes through state.State.Apply, which re-reads the store,
// so each check that depends on a client record runs inside Apply against
// the stored data. The audit event of a change is written after the store
// is saved and carries the actor and the value-free diff; a failed audit
// write is returned as an error for a change already in force.
package service

import (
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/refresh"
	"github.com/dantoac/credenza/v4/internal/state"
	"github.com/dantoac/credenza/v4/internal/store"
	"github.com/dantoac/credenza/v4/internal/token"
)

// Principal is who asks: a named client, or the owner on the admin socket.
// SignedBy is the fingerprint of the key that signed a client's request;
// the snapshot writes need it and are fenced without it (see
// Precondition), the rest ignore it.
type Principal struct {
	Name     string
	Owner    bool
	SignedBy string
}

// OwnerPrincipal is the owner, the only principal of the owner verbs.
var OwnerPrincipal = Principal{Name: "owner", Owner: true}

// Errors the API maps to 403, 400, 404 and 409. Every error the service
// returns for a refused request wraps one of them.
var (
	ErrForbidden = errors.New("forbidden")
	ErrUsage     = errors.New("usage")
	ErrNotFound  = errors.New("not found")
	ErrConflict  = errors.New("conflict")
)

// Defaults for a zero Service.MaxSession and Service.MaxSelf.
const (
	DefaultMaxSession = 24 * time.Hour
	DefaultMaxSelf    = 12 * time.Hour
)

// ConnCloser closes the open connections of a client, resumed ones
// included. The proxy and the API implement it.
type ConnCloser interface {
	CloseClient(name string)
}

// CA is what the service needs from the live CA.
type CA interface {
	CheckHost(host string) error
	CertPEM() []byte
	AddDomain(domain string, save func(certPEM []byte) error) error
}

// Refresher is what the service needs from the renewer of renewable
// secrets; *refresh.Manager implements it.
type Refresher interface {
	// Forget drops what the renewer knows of name: its access token and a
	// needs-login state.
	Forget(name string)
	// Status returns the state of the renewable secret name, false when
	// the renewer has none.
	Status(name string) (refresh.Status, bool)
}

// Service applies the permission rules. Every exported field is required
// except MaxSession, MaxSelf (zero means the defaults), Refresh (nil
// means no renewer state) and Now (nil means time.Now).
type Service struct {
	State      *state.State
	Tokens     *token.Registry
	Audit      *audit.Log
	CA         CA
	Closers    []ConnCloser
	Refresh    Refresher
	MaxSession time.Duration
	MaxSelf    time.Duration
	Now        func() time.Time

	enrollMu   sync.Mutex
	pending    map[string]pendingKey // by fingerprint
	fullLogged bool                  // the deny "full" of the current full spell is written
	// sourceLogged holds the sources whose deny "source" of the current
	// spell at MaxPendingPerSource is written.
	sourceLogged map[netip.Prefix]bool
}

func (s *Service) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

// forget drops the renewer state of name, when there is a renewer.
func (s *Service) forget(name string) {
	if s.Refresh != nil {
		s.Refresh.Forget(name)
	}
}

// refreshStatus returns the renewer state of name; "idle" when there is
// no renewer or it has no state for name.
func (s *Service) refreshStatus(name string) refresh.Status {
	if s.Refresh != nil {
		if st, ok := s.Refresh.Status(name); ok {
			return st
		}
	}
	return refresh.Status{State: "idle"}
}

func (s *Service) maxSession() time.Duration {
	if s.MaxSession == 0 {
		return DefaultMaxSession
	}
	return s.MaxSession
}

// SessionLimit is the MaxSession in force: how long after its mint a
// lease for other presenters can still be renewed.
func (s *Service) SessionLimit() time.Duration { return s.maxSession() }

func (s *Service) maxSelf() time.Duration {
	if s.MaxSelf == 0 {
		return DefaultMaxSelf
	}
	return s.MaxSelf
}

// deniedError is a refusal the audit log records as a deny with reason.
type deniedError struct {
	reason string
	err    error
}

func (e *deniedError) Error() string { return e.err.Error() }
func (e *deniedError) Unwrap() error { return e.err }

// deny returns an error wrapping ErrForbidden that the audit log records
// as a deny with reason.
func deny(reason, format string, args ...any) error {
	return &deniedError{reason: reason, err: fmt.Errorf("%w: "+format, append([]any{ErrForbidden}, args...)...)}
}

// denyConflict returns an error wrapping ErrConflict that the audit log
// records as a deny with reason.
func denyConflict(reason, format string, args ...any) error {
	return &deniedError{reason: reason, err: conflict(format, args...)}
}

// ConflictCode returns the stable code of a conflict a snapshot writer
// must tell apart, "" for any other error:
//
//   - "generation": the store moved on; read a new snapshot.
//   - "leased": the request changes or removes a scope with a live lease;
//     reading again does not help, a new name does.
//   - "foreign": the request names a host client another principal created.
func ConflictCode(err error) string {
	var d *deniedError
	if !errors.As(err, &d) || !errors.Is(err, ErrConflict) {
		return ""
	}
	switch d.reason {
	case "generation", "leased", "foreign":
		return d.reason
	}
	return ""
}

// kindError is an error whose text is msg alone, without the prefix of
// the kind it wraps: the API shows msg as it is.
type kindError struct {
	kind error
	msg  string
}

func (e *kindError) Error() string { return e.msg }
func (e *kindError) Unwrap() error { return e.kind }

// UncoveredError is a host the CA's name constraints do not cover. It
// wraps ErrUsage. The service never widens the CA by itself: the owner
// runs the command the text names.
type UncoveredError struct{ Host string }

func (e *UncoveredError) Error() string {
	return fmt.Sprintf("host %s is not covered by the CA; run: credenza ca add-domain %s", e.Host, e.Host)
}

func (e *UncoveredError) Unwrap() error { return ErrUsage }

// checkCovered returns an *UncoveredError for the first of hosts outside
// the CA's name constraints. Any other CheckHost failure (issuing the
// leaf, for example) is returned with its cause and no add-domain hint.
// Call it without the store lock: the CA has its own lock.
func (s *Service) checkCovered(hosts ...string) error {
	for _, h := range hosts {
		err := s.CA.CheckHost(h)
		if err == nil {
			continue
		}
		var inv x509.CertificateInvalidError
		if errors.As(err, &inv) && inv.Reason == x509.CANotAuthorizedForThisName {
			return &UncoveredError{Host: h}
		}
		return fmt.Errorf("check CA coverage of %s: %w", h, err)
	}
	return nil
}

func usage(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrUsage}, args...)...)
}

func notFound(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrNotFound}, args...)...)
}

func conflict(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrConflict}, args...)...)
}

// refused writes ev as a deny when err is a deniedError and returns err,
// or the audit write error.
func (s *Service) refused(ev audit.Event, err error) error {
	var d *deniedError
	if !errors.As(err, &d) {
		return err
	}
	ev.Decision, ev.Reason = "deny", d.reason
	if werr := s.Audit.Write(ev); werr != nil {
		return werr
	}
	return err
}

// change runs fn on the stored data through State.Apply. A result whose
// content the store refuses (store.Data.ValidateContent) is ErrConflict:
// fn already checked the request itself.
// After the save, done runs (when not nil), then ev is written as an
// allow with the diff; fn may fill fields of ev. A refusal from fn is
// written as a deny (see refused). A failure after the save (state.Saved)
// keeps the change and is returned after the audit write.
func (s *Service) change(ev *audit.Event, fn func(d *store.Data) error, done func()) ([]string, error) {
	diff, _, err := s.changeGen(ev, fn, done)
	return diff, err
}

// changeGen is change that also returns the generation of the result
// (see state.State.ApplyGen); 0 when nothing was saved.
func (s *Service) changeGen(ev *audit.Event, fn func(d *store.Data) error, done func()) ([]string, uint64, error) {
	diff, gen, err := s.State.ApplyGen(func(d *store.Data) error {
		if err := fn(d); err != nil {
			return err
		}
		if err := d.ValidateContent(); err != nil {
			return conflict("%v", err)
		}
		return nil
	})
	if err != nil && !state.Saved(err) {
		return nil, 0, s.refused(*ev, err)
	}
	if done != nil {
		done()
	}
	ev.Decision = "allow"
	ev.Diff = strings.Join(diff, "\n")
	if werr := s.Audit.Write(*ev); werr != nil {
		return diff, gen, werr
	}
	return diff, gen, err
}

// revoked is the audit reason part for n tokens revoked by a change.
func revoked(n int) string {
	return fmt.Sprintf("revoked=%d", n)
}

// closeClient closes the connections of name on every closer.
func (s *Service) closeClient(name string) {
	for _, c := range s.Closers {
		c.CloseClient(name)
	}
}

// dropClient ends everything a removed client holds: its leases, its
// place as presenter and its connections.
func (s *Service) dropClient(name string) {
	s.Tokens.RevokeOwner(name)
	s.Tokens.DropPresenter(name)
	s.closeClient(name)
}

// caller returns the stored record of p with permission perm, or a deny
// with reason "perm".
func caller(d *store.Data, p Principal, perm client.Perm) (client.Client, error) {
	c, ok := d.Clients[p.Name]
	if p.Owner || !ok || !c.Has(perm) {
		return client.Client{}, deny("perm", "client %q lacks the %s permission", p.Name, perm)
	}
	return c, nil
}

// removeClient deletes name from d and from the Accept list of every
// other client. The clients name created pass to the owner, so a later
// client with the same name does not inherit them.
func removeClient(d *store.Data, name string) {
	delete(d.Clients, name)
	delete(d.Writers, name)
	for n, c := range d.Clients {
		if !slices.Contains(c.Accept, name) && c.CreatedBy != name {
			continue
		}
		c.Accept = slices.DeleteFunc(slices.Clone(c.Accept), func(a string) bool { return a == name })
		if c.CreatedBy == name {
			c.CreatedBy = OwnerPrincipal.Name
		}
		d.Clients[n] = c
	}
}

// leasedScopes returns the names of the scopes that hold a live lease of
// a client of d. Call it inside a change, so it reads the stored clients.
func (s *Service) leasedScopes(d *store.Data) map[string]bool {
	out := map[string]bool{}
	for name := range d.Clients {
		for _, l := range s.Tokens.Leases(name) {
			out[l.Scope] = true
		}
	}
	return out
}

// managedBy returns the client of d whose scope prefix holds the scope
// name, or "". Prefixes do not overlap (store.Data.Validate), so there is
// at most one.
func managedBy(d *store.Data, name string) string {
	for _, n := range slices.Sorted(maps.Keys(d.Clients)) {
		if p := d.Clients[n].ScopePrefix; p != "" && strings.HasPrefix(name, p) {
			return n
		}
	}
	return ""
}

// removeScopes deletes the scopes gone from d with their retired marks and
// drops them from every client's Mint and DefaultScope.
func removeScopes(d *store.Data, gone func(name string) bool) {
	maps.DeleteFunc(d.Scopes, func(name string, _ policy.Scope) bool { return gone(name) })
	maps.DeleteFunc(d.Retired, func(name string, _ bool) bool { return gone(name) })
	for n, c := range d.Clients {
		changed := false
		if slices.ContainsFunc(c.Mint, gone) {
			c.Mint = slices.DeleteFunc(slices.Clone(c.Mint), gone)
			changed = true
		}
		if c.DefaultScope != "" && gone(c.DefaultScope) {
			c.DefaultScope = ""
			changed = true
		}
		if changed {
			d.Clients[n] = c
		}
	}
}

// bindingOf returns a lookup of the secret bindings of d.
func bindingOf(d *store.Data) func(string) (policy.Binding, bool) {
	return func(name string) (policy.Binding, bool) {
		sec, ok := d.Secrets[name]
		return sec.Binding, ok
	}
}

// cloneScope returns a copy of sc that shares no memory with it.
func cloneScope(sc policy.Scope) policy.Scope {
	grants := make([]policy.Grant, len(sc.Grants))
	for i, g := range sc.Grants {
		g.Unset = slices.Clone(g.Unset)
		g.LocalLogin = slices.Clone(g.LocalLogin)
		rules := make([]policy.Rule, len(g.Allow))
		for j, r := range g.Allow {
			r.Methods = slices.Clone(r.Methods)
			r.Paths = slices.Clone(r.Paths)
			rules[j] = r
		}
		g.Allow = rules
		grants[i] = g
	}
	return policy.Scope{Grants: grants}
}

// checkScope validates a copy of sc against the secrets of d and returns
// it with its TTLs set; a failure is ErrUsage.
func checkScope(d *store.Data, name string, sc policy.Scope) (policy.Scope, error) {
	if !policy.ValidScopeName(name) {
		return policy.Scope{}, usage("invalid scope name %q", name)
	}
	sc = cloneScope(sc)
	if err := sc.Validate(bindingOf(d)); err != nil {
		return policy.Scope{}, usage("scope %q: %v", name, err)
	}
	return sc, nil
}
