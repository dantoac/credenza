// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/sign"
	"github.com/dantoac/credenza/v4/internal/state"
	"github.com/dantoac/credenza/v4/internal/store"
)

// Precondition is what a writer read in a snapshot and names again when
// it writes: the generation of the store and its own writer id (the
// fingerprint of its key) and epoch. A write whose generation is not the
// current one is ErrConflict (read again); one whose writer id is not both
// the stored key and the key that signed the request (Principal.SignedBy),
// whose epoch is not the current one, or from a writer the owner has not
// reauthorized after a restore or an upgrade, is ErrForbidden (fenced).
type Precondition struct {
	Generation  uint64
	WriterID    string
	WriterEpoch uint64
}

// SnapshotHost is a proxy-only client under the caller's host prefix:
// its name, the networks it may connect from and who created it. It has
// no field for the proxy secret.
type SnapshotHost struct {
	Name      string
	From      []netip.Prefix
	CreatedBy string
}

// Snapshot is one consistent read of what a client with the scopes and
// hosts permissions manages: the scopes under its scope prefix with their
// hashes (store.ScopeHash), the proxy-only clients it created under its
// host prefix, the clients under that prefix it did not create
// (ForeignHosts, From left empty), and the precondition to write them.
type Snapshot struct {
	Precondition
	Scopes       map[string]policy.Scope
	ScopeHashes  map[string]string
	Hosts        []SnapshotHost
	ForeignHosts []SnapshotHost
}

// SnapshotRequest is the whole desired set of a writer: Scopes for its
// scope prefix and Hosts for the proxy-only clients it creates under its
// host prefix, at Precondition. Both must be non-nil; empty ones empty the
// set. PlanHash is 64 lowercase hex digits that name the writer's plan.
type SnapshotRequest struct {
	Precondition
	Scopes   map[string]policy.Scope
	Hosts    []HostSpec
	PlanHash string
}

// CreatedHost is a proxy-only client created by ApplySnapshot and its
// proxy secret, which is shown this once.
type CreatedHost struct {
	Name, ProxySecret string
}

// SnapshotResult is the outcome of ApplySnapshot: the generation after
// the change, the leased scopes kept although the desired set left them
// out (Retained, sorted), and the hosts created with their secrets.
// Committed is true when the change is saved, which it may be although
// ApplySnapshot also returns an error (see there).
type SnapshotResult struct {
	Generation uint64
	Retained   []string
	Created    []CreatedHost
	Committed  bool
}

var planHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// writer returns the stored record of p when it holds the scopes and
// hosts permissions and both prefixes; refusals are denies with reason
// "perm" or "prefix".
func writer(d *store.Data, p Principal) (client.Client, error) {
	if _, err := caller(d, p, client.Scopes); err != nil {
		return client.Client{}, err
	}
	c, err := caller(d, p, client.Hosts)
	if err != nil {
		return client.Client{}, err
	}
	if c.ScopePrefix == "" {
		return client.Client{}, deny("prefix", "client %q has no scope prefix", p.Name)
	}
	if c.HostPrefix == "" {
		return client.Client{}, deny("prefix", "client %q has no host prefix", p.Name)
	}
	return c, nil
}

// writerID returns the fingerprint of the key of c, "" when it has none.
func writerID(c client.Client) string {
	pub, ok := clientKey(c)
	if !ok {
		return ""
	}
	return sign.Fingerprint(pub)
}

// fence checks pre against d for the client p, whose stored record is c:
// a "fenced" deny when the writer has no epoch, waits for the owner's
// reauthorization after a restore or an upgrade, signed with another key
// than the stored one, or names another writer id or epoch; a "generation"
// conflict when the generation is not the current one.
func fence(d *store.Data, p Principal, c client.Client, pre Precondition) error {
	w, ok := d.Writers[p.Name]
	id := writerID(c)
	if !ok || id == "" {
		return deny("fenced", "writer %q fenced: it has no writer epoch; the owner must reauthorize it with credenza client rekey", p.Name)
	}
	if w.Reauth {
		return deny("fenced", "writer %q fenced: the store was restored from a backup or upgraded; the owner must reauthorize it with credenza client rekey", p.Name)
	}
	if p.SignedBy != id {
		return deny("fenced", "writer %q fenced: the request is not signed with the writer's current key", p.Name)
	}
	if pre.WriterID != id || pre.WriterEpoch != w.Epoch {
		return deny("fenced", "writer %q fenced: the writer id or epoch is not the current one", p.Name)
	}
	if pre.Generation != d.Generation {
		return denyConflict("generation", "generation %d is not the current generation %d; read a new snapshot", pre.Generation, d.Generation)
	}
	return nil
}

// Snapshot returns what p manages, read from one published view, so the
// scopes, the hosts and the precondition belong together. p needs the
// scopes and hosts permissions and both prefixes. A writer without an
// epoch reads WriterEpoch 0, which no write accepts.
func (s *Service) Snapshot(p Principal) (Snapshot, error) {
	d := s.State.View()
	c, err := writer(d, p)
	if err != nil {
		return Snapshot{}, err
	}
	out := Snapshot{
		Precondition: Precondition{Generation: d.Generation, WriterID: writerID(c), WriterEpoch: d.Writers[p.Name].Epoch},
		Scopes:       map[string]policy.Scope{},
		ScopeHashes:  map[string]string{},
		Hosts:        []SnapshotHost{},
		ForeignHosts: []SnapshotHost{},
	}
	for name, sc := range d.Scopes {
		if strings.HasPrefix(name, c.ScopePrefix) {
			out.Scopes[name] = cloneScope(sc)
			out.ScopeHashes[name] = store.ScopeHash(sc)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(d.Clients)) {
		if !strings.HasPrefix(name, c.HostPrefix) || name == p.Name {
			continue
		}
		h := d.Clients[name]
		if h.CreatedBy == p.Name {
			out.Hosts = append(out.Hosts, SnapshotHost{Name: name, From: slices.Clone(h.From), CreatedBy: h.CreatedBy})
		} else {
			out.ForeignHosts = append(out.ForeignHosts, SnapshotHost{Name: name, CreatedBy: h.CreatedBy})
		}
	}
	return out, nil
}

// ApplySnapshot makes r the whole set of scopes under p's scope prefix
// and of proxy-only clients p created under its host prefix, in one
// change, after checking r's precondition inside that change (see
// Precondition).
//
// Scopes: every name must start with the prefix and every grant must name
// a secret in p's ScopeSecrets ("prefix" and "secret" denies); a scope
// that does not fit its secrets' bindings is ErrUsage. A scope with a
// live lease is a revision in use: left out of r it is kept and listed in
// Retained, and given with other content it is a "leased" conflict. A
// retained scope is also retired (store.Data.Retired): its leases renew
// and it takes no new one, until r lists it again or an apply after its
// last lease removes it. The other scopes under the prefix are added,
// replaced or removed; leases of the replaced and removed ones are
// revoked, since none should exist. p's Mint becomes its scopes outside
// the prefix, then the desired ones and the retained ones it already had,
// sorted: retaining a scope for another client's lease gives p nothing.
//
// Hosts: a new name becomes a client with only the proxy permission,
// Accept [p], CreatedBy p and a new proxy secret; an existing one created
// by p gets the new From and keeps its secret; the clients p created under
// the prefix and left out are removed as ClientRemove does. A name held
// by a client p did not create is a "foreign" conflict.
//
// The audit event is a "scope" event with the diff and the reason
// "retained=<n> revoked=<n>", then one "client" event with the reason
// "add", "rm" or "from" for each host created, removed or given other
// networks: the diff of the first is cut to a fixed size and may not reach
// them. When the change was saved but a later step failed (the directory
// sync, the backup or an audit write), the result is Committed and comes
// with the error: the created secrets are in force and are not shown
// again.
func (s *Service) ApplySnapshot(p Principal, r SnapshotRequest) (SnapshotResult, error) {
	res, hosts, err := s.applySnapshot(p, r)
	if !res.Committed {
		return SnapshotResult{}, err
	}
	// Each event is synced to disk, so they are written once mints run
	// again. One that fails does not keep the rest from the log.
	for _, h := range hosts {
		if werr := s.Audit.Write(h.event(p)); werr != nil && err == nil {
			err = werr
		}
	}
	return res, err
}

// applySnapshot is the change of ApplySnapshot with its "scope" event. It
// also returns the host changes whose events are still to be written. The
// result is Committed when the change was saved.
func (s *Service) applySnapshot(p Principal, r SnapshotRequest) (SnapshotResult, []hostChange, error) {
	// No mint lands between the read of the leased scopes and the
	// published change (token.Registry.Freeze).
	defer s.Tokens.Freeze()()
	ev := audit.Event{Event: "scope", Actor: p.Name}
	var res SnapshotResult
	var affected []string
	var hosts []hostChange
	_, gen, err := s.changeGen(&ev, func(d *store.Data) error {
		c, err := writer(d, p)
		if err != nil {
			return err
		}
		if err := fence(d, p, c, r.Precondition); err != nil {
			return err
		}
		if r.Scopes == nil || r.Hosts == nil {
			return usage("a snapshot needs both scopes and hosts; empty ones empty the set")
		}
		if !planHash.MatchString(r.PlanHash) {
			return usage("plan_hash must be 64 lowercase hex digits")
		}
		if res.Retained, affected, err = s.applyScopes(d, p, c, r.Scopes); err != nil {
			return err
		}
		res.Created, hosts, err = applyHosts(d, p, c.HostPrefix, r.Hosts)
		return err
	}, func() {
		res.Committed = true
		n := 0
		for _, name := range affected {
			n += s.Tokens.RevokeScope(name)
		}
		for _, h := range hosts {
			switch h.reason {
			case hostRemoved:
				s.dropClient(h.name)
			case hostMoved:
				// A narrower From applies to the connections open now too.
				s.closeClient(h.name)
			}
		}
		ev.Reason = fmt.Sprintf("retained=%d %s", len(res.Retained), revoked(n))
	})
	res.Generation = gen
	if res.Retained == nil {
		res.Retained = []string{}
	}
	return res, hosts, err
}

// applyScopes is the scope half of ApplySnapshot on d. It returns the
// retained scopes and the scopes whose leases must be revoked.
func (s *Service) applyScopes(d *store.Data, p Principal, c client.Client, desired map[string]policy.Scope) (retained, affected []string, err error) {
	prefix := c.ScopePrefix
	names := slices.Sorted(maps.Keys(desired))
	checked := make(map[string]policy.Scope, len(desired))
	for _, name := range names {
		if !policy.ValidScopeName(name) {
			return nil, nil, usage("invalid scope name %q", name)
		}
		if !strings.HasPrefix(name, prefix) {
			return nil, nil, deny("prefix", "scope %q is outside the prefix %q", name, prefix)
		}
		for _, g := range desired[name].Grants {
			if !slices.Contains(c.ScopeSecrets, g.Secret) {
				return nil, nil, deny("secret", "scope %q: secret %q is not assigned to client %q", name, g.Secret, p.Name)
			}
		}
		sc, err := checkScope(d, name, desired[name])
		if err != nil {
			return nil, nil, err
		}
		checked[name] = sc
	}
	leased := s.leasedScopes(d)
	for _, name := range slices.Sorted(maps.Keys(d.Scopes)) {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		sc, keep := checked[name]
		if leased[name] {
			if !keep {
				retained = append(retained, name)
			} else if store.ScopeHash(d.Scopes[name]) != store.ScopeHash(sc) {
				return nil, nil, denyConflict("leased", "scope %q has live leases and cannot change; publish the change under a new name", name)
			}
			continue
		}
		if !keep || !reflect.DeepEqual(d.Scopes[name], sc) {
			affected = append(affected, name)
		}
	}
	removeScopes(d, func(name string) bool {
		_, keep := checked[name]
		return strings.HasPrefix(name, prefix) && !keep && !slices.Contains(retained, name)
	})
	maps.Copy(d.Scopes, checked)
	maps.DeleteFunc(d.Retired, func(name string, _ bool) bool { _, keep := checked[name]; return keep })
	mint := names
	for _, name := range retained {
		if d.Retired == nil {
			d.Retired = map[string]bool{}
		}
		d.Retired[name] = true
		if slices.Contains(c.Mint, name) {
			mint = append(mint, name)
		}
	}
	slices.Sort(mint)
	c = d.Clients[p.Name]
	c.Mint = slices.DeleteFunc(slices.Clone(c.Mint), func(name string) bool { return strings.HasPrefix(name, prefix) })
	c.Mint = append(c.Mint, mint...)
	d.Clients[p.Name] = c
	return retained, affected, nil
}

// The reasons of a hostChange, which its audit event carries.
const (
	hostCreated = "add"
	hostRemoved = "rm"
	hostMoved   = "from" // its From changed
)

// hostChange is what an apply did to one host client: its record before
// and after, nil when there was or is none.
type hostChange struct {
	name, reason  string
	before, after *client.Client
}

// event returns the audit event of h for a change made by p, with the
// diff of that client alone.
func (h hostChange) event(p Principal) audit.Event {
	side := func(c *client.Client) *store.Data {
		if c == nil {
			return &store.Data{}
		}
		return &store.Data{Clients: map[string]client.Client{h.name: *c}}
	}
	return audit.Event{
		Event: "client", Actor: p.Name, Client: h.name, Decision: "allow", Reason: h.reason,
		Diff: strings.Join(state.Diff(side(h.before), side(h.after)), "\n"),
	}
}

// applyHosts is the host half of ApplySnapshot on d. It returns the hosts
// created with their secrets and every host created, moved or removed.
func applyHosts(d *store.Data, p Principal, prefix string, desired []HostSpec) (created []CreatedHost, changes []hostChange, err error) {
	seen := make(map[string]bool, len(desired))
	for _, h := range desired {
		if !client.ValidName(h.Name) {
			return nil, nil, usage("invalid client name %q", h.Name)
		}
		if seen[h.Name] {
			return nil, nil, usage("client %q repeated", h.Name)
		}
		seen[h.Name] = true
		if !strings.HasPrefix(h.Name, prefix) {
			return nil, nil, deny("prefix", "client %q is outside the prefix %q", h.Name, prefix)
		}
		from, err := checkFrom(h.From)
		if err != nil {
			return nil, nil, err
		}
		if old, ok := d.Clients[h.Name]; ok {
			if old.CreatedBy != p.Name {
				return nil, nil, denyConflict("foreign", "client %q exists and was not created by %q", h.Name, p.Name)
			}
			if !slices.Equal(old.From, from) {
				now := old
				now.From = from
				d.Clients[h.Name] = now
				changes = append(changes, hostChange{name: h.Name, reason: hostMoved, before: &old, after: &now})
			}
			continue
		}
		secret, err := client.NewProxySecret()
		if err != nil {
			return nil, nil, err
		}
		c := client.Client{
			ProxySecret: secret, Perms: []client.Perm{client.Proxy}, From: from,
			Accept: []string{p.Name}, CreatedBy: p.Name,
		}
		d.Clients[h.Name] = c
		created = append(created, CreatedHost{Name: h.Name, ProxySecret: secret})
		changes = append(changes, hostChange{name: h.Name, reason: hostCreated, after: &c})
	}
	for _, name := range slices.Sorted(maps.Keys(d.Clients)) {
		if old := d.Clients[name]; strings.HasPrefix(name, prefix) && old.CreatedBy == p.Name && !seen[name] {
			removeClient(d, name)
			changes = append(changes, hostChange{name: name, reason: hostRemoved, before: &old})
		}
	}
	return created, changes, nil
}

// RekeyHost gives the proxy-only client name, created by p under its
// HostPrefix, a new proxy secret, closes its connections and returns the
// secret. Its leases stay, and the generation does not move: a proxy
// secret is not part of a snapshot. p needs the hosts permission and pre
// must hold as for ApplySnapshot. Refusals are "client" denies with
// reason "perm", "fenced" or "prefix", or a "generation" conflict; an
// unknown name is ErrNotFound. When the change was saved but a later step
// failed, as for ApplySnapshot, the error comes with the new secret, which
// is in force.
func (s *Service) RekeyHost(p Principal, name string, pre Precondition) (string, error) {
	ev := audit.Event{Event: "client", Actor: p.Name, Client: name}
	var secret string
	saved := false
	_, err := s.change(&ev, func(d *store.Data) error {
		c, err := caller(d, p, client.Hosts)
		if err != nil {
			return err
		}
		if err := fence(d, p, c, pre); err != nil {
			return err
		}
		if c.HostPrefix == "" || !strings.HasPrefix(name, c.HostPrefix) {
			return deny("prefix", "client %q is outside the prefix %q", name, c.HostPrefix)
		}
		h, ok := d.Clients[name]
		if !ok {
			return notFound("client %q", name)
		}
		if h.CreatedBy != p.Name {
			return deny("prefix", "client %q was not created by %q", name, p.Name)
		}
		if secret, err = client.NewProxySecret(); err != nil {
			return err
		}
		h.ProxySecret = secret
		d.Clients[name] = h
		return nil
	}, func() {
		saved = true
		s.closeClient(name)
	})
	if !saved {
		return "", err
	}
	return secret, err
}
