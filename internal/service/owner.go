// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/dantoac/credenza/internal/audit"
	"github.com/dantoac/credenza/internal/client"
	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/sign"
	"github.com/dantoac/credenza/internal/store"
)

// ownerOnly refuses every principal but the owner.
func ownerOnly(p Principal) error {
	if !p.Owner {
		return fmt.Errorf("%w: only the owner may do this", ErrForbidden)
	}
	return nil
}

// SecretSet stores value under name with binding b. Without replace an
// existing name is ErrConflict, and so is a binding that a scope using
// the secret no longer fits. The audit event names the secret and
// "add" or "replace", never the value.
func (s *Service) SecretSet(p Principal, name, value string, b policy.Binding, replace bool) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	if !store.ValidSecretName(name) {
		return usage("invalid secret name %q", name)
	}
	if err := CheckSecretValue(value); err != nil {
		return usage("%v", err)
	}
	if err := b.Validate(); err != nil {
		return usage("%v", err)
	}
	b.Hosts = slices.Clone(b.Hosts)
	b.DenyPaths = slices.Clone(b.DenyPaths)
	ev := audit.Event{Event: "secret", Actor: p.Name, Secret: name}
	_, err := s.change(&ev, func(d *store.Data) error {
		ev.Reason = "add"
		if _, ok := d.Secrets[name]; ok {
			if !replace {
				return conflict("secret %q exists; use replace to overwrite it", name)
			}
			ev.Reason = "replace"
		}
		d.Secrets[name] = store.Secret{Value: value, Binding: b}
		return nil
	}, nil)
	return err
}

// CheckSecretValue refuses an empty value, any control byte, outer spaces
// and invalid UTF-8: the value goes into an HTTP header, where CR or LF
// would split it and outer spaces would be trimmed. The error never
// quotes the value.
func CheckSecretValue(v string) error {
	if v == "" {
		return errors.New("secret value is empty")
	}
	for i := 0; i < len(v); i++ {
		if b := v[i]; b < 0x20 || b == 0x7f {
			return errors.New("secret value contains a control character")
		}
	}
	if strings.TrimSpace(v) != v {
		return errors.New("secret value starts or ends with a space")
	}
	// The store is JSON, which would save U+FFFD in place of invalid
	// bytes: the value used now and the one used after a restart differ.
	if !utf8.ValidString(v) {
		return errors.New("secret value is not valid UTF-8")
	}
	return nil
}

// SecretRemove deletes the secret name and drops it from every client's
// ScopeSecrets. A secret a scope uses is ErrConflict.
func (s *Service) SecretRemove(p Principal, name string) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	ev := audit.Event{Event: "secret", Actor: p.Name, Secret: name, Reason: "rm"}
	_, err := s.change(&ev, func(d *store.Data) error {
		if _, ok := d.Secrets[name]; !ok {
			return notFound("secret %q", name)
		}
		for _, sn := range slices.Sorted(maps.Keys(d.Scopes)) {
			if slices.ContainsFunc(d.Scopes[sn].Grants, func(g policy.Grant) bool { return g.Secret == name }) {
				return conflict("secret %q is used by scope %q", name, sn)
			}
		}
		delete(d.Secrets, name)
		for n, c := range d.Clients {
			if slices.Contains(c.ScopeSecrets, name) {
				c.ScopeSecrets = slices.DeleteFunc(slices.Clone(c.ScopeSecrets), func(x string) bool { return x == name })
				d.Clients[n] = c
			}
		}
		return nil
	}, nil)
	return err
}

// SecretList returns every secret without its value, sorted by name;
// nothing for a principal other than the owner.
func (s *Service) SecretList(p Principal) []SecretInfo {
	if ownerOnly(p) != nil {
		return nil
	}
	return secretInfos(s.State.View(), func(string) bool { return true })
}

// ScopePut adds or replaces the scope name. A scope that does not fit
// its secrets' bindings is ErrUsage.
func (s *Service) ScopePut(p Principal, name string, sc policy.Scope) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	ev := audit.Event{Event: "scope", Actor: p.Name, Scope: name}
	_, err := s.change(&ev, func(d *store.Data) error {
		checked, err := checkScope(d, name, sc)
		if err != nil {
			return err
		}
		d.Scopes[name] = checked
		return nil
	}, nil)
	return err
}

// ScopeRemove deletes the scope name and drops it from every client's
// Mint and DefaultScope. Leases minted from it end at their next renew.
func (s *Service) ScopeRemove(p Principal, name string) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	ev := audit.Event{Event: "scope", Actor: p.Name, Scope: name}
	_, err := s.change(&ev, func(d *store.Data) error {
		if _, ok := d.Scopes[name]; !ok {
			return notFound("scope %q", name)
		}
		removeScopes(d, func(n string) bool { return n == name })
		return nil
	}, nil)
	return err
}

// ScopeList returns a copy of every scope; nothing for a principal other
// than the owner.
func (s *Service) ScopeList(p Principal) map[string]policy.Scope {
	if ownerOnly(p) != nil {
		return nil
	}
	d := s.State.View()
	out := make(map[string]policy.Scope, len(d.Scopes))
	for name, sc := range d.Scopes {
		out[name] = cloneScope(sc)
	}
	return out
}

// ClientApprove admits the key pending under fingerprint as the client
// name with spec. The name must be free and valid, the key must not
// belong to another client, and every scope, secret and client spec
// names must exist (ErrUsage otherwise). A client with the proxy
// permission gets a new proxy secret.
func (s *Service) ClientApprove(p Principal, name, fingerprint string, spec client.Spec) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	if !client.ValidName(name) {
		return usage("invalid client name %q", name)
	}
	pub, ok := s.pendingKey(fingerprint)
	if !ok {
		return notFound("no pending enrollment with fingerprint %q", fingerprint)
	}
	ev := audit.Event{Event: "client", Actor: p.Name, Client: name}
	_, err := s.change(&ev, func(d *store.Data) error {
		if _, ok := d.Clients[name]; ok {
			return conflict("client %q exists", name)
		}
		if other := keyHolder(d, fingerprint); other != "" {
			return conflict("the key is already client %q", other)
		}
		c := client.Client{Key: base64.StdEncoding.EncodeToString(pub), CreatedBy: p.Name}
		if _, err := c.PublicKey(); err != nil {
			return usage("%v", err)
		}
		if err := applySpec(d, &c, spec); err != nil {
			return err
		}
		d.Clients[name] = c
		return nil
	}, func() { s.dropPending(fingerprint) })
	return err
}

// ClientSet replaces what the owner decides about the client name (see
// client.Spec), checked as in ClientApprove. Its connections are closed
// so the new rules apply to them; losing proxy drops it as presenter of
// every lease, losing mint revokes its own leases, and a minter dropped
// from Accept loses every lease it minted for this client.
func (s *Service) ClientSet(p Principal, name string, spec client.Spec) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	ev := audit.Event{Event: "client", Actor: p.Name, Client: name}
	var old, c client.Client
	_, err := s.change(&ev, func(d *store.Data) error {
		var ok bool
		if old, ok = d.Clients[name]; !ok {
			return notFound("client %q", name)
		}
		c = old
		if err := applySpec(d, &c, spec); err != nil {
			return err
		}
		d.Clients[name] = c
		return nil
	}, func() {
		if old.Has(client.Proxy) && !c.Has(client.Proxy) {
			s.Tokens.DropPresenter(name)
		}
		if old.Has(client.Mint) && !c.Has(client.Mint) {
			s.Tokens.RevokeOwner(name)
		}
		for _, minter := range old.Accept {
			if !slices.Contains(c.Accept, minter) {
				s.revokeFor(minter, name)
			}
		}
		s.closeClient(name)
	})
	return err
}

// revokeFor revokes every lease of owner that presenter may present.
func (s *Service) revokeFor(owner, presenter string) {
	for _, l := range s.Tokens.Leases(owner) {
		if slices.Contains(l.Presenters, presenter) {
			s.Tokens.Revoke(l.Lease, owner)
		}
	}
}

// applySpec sets spec on c after checking that every scope, secret and
// client it names exists in d, that DefaultScope is one of Mint and that
// the result is a valid client; a failure is ErrUsage. A client with the
// proxy permission and no proxy secret gets a new one.
func applySpec(d *store.Data, c *client.Client, spec client.Spec) error {
	for _, sc := range spec.Mint {
		if _, ok := d.Scopes[sc]; !ok {
			return usage("mint: scope %q does not exist", sc)
		}
	}
	if spec.DefaultScope != "" && !slices.Contains(spec.Mint, spec.DefaultScope) {
		return usage("default scope %q is not in mint", spec.DefaultScope)
	}
	for _, sec := range spec.ScopeSecrets {
		if _, ok := d.Secrets[sec]; !ok {
			return usage("scope_secrets: secret %q does not exist", sec)
		}
	}
	for _, a := range spec.Accept {
		if _, ok := d.Clients[a]; !ok {
			return usage("accept: client %q does not exist", a)
		}
	}
	from, err := checkFrom(spec.From)
	if err != nil {
		return err
	}
	c.Apply(spec)
	c.From = from
	if c.Has(client.Proxy) && c.ProxySecret == "" {
		if c.ProxySecret, err = client.NewProxySecret(); err != nil {
			return err
		}
	}
	if err := c.Validate(); err != nil {
		return usage("%v", err)
	}
	return nil
}

// ClientRemove deletes the client name and drops it from every other
// client's Accept, then revokes its leases, drops it as presenter and
// closes its connections.
func (s *Service) ClientRemove(p Principal, name string) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	ev := audit.Event{Event: "client", Actor: p.Name, Client: name}
	_, err := s.change(&ev, func(d *store.Data) error {
		if _, ok := d.Clients[name]; !ok {
			return notFound("client %q", name)
		}
		removeClient(d, name)
		return nil
	}, func() { s.dropClient(name) })
	return err
}

// ClientRekey gives the client name the key pending under fingerprint and
// a new proxy secret when it has the proxy permission, and closes its
// connections. Its leases stay.
func (s *Service) ClientRekey(p Principal, name, fingerprint string) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	pub, ok := s.pendingKey(fingerprint)
	if !ok {
		return notFound("no pending enrollment with fingerprint %q", fingerprint)
	}
	ev := audit.Event{Event: "client", Actor: p.Name, Client: name}
	_, err := s.change(&ev, func(d *store.Data) error {
		c, ok := d.Clients[name]
		if !ok {
			return notFound("client %q", name)
		}
		if other := keyHolder(d, fingerprint); other != "" && other != name {
			return conflict("the key is already client %q", other)
		}
		c.Key = base64.StdEncoding.EncodeToString(pub)
		if _, err := c.PublicKey(); err != nil {
			return usage("%v", err)
		}
		if c.Has(client.Proxy) {
			var err error
			if c.ProxySecret, err = client.NewProxySecret(); err != nil {
				return err
			}
		}
		d.Clients[name] = c
		return nil
	}, func() {
		s.dropPending(fingerprint)
		s.closeClient(name)
	})
	return err
}

// ClientList returns every client with its proxy secret emptied; nothing
// for a principal other than the owner.
func (s *Service) ClientList(p Principal) map[string]client.Client {
	if ownerOnly(p) != nil {
		return nil
	}
	d := s.State.View()
	out := make(map[string]client.Client, len(d.Clients))
	for name, c := range d.Clients {
		c.ProxySecret = ""
		c.Perms = slices.Clone(c.Perms)
		c.From = slices.Clone(c.From)
		c.Mint = slices.Clone(c.Mint)
		c.Accept = slices.Clone(c.Accept)
		c.ScopeSecrets = slices.Clone(c.ScopeSecrets)
		out[name] = c
	}
	return out
}

// AddDomain adds domain to the CA's permitted names and writes a "ca"
// audit event naming it.
func (s *Service) AddDomain(p Principal, domain string) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	if err := s.CA.AddDomain(domain); err != nil {
		return err
	}
	return s.Audit.Write(audit.Event{Event: "ca", Actor: p.Name, Host: domain, Decision: "allow"})
}

// keyHolder returns the client of d whose key has fingerprint fp, or "".
func keyHolder(d *store.Data, fp string) string {
	for _, name := range slices.Sorted(maps.Keys(d.Clients)) {
		if pub, ok := clientKey(d.Clients[name]); ok && sign.Fingerprint(pub) == fp {
			return name
		}
	}
	return ""
}

// clientKey returns the public key of c, false when it has none.
func clientKey(c client.Client) (ed25519.PublicKey, bool) {
	if c.Key == "" {
		return nil, false
	}
	pub, err := c.PublicKey()
	return pub, err == nil
}
