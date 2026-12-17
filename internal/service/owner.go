// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/ca"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/sign"
	"github.com/dantoac/credenza/v4/internal/store"
)

// ownerOnly refuses every principal but the owner.
func ownerOnly(p Principal) error {
	if !p.Owner {
		return fmt.Errorf("%w: only the owner may do this", ErrForbidden)
	}
	return nil
}

// SecretInput is a secret as the owner loads it. An empty Type is
// store.TypeStatic, which uses Value; a store.TypeRefresh secret uses
// RefreshToken, Profile and Meta instead.
type SecretInput struct {
	Type, Value, RefreshToken, Profile string
	Meta                               map[string]string
	Binding                            policy.Binding
}

// SecretSet stores in under name. The value of a static secret, or the
// refresh token of a renewable one, must pass CheckSecretValue; a
// renewable secret travels in Authorization, its profile must exist and
// its Meta must hold every key the profile requires. Every binding host,
// and the token URL host of a profile with agent refresh, must be
// covered by the CA, else the error is an *UncoveredError; the CA is
// never changed here, and it is asked outside the store lock, so a
// profile that changed meanwhile is ErrConflict. Without replace an existing name is ErrConflict,
// and so is a binding that a scope using the secret no longer fits. A
// replace revokes every lease holding a token for the secret, since
// tokens keep the binding they were minted with, and drops the renewer
// state of the secret, needs-login included. The audit event names the
// secret and "add" or "replace revoked=<n>", never a value.
func (s *Service) SecretSet(p Principal, name string, in SecretInput, replace bool) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	if !store.ValidSecretName(name) {
		return usage("invalid secret name %q", name)
	}
	sec, err := checkSecretInput(in)
	if err != nil {
		return err
	}
	// The profile and the CA are checked on the current view, outside the
	// store lock; inside the change only the profile is compared again.
	pr, err := secretProfile(s.State.View(), sec)
	if err != nil {
		return err
	}
	hosts := sec.Hosts
	if pr.AgentRefresh != "" {
		hosts = append(slices.Clone(hosts), pr.TokenHost())
	}
	if err := s.checkCovered(hosts...); err != nil {
		return err
	}
	ev := audit.Event{Event: "secret", Actor: p.Name, Secret: name}
	_, err = s.change(&ev, func(d *store.Data) error {
		if sec.Renewable() {
			if now, ok := d.ProfileOf(sec.Profile); !ok || !reflect.DeepEqual(now, pr) {
				return conflict("profile %q changed while checking the CA; retry", sec.Profile)
			}
		}
		ev.Reason = "add"
		if _, ok := d.Secrets[name]; ok {
			if !replace {
				return conflict("secret %q exists; use replace to overwrite it", name)
			}
			ev.Reason = "replace"
		}
		d.Secrets[name] = sec
		return nil
	}, func() {
		if ev.Reason == "replace" {
			ev.Reason += " " + revoked(s.Tokens.RevokeSecret(name))
			s.forget(name)
		}
	})
	return err
}

// secretProfile returns the profile of the renewable secret sec in d, after
// checking that sec has every meta key it requires; the zero profile for a
// static secret. Errors are ErrUsage.
func secretProfile(d *store.Data, sec store.Secret) (policy.Profile, error) {
	if !sec.Renewable() {
		return policy.Profile{}, nil
	}
	pr, ok := d.ProfileOf(sec.Profile)
	if !ok {
		return policy.Profile{}, usage("profile %q does not exist", sec.Profile)
	}
	for _, k := range pr.Meta {
		if _, ok := sec.Meta[k]; !ok {
			return policy.Profile{}, usage("meta %q is required by profile %q", k, sec.Profile)
		}
	}
	return pr, nil
}

// checkSecretInput checks what in says without the store and returns the
// secret to save, sharing no memory with in. Errors are ErrUsage and
// never quote a value.
func checkSecretInput(in SecretInput) (store.Secret, error) {
	sec := store.Secret{Type: in.Type, Binding: in.Binding}
	switch in.Type {
	case "", store.TypeStatic:
		sec.Type = ""
		if in.RefreshToken != "" || in.Profile != "" || len(in.Meta) > 0 {
			return store.Secret{}, usage("a static secret has no refresh_token, profile or meta")
		}
		if err := CheckSecretValue(in.Value); err != nil {
			return store.Secret{}, usage("%v", err)
		}
		sec.Value = in.Value
	case store.TypeRefresh:
		if in.Value != "" {
			return store.Secret{}, usage("a renewable secret has no value; it takes a refresh_token")
		}
		if err := CheckSecretValue(in.RefreshToken); err != nil {
			return store.Secret{}, usage("refresh token: %v", strings.TrimPrefix(err.Error(), "secret "))
		}
		if !policy.ValidProfileName(in.Profile) {
			return store.Secret{}, usage("invalid profile name %q", in.Profile)
		}
		if err := policy.CheckMeta(in.Meta); err != nil {
			return store.Secret{}, usage("%v", err)
		}
		if in.Binding.Header != "Authorization" {
			return store.Secret{}, usage("a renewable secret travels in header Authorization, not %q", in.Binding.Header)
		}
		sec.RefreshToken, sec.Profile, sec.Meta = in.RefreshToken, in.Profile, maps.Clone(in.Meta)
	default:
		return store.Secret{}, usage("secret type %q must be %q or %q", in.Type, store.TypeStatic, store.TypeRefresh)
	}
	if err := sec.Binding.Validate(); err != nil {
		return store.Secret{}, usage("%v", err)
	}
	sec.Hosts = slices.Clone(sec.Hosts)
	sec.DenyPaths = slices.Clone(sec.DenyPaths)
	return sec, nil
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

// SecretRemove deletes the secret name, drops it from every client's
// ScopeSecrets, revokes every lease holding a token for it and drops its
// renewer state; the audit reason is "rm revoked=<n>". A secret a scope
// uses is ErrConflict.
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
	}, func() {
		ev.Reason += " " + revoked(s.Tokens.RevokeSecret(name))
		s.forget(name)
	})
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
// its secrets' bindings is ErrUsage. A scope with a live lease is a
// revision in use: replacing it with different content is a "leased"
// conflict (refuseLeased), and the same content is no change. Replacing
// a scope without live leases revokes the leases left of it (expired
// ones), Self leases included; the audit reason of a replace is
// "revoked=<n>". Setting a scope its writer retired puts it in force
// again. A name under a client's scope prefix is managed by that
// client through ApplySnapshot: the owner changes it only with
// ScopePutBreakGlass, and a "managed" deny is returned here.
func (s *Service) ScopePut(p Principal, name string, sc policy.Scope) error {
	return s.scopePut(p, name, sc, false)
}

// ScopePutBreakGlass is ScopePut that may change a scope under a client's
// scope prefix, as long as the scope has no live lease: a revision in use
// cannot change (a "leased" conflict). The change raises the generation,
// so the managing client's plans made before it are refused. The audit
// reason starts with "break-glass".
func (s *Service) ScopePutBreakGlass(p Principal, name string, sc policy.Scope) error {
	return s.scopePut(p, name, sc, true)
}

func (s *Service) scopePut(p Principal, name string, sc policy.Scope, breakGlass bool) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	// No mint lands between the lease check and the published change.
	defer s.Tokens.Freeze()()
	ev := audit.Event{Event: "scope", Actor: p.Name, Scope: name}
	var existed, changed, managed bool
	_, err := s.change(&ev, func(d *store.Data) error {
		checked, err := checkScope(d, name, sc)
		if err != nil {
			return err
		}
		var old policy.Scope
		old, existed = d.Scopes[name]
		changed = existed && !reflect.DeepEqual(old, checked)
		if managed, err = checkManaged(d, name, breakGlass); err != nil {
			return err
		}
		if changed {
			if err := s.refuseLeased(d, name); err != nil {
				return err
			}
		}
		d.Scopes[name] = checked
		delete(d.Retired, name)
		return nil
	}, func() {
		n := 0
		if changed {
			n = s.Tokens.RevokeScope(name)
		}
		if existed {
			ev.Reason = revoked(n)
		}
		if managed {
			ev.Reason = strings.TrimSpace("break-glass " + ev.Reason)
		}
	})
	return err
}

// checkManaged refuses an owner change to the scope name when a client's
// scope prefix holds it and breakGlass is false (a "managed" deny). It
// reports whether the scope is managed.
func checkManaged(d *store.Data, name string, breakGlass bool) (bool, error) {
	by := managedBy(d, name)
	if by == "" {
		return false, nil
	}
	if !breakGlass {
		return true, deny("managed", "scope %q is under the scope prefix of client %q; changing it needs break-glass", name, by)
	}
	return true, nil
}

// refuseLeased returns a "leased" conflict when the scope name holds a
// live lease: a revision in use is neither changed nor removed, by the
// owner or with break-glass. Call it inside a change, holding
// token.Registry.Freeze.
func (s *Service) refuseLeased(d *store.Data, name string) error {
	if !s.leasedScopes(d)[name] {
		return nil
	}
	return denyConflict("leased", "scope %q has live leases; it cannot change or be removed until they end "+
		"(or the scope is taken from the clients that mint it); publish the change under a new name", name)
}

// ScopeRemove deletes the scope name, drops it from every client's Mint
// and DefaultScope and revokes the leases left of it (expired ones), Self
// leases included; the audit reason is "revoked=<n>". A scope with a live
// lease is a "leased" conflict, as for ScopePut. A name under a client's
// scope prefix needs ScopeRemoveBreakGlass, as for ScopePut.
func (s *Service) ScopeRemove(p Principal, name string) error {
	return s.scopeRemove(p, name, false)
}

// ScopeRemoveBreakGlass is ScopeRemove that may remove a scope under a
// client's scope prefix when it has no live lease (see
// ScopePutBreakGlass).
func (s *Service) ScopeRemoveBreakGlass(p Principal, name string) error {
	return s.scopeRemove(p, name, true)
}

func (s *Service) scopeRemove(p Principal, name string, breakGlass bool) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	defer s.Tokens.Freeze()()
	ev := audit.Event{Event: "scope", Actor: p.Name, Scope: name}
	var managed bool
	_, err := s.change(&ev, func(d *store.Data) error {
		if _, ok := d.Scopes[name]; !ok {
			return notFound("scope %q", name)
		}
		var err error
		if managed, err = checkManaged(d, name, breakGlass); err != nil {
			return err
		}
		if err := s.refuseLeased(d, name); err != nil {
			return err
		}
		removeScopes(d, func(n string) bool { return n == name })
		return nil
	}, func() {
		ev.Reason = revoked(s.Tokens.RevokeScope(name))
		if managed {
			ev.Reason = "break-glass " + ev.Reason
		}
	})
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
		if d.Writers == nil {
			d.Writers = map[string]store.Writer{}
		}
		d.Writers[name] = store.Writer{Epoch: 1}
		return nil
	}, func() { s.dropPending(fingerprint) })
	return err
}

// ClientSet replaces what the owner decides about the client name (see
// client.Spec), checked as in ClientApprove. Its connections are closed
// so the new rules apply to them; losing proxy drops it as presenter of
// every lease, losing mint revokes its own leases, and each scope that
// leaves its Mint revokes its leases of that scope; the count goes in the
// audit reason as "revoked=<n>". A minter dropped from Accept keeps its
// leases: the proxy checks Accept on every request.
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
		n := 0
		if old.Has(client.Mint) && !c.Has(client.Mint) {
			n += s.Tokens.RevokeOwner(name)
		}
		for _, sc := range old.Mint {
			if !slices.Contains(c.Mint, sc) {
				n += s.Tokens.RevokeOwnerScope(name, sc)
			}
		}
		ev.Reason = revoked(n)
		s.closeClient(name)
	})
	return err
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
// connections. Its leases stay. It is also the break-glass of a writer:
// in the same change its writer epoch rises and a reauthorization mark
// left by a restore or an upgrade is cleared, so plans of the old key or
// epoch are fenced (see Precondition), those made before the restore with
// the same key included (store.Writer.Rekeyed). The audit reason is
// "break-glass epoch=<n>".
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
		if d.Writers == nil {
			d.Writers = map[string]store.Writer{}
		}
		w := d.Writers[name].Rekeyed(s.now())
		d.Writers[name] = w
		ev.Reason = fmt.Sprintf("break-glass epoch=%d", w.Epoch)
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

// AddDomain adds domain to the CA's permitted names, saves the reissued
// certificate, and writes a "ca" audit event with the diff.
func (s *Service) AddDomain(p Principal, domain string) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	ev := audit.Event{Event: "ca", Actor: p.Name}
	if !policy.ValidHost(domain) {
		return s.refused(ev, &deniedError{
			reason: "invalid-domain",
			err:    usage("CA domain must be a lowercase DNS name with a dot"),
		})
	}
	ev.Host = domain
	var afterSaveErr error
	err := s.CA.AddDomain(domain, func(certPEM []byte) error {
		current, _ := pem.Decode(s.CA.CertPEM())
		// change calls done when the store was saved, even if the directory
		// sync, the backup or the audit write fails.
		saved := false
		_, err := s.change(&ev, func(d *store.Data) error {
			if d.CA == nil {
				return conflict("store has no CA")
			}
			stored, _ := pem.Decode([]byte(d.CA.CertPEM))
			if current == nil || stored == nil || stored.Type != current.Type || !bytes.Equal(stored.Bytes, current.Bytes) {
				// Another credenza process replaced the CA on disk. Restart
				// serve to load it.
				return conflict("stored CA changed; restart serve")
			}
			d.CA.CertPEM = string(certPEM)
			return nil
		}, func() { saved = true })
		if !saved {
			return err
		}
		// Any other error follows a successful store save. Let the live CA
		// publish that certificate before returning it.
		afterSaveErr = err
		return nil
	})
	if errors.Is(err, ca.ErrNoNameConstraints) {
		return s.refused(ev, &deniedError{
			reason: "unconstrained",
			err:    conflict("%w", err),
		})
	}
	if err != nil {
		return err
	}
	return afterSaveErr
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
