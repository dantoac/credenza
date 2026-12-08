// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/dantoac/credenza/internal/audit"
	"github.com/dantoac/credenza/internal/client"
	"github.com/dantoac/credenza/internal/store"
)

// HostSpec is one proxy-only client a client with the hosts permission
// wants: its name and the networks it may connect from (empty: any).
type HostSpec struct {
	Name string
	From []netip.Prefix
}

// SetHosts makes desired the whole set of proxy-only clients p created
// under its HostPrefix. A new name becomes a client with only the proxy
// permission, Accept [p], CreatedBy p and a new proxy secret; an existing
// one created by p gets the new From and keeps its secret; the clients p
// created under the prefix and left out are removed as ClientRemove does.
// A name held by a client p did not create is ErrConflict; clients under
// the prefix that p did not create are left alone. p needs the hosts
// permission and a prefix; refusals are "client" denies with reason
// "perm" or "prefix". It returns the proxy secrets of the clients created
// in this call, by name; they are not shown again. When the change was
// saved but its backup or audit write failed, the error comes with the
// created secrets, which are in force.
func (s *Service) SetHosts(p Principal, desired []HostSpec) (map[string]string, error) {
	ev := audit.Event{Event: "client", Actor: p.Name}
	var created map[string]string
	var removed, moved []string
	saved := false
	_, err := s.change(&ev, func(d *store.Data) error {
		created, removed, moved = map[string]string{}, nil, nil
		c, err := caller(d, p, client.Hosts)
		if err != nil {
			return err
		}
		prefix := c.HostPrefix
		if prefix == "" {
			return deny("prefix", "client %q has no host prefix", p.Name)
		}
		seen := make(map[string]bool, len(desired))
		for _, h := range desired {
			if !client.ValidName(h.Name) {
				return usage("invalid client name %q", h.Name)
			}
			if seen[h.Name] {
				return usage("client %q repeated", h.Name)
			}
			seen[h.Name] = true
			if !strings.HasPrefix(h.Name, prefix) {
				return deny("prefix", "client %q is outside the prefix %q", h.Name, prefix)
			}
			from, err := checkFrom(h.From)
			if err != nil {
				return err
			}
			if old, ok := d.Clients[h.Name]; ok {
				if old.CreatedBy != p.Name {
					return conflict("client %q exists and was not created by %q", h.Name, p.Name)
				}
				if !slices.Equal(old.From, from) {
					old.From = from
					d.Clients[h.Name] = old
					moved = append(moved, h.Name)
				}
				continue
			}
			secret, err := client.NewProxySecret()
			if err != nil {
				return err
			}
			d.Clients[h.Name] = client.Client{
				ProxySecret: secret, Perms: []client.Perm{client.Proxy}, From: from,
				Accept: []string{p.Name}, CreatedBy: p.Name,
			}
			created[h.Name] = secret
		}
		for _, name := range slices.Sorted(maps.Keys(d.Clients)) {
			if strings.HasPrefix(name, prefix) && d.Clients[name].CreatedBy == p.Name && !seen[name] {
				removeClient(d, name)
				removed = append(removed, name)
			}
		}
		return nil
	}, func() {
		saved = true
		for _, name := range removed {
			s.dropClient(name)
		}
		// A narrower From applies to the connections open now too.
		for _, name := range moved {
			s.closeClient(name)
		}
	})
	if !saved {
		return nil, err
	}
	return created, err
}

// RekeyHost gives the proxy-only client name, created by p under its
// HostPrefix, a new proxy secret, closes its connections and returns the
// secret. Its leases stay. Refusals are "client" denies with reason
// "perm" or "prefix"; an unknown name is ErrNotFound. When the change
// was saved but its backup or audit write failed, the error comes with
// the new secret, which is in force.
func (s *Service) RekeyHost(p Principal, name string) (string, error) {
	ev := audit.Event{Event: "client", Actor: p.Name, Client: name}
	var secret string
	saved := false
	_, err := s.change(&ev, func(d *store.Data) error {
		c, err := caller(d, p, client.Hosts)
		if err != nil {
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

// checkFrom refuses an invalid network and returns the networks masked.
func checkFrom(from []netip.Prefix) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(from))
	for _, f := range from {
		if !f.IsValid() {
			return nil, usage("invalid network %v", f)
		}
		out = append(out, f.Masked())
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}
