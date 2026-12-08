// Package client defines the named-client model: who a client is (its public
// key and, for proxy use, its proxy secret) and what the owner allows it to do.
package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
)

// Perm is a permission the owner grants to a client.
type Perm string

const (
	Mint   Perm = "mint"
	Proxy  Perm = "proxy"
	Scopes Perm = "scopes"
	Hosts  Perm = "hosts"
)

var knownPerms = []Perm{Mint, Proxy, Scopes, Hosts}

const (
	ownerName    = "owner"
	proxySecretN = 32
	maxConnsCap  = 256
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Client is one enrolled client. Key and ProxySecret are fixed at enrollment;
// the remaining fields are set by the owner (see Spec).
type Client struct {
	Key          string         `json:"key"`
	ProxySecret  string         `json:"proxy_secret"`
	Perms        []Perm         `json:"perms"`
	From         []netip.Prefix `json:"from"`
	Mint         []string       `json:"mint"`
	DefaultScope string         `json:"default_scope"`
	Accept       []string       `json:"accept"`
	ScopePrefix  string         `json:"scope_prefix"`
	ScopeSecrets []string       `json:"scope_secrets"`
	HostPrefix   string         `json:"host_prefix"`
	Direct       bool           `json:"direct"`
	MaxConns     int            `json:"max_conns"`
	CreatedBy    string         `json:"created_by"`
}

// Spec holds what the owner decides about a client.
type Spec struct {
	Perms        []Perm
	From         []netip.Prefix
	Mint         []string
	DefaultScope string
	Accept       []string
	ScopePrefix  string
	ScopeSecrets []string
	HostPrefix   string
	Direct       bool
	MaxConns     int
}

// ValidName reports whether s is a legal client name. "owner" is reserved
// for the audit trail.
func ValidName(s string) bool {
	return s != ownerName && nameRE.MatchString(s)
}

// Has reports whether the client holds permission p.
func (c Client) Has(p Perm) bool {
	return slices.Contains(c.Perms, p)
}

// AllowsAddr reports whether a connection from a is allowed. An empty From
// allows every address.
func (c Client) AllowsAddr(a netip.Addr) bool {
	if len(c.From) == 0 {
		return true
	}
	a = a.Unmap()
	for _, p := range c.From {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// PublicKey decodes Key, standard base64 of a 32-byte Ed25519 public key.
func (c Client) PublicKey() (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(c.Key)
	if err != nil {
		return nil, fmt.Errorf("credenza: client key is not base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("credenza: client key is %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// Accepts reports whether tokens aimed at owner may be requested by this
// client, whose own name is self: either itself or one listed in Accept.
func (c Client) Accepts(owner string, self string) bool {
	return owner == self || slices.Contains(c.Accept, owner)
}

// Validate checks the internal consistency of the client record.
func (c Client) Validate() error {
	seen := make(map[Perm]bool, len(c.Perms))
	for _, p := range c.Perms {
		if !slices.Contains(knownPerms, p) {
			return fmt.Errorf("credenza: unknown permission %q", p)
		}
		if seen[p] {
			return fmt.Errorf("credenza: permission %q repeated", p)
		}
		seen[p] = true
	}
	if c.Has(Proxy) && !validProxySecret(c.ProxySecret) {
		return errors.New("credenza: proxy permission needs a 43 character base64url proxy secret")
	}
	for _, p := range []Perm{Mint, Scopes, Hosts} {
		if c.Has(p) && c.Key == "" {
			return fmt.Errorf("credenza: permission %q needs a client key", p)
		}
	}
	if (c.ScopePrefix != "" || len(c.ScopeSecrets) > 0) && !c.Has(Scopes) {
		return errors.New("credenza: scope_prefix and scope_secrets need the scopes permission")
	}
	if c.HostPrefix != "" && !c.Has(Hosts) {
		return errors.New("credenza: host_prefix needs the hosts permission")
	}
	if c.Direct && !c.Has(Proxy) {
		return errors.New("credenza: direct needs the proxy permission")
	}
	if c.MaxConns < 0 || c.MaxConns > maxConnsCap {
		return fmt.Errorf("credenza: max_conns must be between 0 and %d", maxConnsCap)
	}
	return nil
}

// Apply sets the owner-controlled fields from s. Key, ProxySecret and
// CreatedBy are left untouched. Slices are copied.
func (c *Client) Apply(s Spec) {
	c.Perms = slices.Clone(s.Perms)
	c.From = slices.Clone(s.From)
	c.Mint = slices.Clone(s.Mint)
	c.DefaultScope = s.DefaultScope
	c.Accept = slices.Clone(s.Accept)
	c.ScopePrefix = s.ScopePrefix
	c.ScopeSecrets = slices.Clone(s.ScopeSecrets)
	c.HostPrefix = s.HostPrefix
	c.Direct = s.Direct
	c.MaxConns = s.MaxConns
}

// NewProxySecret returns 32 random bytes as unpadded base64url (43 characters).
func NewProxySecret() (string, error) {
	b := make([]byte, proxySecretN)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("credenza: generating proxy secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func validProxySecret(s string) bool {
	if len(s) != base64.RawURLEncoding.EncodedLen(proxySecretN) {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(raw) == proxySecretN
}
