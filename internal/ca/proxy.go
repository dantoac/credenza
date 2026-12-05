// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// ProxyName is the common name of the proxy CA.
const ProxyName = "credenza proxy CA"

// proxyName is a lowercase DNS name: labels of letters, digits and
// hyphens, no hyphen at either end of a label, no trailing dot.
var proxyName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// ValidProxyName reports why name cannot be a name of the proxy listener:
// it must be a lowercase DNS name of at most 253 bytes whose last label is
// not all digits; an IP address never is one. A dot is not required, so
// localhost and a bare host name are valid.
func ValidProxyName(name string) error {
	if _, err := netip.ParseAddr(strings.Trim(name, "[]")); err == nil {
		return errors.New("proxy name is an IP address; the proxy needs a DNS name")
	}
	if len(name) > 253 || !proxyName.MatchString(name) {
		return errors.New("proxy name is not a lowercase DNS name")
	}
	last := name[strings.LastIndexByte(name, '.')+1:]
	if strings.Trim(last, "0123456789") == "" {
		return errors.New("proxy name ends in an all-digit label")
	}
	return nil
}

// NewProxy creates the proxy CA: New with the common name ProxyName and
// names as its permitted DNS domains, so every IPv4 and IPv6 address is
// excluded and the constraint is critical. The credenza CA cannot sign
// the proxy's certificate: its constraint lists the intercepted domains.
// The proxy leaf has DNS names only: a client verifying with BoringSSL
// refuses a leaf with an IP address under a CA that constrains IPs.
func NewProxy(names []string, now time.Time) (certPEM, keyPEM []byte, err error) {
	if len(names) == 0 {
		return nil, nil, errors.New("proxy CA needs at least one name")
	}
	for _, n := range names {
		if err := ValidProxyName(n); err != nil {
			return nil, nil, fmt.Errorf("%w: %q", err, n)
		}
	}
	return New(ProxyName, names, now)
}

// ServerLeaf returns a cached leaf whose SANs are names, all DNS, issued
// as Leaf issues one and renewed under the same rule. The proxy listener
// presents it.
func (c *CA) ServerLeaf(names []string) (*tls.Certificate, error) {
	if len(names) == 0 {
		return nil, errors.New("server leaf has no names")
	}
	for _, n := range names {
		if n == "" {
			return nil, errors.New("server leaf name is empty")
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// A host name holds no NUL, so this key never names a host leaf.
	return c.cached("\x00server\x00"+strings.Join(names, "\x00"), names)
}
