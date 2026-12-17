// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"net/netip"
	"strings"

	"github.com/dantoac/credenza/v4/internal/client"
)

// parseProxyAuth reads a Proxy-Authorization value of the form
// "Basic base64(name:secret)": the scheme is case-insensitive and followed
// by exactly one space, name is a legal client name and secret is
// non-empty, printable and may hold a colon. Any other scheme returns false.
func parseProxyAuth(v string) (name, secret string, ok bool) {
	scheme, rest, found := strings.Cut(v, " ")
	// Checked before decoding: base64 decoding skips CR and LF.
	if !found || !strings.EqualFold(scheme, "Basic") || !printable(rest) {
		return "", "", false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(rest)
	if err != nil {
		return "", "", false
	}
	name, secret, found = strings.Cut(string(raw), ":")
	if !found || !client.ValidName(name) || !printable(secret) {
		return "", "", false
	}
	return name, secret, true
}

// authenticate checks the Proxy-Authorization of a CONNECT: one header,
// naming a client whose current record passes checkClient. It returns the
// client's name, the secret presented and the record.
func (h *Handler) authenticate(r *http.Request) (string, string, client.Client, bool) {
	vals := r.Header.Values("Proxy-Authorization")
	if len(vals) != 1 {
		return "", "", client.Client{}, false
	}
	name, secret, ok := parseProxyAuth(vals[0])
	if !ok {
		return "", "", client.Client{}, false
	}
	addr, ok := remoteAddr(r.RemoteAddr)
	if !ok {
		return "", "", client.Client{}, false
	}
	c, ok := h.checkClient(name, secret, addr)
	if !ok {
		return "", "", client.Client{}, false
	}
	return name, secret, c, true
}

// dummyProxySecret has the length of a real proxy secret (43 base64url
// characters); checkClient compares against it when there is no record.
const dummyProxySecret = "EXAMPLE-NOT-A-SECRET-0-padding-to-43-chars-"

// checkClient reads the current record of name and reports whether it
// holds the proxy permission, has secret as its proxy secret (compared in
// constant time) and allows addr. It runs at CONNECT, again once the
// connection holds its client slot, and on every request in a tunnel, so
// removing a client, its proxy permission, rotating its secret or
// narrowing From applies from the next request.
func (h *Handler) checkClient(name, secret string, addr netip.Addr) (client.Client, bool) {
	c, ok := h.cfg.Client(name)
	if !ok || !c.Has(client.Proxy) || c.ProxySecret == "" {
		// Compare anyway, so the time taken does not tell whether name
		// exists and holds the proxy permission.
		subtle.ConstantTimeCompare([]byte(secret), []byte(dummyProxySecret))
		return client.Client{}, false
	}
	if subtle.ConstantTimeCompare([]byte(secret), []byte(c.ProxySecret)) != 1 {
		return client.Client{}, false
	}
	if !c.AllowsAddr(addr) {
		return client.Client{}, false
	}
	return c, true
}

// remoteAddr returns the IP of a remote "host:port" address without IPv4
// mapping or zone: a zoned address is never inside a prefix.
func remoteAddr(s string) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap().WithZone(""), true
}
