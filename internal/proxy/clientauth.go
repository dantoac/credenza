// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"net/netip"
	"strings"

	"github.com/dantoac/credenza/internal/client"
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
// naming a current client that holds the proxy permission, with its proxy
// secret (compared in constant time), from an address its From allows. It
// returns the client's name and record.
func (h *Handler) authenticate(r *http.Request) (string, client.Client, bool) {
	vals := r.Header.Values("Proxy-Authorization")
	if len(vals) != 1 {
		return "", client.Client{}, false
	}
	name, secret, ok := parseProxyAuth(vals[0])
	if !ok {
		return "", client.Client{}, false
	}
	c, ok := h.cfg.Client(name)
	if !ok || !c.Has(client.Proxy) || c.ProxySecret == "" {
		return "", client.Client{}, false
	}
	if subtle.ConstantTimeCompare([]byte(secret), []byte(c.ProxySecret)) != 1 {
		return "", client.Client{}, false
	}
	addr, ok := remoteAddr(r.RemoteAddr)
	if !ok || !c.AllowsAddr(addr) {
		return "", client.Client{}, false
	}
	return name, c, true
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
