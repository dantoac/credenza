// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/dantoac/credenza/internal/audit"
)

const (
	reasonDirectAddr = "direct-addr"
	reasonDirectDial = "direct-dial"
)

var (
	ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")
	directExcluded    = [...]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("2001::/32"),   // Teredo
		netip.MustParsePrefix("2001:2::/48"), // benchmarking
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3fff::/20"),
	}
)

func resolveDirect(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func dialDirect(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 10 * time.Second}
	return dialer.DialContext(ctx, "tcp", addr.String())
}

// publicAddr reports whether a resolved address can be a direct target.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	// Go's IsGlobalUnicast also accepts IPv6 outside 2000::/3, including
	// NAT64 prefixes. Do not send direct traffic to those addresses.
	if a.Is6() && !ipv6GlobalUnicast.Contains(a) {
		return false
	}
	for _, prefix := range directExcluded {
		if prefix.Contains(a) {
			return false
		}
	}
	return true
}

// directContext ties DNS, dialing and forwarding to the tracked connection.
func (c *limitConn) directContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	c.table.mu.Lock()
	defer c.table.mu.Unlock()
	if c.closed {
		cancel()
	} else {
		c.directCancel = cancel
	}
	return ctx, cancel
}

func (h *Handler) serveDirect(parent context.Context, conn *limitConn, br *bufio.Reader, ev audit.Event, port string) {
	if port != "443" {
		h.audit(ev, reasonHost)
		writeDeny(conn, http.StatusForbidden, reasonHost)
		return
	}
	ctx, cancel := conn.directContext(parent)
	defer cancel()
	if ctx.Err() != nil {
		return
	}
	addrs, err := h.cfg.Resolver(ctx, ev.Host)
	var target netip.Addr
	if err == nil {
		for _, addr := range addrs {
			if publicAddr(addr) {
				target = addr.Unmap().WithZone("")
				break
			}
		}
	}
	if ctx.Err() != nil {
		return
	}
	if !target.IsValid() {
		h.audit(ev, reasonDirectAddr)
		writeDeny(conn, http.StatusForbidden, reasonDirectAddr)
		return
	}
	// Dial the checked IP directly. Resolving the name again would allow
	// DNS to change the target after the address check.
	upstream, err := h.cfg.DialDirect(ctx, netip.AddrPortFrom(target, 443))
	if err != nil {
		if ctx.Err() == nil {
			h.audit(ev, reasonDirectDial)
			writeDeny(conn, http.StatusBadGateway, reasonDirectDial)
		}
		return
	}
	defer upstream.Close()
	if ctx.Err() != nil {
		return
	}
	ev.Event = "direct"
	ev.Decision = "allow"
	if err := h.cfg.Audit.Write(ev); err != nil {
		h.cfg.ErrorLog.Printf("credenza: proxy: audit log write failed, direct tunnel refused: %v", err)
		writeResponse(conn, http.StatusServiceUnavailable, "credenza: audit log unavailable", "", true)
		return
	}
	if conn.SetWriteDeadline(time.Now().Add(outerIdleTimeout)) != nil {
		return
	}
	if _, err := io.WriteString(conn, connectEstablished); err != nil {
		return
	}
	if conn.SetWriteDeadline(time.Time{}) != nil {
		return
	}

	// Closing both ends also releases copies blocked on the upstream.
	stop := context.AfterFunc(ctx, func() {
		upstream.Close()
		conn.Close()
	})
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyDirect(upstream, &prereadConn{Conn: conn, r: br}, cancel)
	}()
	copyDirect(conn, upstream, cancel)
	<-done
}

func copyDirect(dst net.Conn, src io.Reader, cancel context.CancelFunc) {
	if _, err := io.Copy(dst, src); err == nil {
		if half, ok := dst.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
			return
		}
	}
	cancel()
}
