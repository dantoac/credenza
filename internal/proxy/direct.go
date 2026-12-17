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
	"sync"
	"time"

	"github.com/dantoac/credenza/v4/internal/audit"
)

const (
	reasonDirectAddr = "direct-addr"
	reasonDirectDial = "direct-dial"
	reasonDirectDNS  = "direct-dns"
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

// serveDirect opens a direct tunnel for ev.Host on conn, the hijacked
// connection (TLS over lc), whose reader br may hold bytes already read.
func (h *Handler) serveDirect(parent context.Context, lc *limitConn, conn net.Conn, br *bufio.Reader, ev audit.Event) {
	ctx, cancel := lc.directContext(parent)
	defer cancel()
	if ctx.Err() != nil {
		return
	}
	addrs, err := h.cfg.Resolver(ctx, ev.Host)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		h.cfg.ErrorLog.Printf("credenza: proxy: direct DNS lookup failed for %s", ev.Host)
		h.audit(ev, reasonDirectDNS)
		writeDeny(conn, http.StatusBadGateway, reasonDirectDNS)
		return
	}
	upstream, target := h.dialPublicAddrs(ctx, addrs)
	if upstream != nil {
		defer upstream.Close()
	}
	if ctx.Err() != nil {
		return
	}
	if !target.IsValid() {
		h.audit(ev, reasonDirectAddr)
		writeDeny(conn, http.StatusForbidden, reasonDirectAddr)
		return
	}
	if upstream == nil {
		h.audit(ev, reasonDirectDial)
		writeDeny(conn, http.StatusBadGateway, reasonDirectDial)
		return
	}
	ev.Event = "direct"
	ev.Decision = "allow"
	ev.Reason = "target=" + target.String()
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
	// The client's end is closed under its TLS layer: a TLS close first
	// writes an alert, which waits on a peer that does not read.
	stop := context.AfterFunc(ctx, func() {
		upstream.Close()
		lc.Close()
	})
	defer stop()
	idle := newDirectIdle(h.directIdleTimeout, cancel)
	defer idle.stop()
	client := directPeer{conn: conn, reader: &prereadConn{Conn: conn, r: br}, idle: idle}
	server := directPeer{conn: upstream, reader: upstream, idle: idle}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyDirect(server, client, cancel)
	}()
	copyDirect(client, server, cancel)
	<-done
}

// dialPublicAddrs tries vetted numeric targets in resolver order. When
// every dial fails, it returns the last attempted target and a nil conn.
func (h *Handler) dialPublicAddrs(ctx context.Context, addrs []netip.Addr) (net.Conn, netip.AddrPort) {
	var target netip.AddrPort
	for _, addr := range addrs {
		if ctx.Err() != nil {
			break
		}
		if !publicAddr(addr) {
			continue
		}
		// A numeric target keeps the dial from looking up the name again.
		target = netip.AddrPortFrom(addr.Unmap().WithZone(""), 443)
		conn, err := h.cfg.DialDirect(ctx, target)
		if err == nil {
			return conn, target
		}
	}
	return nil, target
}

func copyDirect(dst, src directPeer, cancel context.CancelFunc) {
	if _, err := io.Copy(dst, src); err == nil {
		if half, ok := dst.conn.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
			return
		}
	}
	cancel()
}

type directPeer struct {
	conn   net.Conn
	reader io.Reader
	idle   *directIdle
}

func (p directPeer) Read(b []byte) (int, error) {
	n, err := p.reader.Read(b)
	if n > 0 {
		p.idle.refresh()
	}
	return n, err
}

func (p directPeer) Write(b []byte) (int, error) {
	n, err := p.conn.Write(b)
	if n > 0 {
		p.idle.refresh()
	}
	return n, err
}

// directIdle shares one inactivity deadline across both directions.
// Each transfer moves the deadline. Only the timer callback rearms it.
type directIdle struct {
	mu       sync.Mutex
	timeout  time.Duration
	deadline time.Time
	timer    *time.Timer
}

func newDirectIdle(timeout time.Duration, cancel context.CancelFunc) *directIdle {
	idle := &directIdle{timeout: timeout, deadline: time.Now().Add(timeout)}
	idle.mu.Lock()
	defer idle.mu.Unlock()
	idle.timer = time.AfterFunc(timeout, func() {
		idle.mu.Lock()
		defer idle.mu.Unlock()
		if idle.timer == nil {
			return
		}
		if remaining := time.Until(idle.deadline); remaining > 0 {
			idle.timer.Reset(remaining)
			return
		}
		cancel()
	})
	return idle
}

func (idle *directIdle) refresh() {
	idle.mu.Lock()
	defer idle.mu.Unlock()
	idle.deadline = time.Now().Add(idle.timeout)
}

func (idle *directIdle) stop() {
	idle.mu.Lock()
	defer idle.mu.Unlock()
	idle.timer.Stop()
	idle.timer = nil
}
