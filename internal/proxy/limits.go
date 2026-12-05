// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	defaultMaxConns       = 256
	defaultMaxUnauth      = 64
	defaultMaxUnauthPerIP = 8
	defaultClientConns    = 32
	defaultUnauthLifetime = 30 * time.Second
	// Audited denies per client (by name once authenticated, by IP
	// before): a sustained rate and a burst. At 1/s a looping client adds
	// at most about 60 MB a day of deny lines (up to about 700 bytes
	// each), not gigabytes.
	denyRate         = 1 // per second
	defaultDenyBurst = 200
	// maxDenyBuckets bounds the limiter's memory; full buckets are dropped
	// first.
	maxDenyBuckets = 4096
	// maxTunnelDenies closes a tunnel after this many denied requests.
	maxTunnelDenies = 20
)

// Listener wraps the proxy's TCP listener: it accepts TLS only, with the
// certificate of Config.Certificate, TLS 1.2 at least, HTTP/1.1 and no
// session tickets. The server runs the handshake; a CONNECT sent in clear
// text never reaches the handler. The limits below apply from the TCP
// accept, so a connection whose handshake is slow or fails counts against
// the unauthenticated limits until it closes.
func (h *Handler) Listener(ln net.Listener) net.Listener {
	return tls.NewListener(h.limits(ln), h.tlsConfig())
}

// tlsConfig is the proxy listener's TLS configuration.
func (h *Handler) tlsConfig() *tls.Config {
	return &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h.cfg.Certificate == nil {
				return nil, errors.New("the proxy listener has no certificate")
			}
			cert, err := h.cfg.Certificate(hello)
			if err != nil {
				h.cfg.ErrorLog.Printf("credenza: proxy: listener certificate: %v", err)
			}
			return cert, err
		},
		MinVersion:             tls.VersionTLS12,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
	}
}

// limits wraps ln with the connection limits. Accept closes a connection at
// once, before reading a byte, when it would pass MaxConns in total,
// MaxUnauth unauthenticated or MaxUnauthPerIP unauthenticated from one
// address, or one IPv6 /64 (counted as conn-limit). A new connection is unauthenticated
// until a CONNECT on it passes Proxy-Authorization; then it moves to its
// client's quota. One still unauthenticated after the unauthenticated
// lifetime is closed. A hijacked tunnel holds its slot until it closes.
func (h *Handler) limits(ln net.Listener) net.Listener {
	return &limitListener{Listener: ln, h: h}
}

type limitListener struct {
	net.Listener
	h *Handler
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		addr, ok := remoteAddr(c.RemoteAddr().String())
		if !ok || !l.h.conns.acquire(addr, l.h.cfg) {
			l.h.count(reasonConnLimit)
			c.Close()
			continue
		}
		return l.h.conns.track(c, addr), nil
	}
}

// connTable counts the open connections of every listener of a Handler.
// Its mutex also guards the client, closed, expired and timer fields of
// every limitConn.
type connTable struct {
	mu          sync.Mutex
	lifetime    time.Duration // unauthenticated lifetime
	total       int
	unauth      int
	unauthPerIP map[netip.Prefix]int
	byClient    map[string]map[*limitConn]struct{}
}

func newConnTable() *connTable {
	return &connTable{
		lifetime:    defaultUnauthLifetime,
		unauthPerIP: map[netip.Prefix]int{}, byClient: map[string]map[*limitConn]struct{}{},
	}
}

// setLifetime changes the unauthenticated lifetime of connections
// accepted from now on.
func (t *connTable) setLifetime(d time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lifetime = d
}

// track wraps a connection that acquire admitted and arms its
// unauthenticated lifetime. The timer is assigned under t.mu, which its
// callback takes first, so the callback never sees the field unset.
func (t *connTable) track(c net.Conn, addr netip.Addr) *limitConn {
	lc := &limitConn{Conn: c, table: t, addr: addr}
	t.mu.Lock()
	defer t.mu.Unlock()
	lc.timer = time.AfterFunc(t.lifetime, lc.expireUnauth)
	return lc
}

// promoteResult is the outcome of promote.
type promoteResult int

const (
	promoted  promoteResult = iota
	quotaFull               // the client's quota is full
	connGone                // closed, expired or already promoted
)

func (r promoteResult) String() string {
	switch r {
	case promoted:
		return "promoted"
	case quotaFull:
		return "quotaFull"
	}
	return "connGone"
}

// expire marks c expired when it is still unauthenticated, so promote
// refuses it, and reports whether the caller must close it.
func (t *connTable) expire(c *limitConn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c.client != "" || c.closed {
		return false
	}
	c.expired = true
	return true
}

// acquire takes a total and an unauthenticated slot for a new connection
// from addr; the per-address count is per unauthKey.
func (t *connTable) acquire(addr netip.Addr, cfg Config) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := unauthKey(addr)
	if t.total >= cfg.MaxConns || t.unauth >= cfg.MaxUnauth || t.unauthPerIP[key] >= cfg.MaxUnauthPerIP {
		return false
	}
	t.total++
	t.unauth++
	t.unauthPerIP[key]++
	return true
}

// promote moves c from the unauthenticated quota to the quota of client
// name, which holds at most limit connections. It fails, leaving c where
// it was, when c is closed, expired or already promoted (connGone) or
// that quota is full (quotaFull).
func (t *connTable) promote(c *limitConn, name string, limit int) promoteResult {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c.closed || c.expired || c.client != "" {
		return connGone
	}
	if len(t.byClient[name]) >= limit {
		return quotaFull
	}
	t.dropUnauth(c.addr)
	c.client = name
	if t.byClient[name] == nil {
		t.byClient[name] = map[*limitConn]struct{}{}
	}
	t.byClient[name][c] = struct{}{}
	c.timer.Stop()
	return promoted
}

// release frees the slots of a closed connection.
func (t *connTable) release(c *limitConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c.closed = true
	c.timer.Stop()
	if c.directCancel != nil {
		c.directCancel()
	}
	t.total--
	if c.client == "" {
		t.dropUnauth(c.addr)
		return
	}
	delete(t.byClient[c.client], c)
	if len(t.byClient[c.client]) == 0 {
		delete(t.byClient, c.client)
	}
}

// dropUnauth frees one unauthenticated slot of addr. t.mu must be held.
func (t *connTable) dropUnauth(addr netip.Addr) {
	key := unauthKey(addr)
	t.unauth--
	if t.unauthPerIP[key]--; t.unauthPerIP[key] <= 0 {
		delete(t.unauthPerIP, key)
	}
}

// unauthKey is what MaxUnauthPerIP counts: the address for IPv4, its /64
// for IPv6, since one host commonly holds a whole /64.
func unauthKey(a netip.Addr) netip.Prefix {
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	p, _ := a.Prefix(64)
	return p
}

// closeClient closes every open connection of client name.
func (t *connTable) closeClient(name string) {
	t.mu.Lock()
	conns := make([]*limitConn, 0, len(t.byClient[name]))
	for c := range t.byClient[name] {
		conns = append(conns, c)
	}
	t.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

// CloseClient closes every open connection of client name at once, its
// tunnels and the requests streaming through them included. It satisfies
// service.ConnCloser.
func (h *Handler) CloseClient(name string) {
	h.conns.closeClient(name)
}

// limitConn frees its slots on the first Close. client is set when a
// CONNECT on it authenticates, expired when its unauthenticated lifetime
// ends first, closed when it is released. Those fields, timer and
// directCancel are guarded by table.mu.
type limitConn struct {
	net.Conn
	table   *connTable
	addr    netip.Addr
	once    sync.Once
	timer   *time.Timer
	client  string
	expired bool
	closed  bool

	directCancel context.CancelFunc
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.table.release(c) })
	return err
}

// expireUnauth closes c when it is still unauthenticated. It is marked
// expired first, so a promote racing with the close fails.
func (c *limitConn) expireUnauth() {
	if c.table.expire(c) {
		c.Close()
	}
}

// CloseWrite keeps the half-close net/http uses before closing a
// connection it answered with Connection: close.
func (c *limitConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type connKey struct{}

// connContext stores the *limitConn of a connection, under its TLS layer,
// in its context, so the handler can move it to its client's quota.
func connContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if lc, ok := c.(*limitConn); ok {
		return context.WithValue(ctx, connKey{}, lc)
	}
	return ctx
}

func connOf(ctx context.Context) *limitConn {
	lc, _ := ctx.Value(connKey{}).(*limitConn)
	return lc
}

// denyLimiter is a token bucket per client for audited denies.
type denyLimiter struct {
	rate    float64 // tokens per second
	burst   float64
	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens  float64
	last    time.Time
	limited bool // refused since the bucket was last full
}

func newDenyLimiter(rate, burst int) *denyLimiter {
	return &denyLimiter{rate: float64(rate), burst: float64(burst), buckets: map[string]*bucket{}}
}

// allow takes one token from client's bucket and reports whether there
// was one. first reports the first refusal since the bucket was last
// full, which starts an episode of refusals. A clock that steps back
// refills nothing.
func (l *denyLimiter) allow(client string, now time.Time) (ok, first bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, found := l.buckets[client]
	if !found {
		if len(l.buckets) >= maxDenyBuckets {
			l.dropFull(now)
			// Still full: many addresses denied within one refill
			// interval. Count rather than grow.
			if len(l.buckets) >= maxDenyBuckets {
				return false, false
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[client] = b
	}
	if d := now.Sub(b.last); d > 0 {
		b.tokens = min(l.burst, b.tokens+d.Seconds()*l.rate)
		b.last = now
	}
	if b.tokens >= l.burst {
		b.limited = false
	}
	if b.tokens < 1 {
		first = !b.limited
		b.limited = true
		return false, first
	}
	b.tokens--
	return true, false
}

// dropFull forgets the buckets that have refilled to the burst: a new
// bucket starts full, so forgetting them changes nothing. l.mu must be
// held.
func (l *denyLimiter) dropFull(now time.Time) {
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.buckets, k)
		}
	}
}
