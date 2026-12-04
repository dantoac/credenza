// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"maps"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// Defaults for zero Config limits.
const (
	defaultMaxUnauth      = 64
	defaultMaxUnauthPerIP = 8
	defaultMaxPerClient   = 8
)

// Enrollment is not authenticated: each remote IP may enroll enrollRate
// times per enrollPer, in bursts of up to enrollBurst.
const (
	enrollRate  = 5
	enrollPer   = time.Minute
	enrollBurst = 5
	// maxBuckets bounds the limiter's memory; full buckets are dropped
	// first, then the least recently used.
	maxBuckets = 4096
)

// unauthLifetime is how long a connection may stay unauthenticated: past
// it, the connection is closed when idle and after the response in
// progress, so unsigned keep-alive requests cannot hold a slot. A client
// polling while pending reconnects. A variable for tests.
var unauthLifetime = 10 * time.Second

// MaxConnsPerClient is the most network connections one approved client
// may hold; a request that would mark one more is answered 429 and its
// connection closed.
const MaxConnsPerClient = 16

// limitKey is what the per-IP limits count: the address for IPv4, its
// /64 for IPv6, since one host commonly holds a whole /64.
func limitKey(a netip.Addr) netip.Prefix {
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	p, _ := a.Prefix(64)
	return p
}

// remoteIP returns the IP of a "host:port" remote address, without IPv6
// zone and with an IPv4-mapped address unmapped, as client.AllowsAddr
// and the per-IP limits expect.
func remoteIP(s string) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().WithZone("").Unmap(), true
}

// conns tracks the open network connections. A connection holds an
// unauthenticated slot, in total and for its IP (see limitKey), until a
// request on it is signed by an approved client; it then records that
// client, so closeClient can find it. An unauthenticated connection lives
// at most unauthLifetime.
type conns struct {
	maxUnauth, maxUnauthPerIP int

	mu        sync.Mutex
	unauth    int
	unauthIP  map[netip.Prefix]int
	open      map[*trackedConn]struct{}
	perClient map[string]int // marked connections by client
}

func newConns(maxUnauth, maxUnauthPerIP int) *conns {
	return &conns{
		maxUnauth: maxUnauth, maxUnauthPerIP: maxUnauthPerIP,
		unauthIP: map[netip.Prefix]int{}, open: map[*trackedConn]struct{}{},
		perClient: map[string]int{},
	}
}

// add registers c with an unauthenticated slot, or reports false when
// the limits are reached. Past unauthLifetime, c is closed if it is
// still unauthenticated and not serving a request.
func (t *conns) add(c *trackedConn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := limitKey(c.addr)
	if t.unauth >= t.maxUnauth || t.unauthIP[key] >= t.maxUnauthPerIP {
		return false
	}
	t.unauth++
	t.unauthIP[key]++
	c.unauth = true
	c.expires = time.Now().Add(unauthLifetime)
	t.open[c] = struct{}{}
	time.AfterFunc(unauthLifetime, func() {
		if t.expired(c) && !t.active(c) {
			c.Close()
		}
	})
	return true
}

// expired reports whether c is still unauthenticated past its lifetime.
func (t *conns) expired(c *trackedConn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return c.unauth && !time.Now().Before(c.expires)
}

func (t *conns) active(c *trackedConn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return c.busy
}

// setState follows net/http's connection states: an expired
// unauthenticated connection is closed as soon as it is idle.
func (t *conns) setState(c *trackedConn, st http.ConnState) {
	t.mu.Lock()
	c.busy = st == http.StateActive
	t.mu.Unlock()
	if st == http.StateIdle && t.expired(c) {
		c.Close()
	}
}

// releaseLocked frees the unauthenticated slot of c. t.mu must be held.
func (t *conns) releaseLocked(c *trackedConn) {
	if !c.unauth {
		return
	}
	c.unauth = false
	t.unauth--
	key := limitKey(c.addr)
	if t.unauthIP[key]--; t.unauthIP[key] <= 0 {
		delete(t.unauthIP, key)
	}
}

// mark records that the last signed request on c came from the approved
// client name, so closeClient finds it, or reports false when name
// already holds MaxConnsPerClient other connections. It does not free
// the unauthenticated slot (see authenticate).
func (t *conns) mark(c *trackedConn, name string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c.client == name {
		return true
	}
	if t.perClient[name] >= MaxConnsPerClient {
		return false
	}
	t.unmarkLocked(c)
	c.client = name
	t.perClient[name]++
	return true
}

// unmarkLocked drops the client mark of c. t.mu must be held.
func (t *conns) unmarkLocked(c *trackedConn) {
	if c.client == "" {
		return
	}
	if t.perClient[c.client]--; t.perClient[c.client] <= 0 {
		delete(t.perClient, c.client)
	}
	c.client = ""
}

// authenticate frees the unauthenticated slot of c, once a request on
// it passed every check.
func (t *conns) authenticate(c *trackedConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.releaseLocked(c)
}

func (t *conns) remove(c *trackedConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.releaseLocked(c)
	t.unmarkLocked(c)
	delete(t.open, c)
}

// closeClient closes every connection whose last signed request came
// from name.
func (t *conns) closeClient(name string) {
	t.mu.Lock()
	var hit []*trackedConn
	for c := range t.open {
		if c.client == name {
			hit = append(hit, c)
		}
	}
	t.mu.Unlock()
	for _, c := range hit {
		c.Close()
	}
}

// limitListener closes a connection at once, before reading a byte, when
// it would pass the unauthenticated limits.
type limitListener struct {
	net.Listener
	conns *conns
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		nc, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		addr, ok := remoteIP(nc.RemoteAddr().String())
		if !ok {
			nc.Close()
			continue
		}
		c := &trackedConn{Conn: nc, addr: addr, conns: l.conns}
		if !l.conns.add(c) {
			nc.Close()
			continue
		}
		return c, nil
	}
}

// trackedConn is a network connection known to conns. The fields after
// once are guarded by conns.mu.
type trackedConn struct {
	net.Conn
	addr  netip.Addr
	conns *conns
	once  sync.Once

	unauth  bool
	expires time.Time // end of the unauthenticated lifetime
	busy    bool      // serving a request
	client  string
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.conns.remove(c) })
	return err
}

// rateLimiter is a token bucket per remote IP (see limitKey).
type rateLimiter struct {
	rate  float64 // tokens per second
	burst float64

	mu      sync.Mutex
	buckets map[netip.Prefix]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// newRateLimiter allows n requests per period from each IP, in bursts of
// up to burst.
func newRateLimiter(n int, per time.Duration, burst int) *rateLimiter {
	return &rateLimiter{
		rate: float64(n) / per.Seconds(), burst: float64(burst),
		buckets: map[netip.Prefix]*bucket{},
	}
}

// allow takes one token from addr's bucket and reports whether there was
// one. A clock that steps back refills nothing. With maxBuckets buckets
// the full ones are dropped and, if none is, the least recently used.
func (l *rateLimiter) allow(addr netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := limitKey(addr)
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= maxBuckets {
			l.dropFull(now)
		}
		if len(l.buckets) >= maxBuckets {
			l.dropOldest()
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	if d := now.Sub(b.last); d > 0 {
		b.tokens = min(l.burst, b.tokens+d.Seconds()*l.rate)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// dropFull forgets the buckets that would be full by now: they hold
// nothing a new bucket would not. l.mu must be held.
func (l *rateLimiter) dropFull(now time.Time) {
	maps.DeleteFunc(l.buckets, func(_ netip.Prefix, b *bucket) bool {
		return b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst
	})
}

// dropOldest forgets the least recently used bucket. l.mu must be held.
func (l *rateLimiter) dropOldest() {
	var oldest netip.Prefix
	var at time.Time
	for k, b := range l.buckets {
		if !oldest.IsValid() || b.last.Before(at) {
			oldest, at = k, b.last
		}
	}
	delete(l.buckets, oldest)
}

// clientSlots bounds the simultaneous requests of each client.
type clientSlots struct {
	max int

	mu   sync.Mutex
	busy map[string]int
}

func newClientSlots(n int) *clientSlots {
	return &clientSlots{max: n, busy: map[string]int{}}
}

func (s *clientSlots) acquire(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[name] >= s.max {
		return false
	}
	s.busy[name]++
	return true
}

func (s *clientSlots) release(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[name]--; s.busy[name] <= 0 {
		delete(s.busy, name)
	}
}
