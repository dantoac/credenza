// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"maps"
	"net"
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
	// first.
	maxBuckets = 4096
)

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
// unauthenticated slot, in total and for its IP, until a request on it
// is signed by an approved client; it then records that client, so
// closeClient can find it.
type conns struct {
	maxUnauth, maxUnauthPerIP int

	mu       sync.Mutex
	unauth   int
	unauthIP map[netip.Addr]int
	open     map[*trackedConn]struct{}
}

func newConns(maxUnauth, maxUnauthPerIP int) *conns {
	return &conns{
		maxUnauth: maxUnauth, maxUnauthPerIP: maxUnauthPerIP,
		unauthIP: map[netip.Addr]int{}, open: map[*trackedConn]struct{}{},
	}
}

// add registers c with an unauthenticated slot, or reports false when
// the limits are reached.
func (t *conns) add(c *trackedConn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.unauth >= t.maxUnauth || t.unauthIP[c.addr] >= t.maxUnauthPerIP {
		return false
	}
	t.unauth++
	t.unauthIP[c.addr]++
	c.unauth = true
	t.open[c] = struct{}{}
	return true
}

// releaseLocked frees the unauthenticated slot of c. t.mu must be held.
func (t *conns) releaseLocked(c *trackedConn) {
	if !c.unauth {
		return
	}
	c.unauth = false
	t.unauth--
	if t.unauthIP[c.addr]--; t.unauthIP[c.addr] <= 0 {
		delete(t.unauthIP, c.addr)
	}
}

// signedBy records that the last signed request on c came from the
// approved client name, freeing its unauthenticated slot.
func (t *conns) signedBy(c *trackedConn, name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.releaseLocked(c)
	c.client = name
}

func (t *conns) remove(c *trackedConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.releaseLocked(c)
	delete(t.open, c)
}

// closeClient closes every connection whose last signed request came
// from name.
func (t *conns) closeClient(name string) {
	t.mu.Lock()
	var hit []*trackedConn
	for c := range maps.Keys(t.open) {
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

// trackedConn is a network connection known to conns. unauth and client
// are guarded by conns.mu.
type trackedConn struct {
	net.Conn
	addr  netip.Addr
	conns *conns
	once  sync.Once

	unauth bool
	client string
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.conns.remove(c) })
	return err
}

// rateLimiter is a token bucket per remote IP.
type rateLimiter struct {
	rate  float64 // tokens per second
	burst float64

	mu      sync.Mutex
	buckets map[netip.Addr]*bucket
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
		buckets: map[netip.Addr]*bucket{},
	}
}

// allow takes one token from addr's bucket and reports whether there was
// one. A clock that steps back refills nothing.
func (l *rateLimiter) allow(addr netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[addr]
	if !ok {
		if len(l.buckets) >= maxBuckets {
			l.dropFull(now)
			if len(l.buckets) >= maxBuckets {
				return false
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[addr] = b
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
	maps.DeleteFunc(l.buckets, func(_ netip.Addr, b *bucket) bool {
		return b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst
	})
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
