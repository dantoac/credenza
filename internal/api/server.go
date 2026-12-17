// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Package api serves credenza's HTTP API: the signed HTTPS API on the
// network, for enrolled clients, and the owner's admin API on a unix
// socket. Both translate requests onto internal/service, which holds
// every permission rule; this package authenticates, limits and encodes.
package api

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/dantoac/credenza/v4/internal/service"
	"github.com/dantoac/credenza/v4/internal/sign"
)

// Fixed limits of both listeners.
const (
	// maxBody is the largest request body read, signed or not.
	maxBody = 256 << 10
	// nonceCapacity is the size of the shared nonce cache.
	nonceCapacity = 4096
	// pendingNonceCapacity is the size of the nonce cache of pending
	// keys: a full quota for each key that can be pending at once.
	pendingNonceCapacity = service.MaxPending * sign.PerKeyQuota

	headerTimeout  = 10 * time.Second
	readTimeout    = 30 * time.Second
	writeTimeout   = 30 * time.Second
	idleTimeout    = 2 * time.Minute
	maxHeaderBytes = 16 << 10
)

// Config configures a Server. Service and Identity are required. A nil
// Now means time.Now; zero limits mean 64 unauthenticated connections in
// total, 8 per IP, and 8 simultaneous requests per client.
type Config struct {
	Service    *service.Service
	Identity   ed25519.PrivateKey
	ProxyPort  int
	ProxyName  string // DNS name clients reach the proxy by; GET /v1/self publishes it
	ProxyCA    []byte // PEM of the proxy CA; GET /v1/ca answers it after the credenza CA
	UnlockHint string
	Now        func() time.Time
	ErrorLog   *log.Logger

	MaxUnauth, MaxUnauthPerIP, MaxPerClient int
}

// Server serves the network API and the admin API.
type Server struct {
	cfg    Config
	svc    *service.Service
	fp     string // the server's own fingerprint, part of every signature
	nonces *sign.NonceCache
	// pendingNonces holds the nonces of the keys still pending, which
	// anyone can create by enrolling, so they never fill nonces.
	pendingNonces *sign.NonceCache
	conns         *conns
	enroll        *rateLimiter
	slots         *clientSlots

	network *http.Server
	admin   *http.Server
}

// connKey is the context key of the *trackedConn of a network request.
type connKey struct{}

// New returns a server for cfg. Nothing listens until ServeNetwork and
// ServeAdmin.
func New(cfg Config) *Server {
	if cfg.MaxUnauth <= 0 {
		cfg.MaxUnauth = defaultMaxUnauth
	}
	if cfg.MaxUnauthPerIP <= 0 {
		cfg.MaxUnauthPerIP = defaultMaxUnauthPerIP
	}
	if cfg.MaxPerClient <= 0 {
		cfg.MaxPerClient = defaultMaxPerClient
	}
	if cfg.ErrorLog == nil {
		cfg.ErrorLog = log.Default()
	}
	s := &Server{
		cfg:           cfg,
		svc:           cfg.Service,
		fp:            sign.Fingerprint(cfg.Identity.Public().(ed25519.PublicKey)),
		nonces:        sign.NewNonceCache(nonceCapacity),
		pendingNonces: sign.NewNonceCache(pendingNonceCapacity),
		conns:         newConns(cfg.MaxUnauth, cfg.MaxUnauthPerIP),
		enroll:        newRateLimiter(enrollRate, enrollPer, enrollBurst),
		slots:         newClientSlots(cfg.MaxPerClient),
	}
	s.network = s.httpServer(s.networkRoutes())
	s.network.ErrorLog = log.New(handshakeErrorLog{next: cfg.ErrorLog}, "", 0)
	s.network.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if tc, ok := c.(*tls.Conn); ok {
			if t, ok := tc.NetConn().(*trackedConn); ok {
				return context.WithValue(ctx, connKey{}, t)
			}
		}
		return ctx
	}
	s.network.ConnState = func(c net.Conn, st http.ConnState) {
		if tc, ok := c.(*tls.Conn); ok {
			if t, ok := tc.NetConn().(*trackedConn); ok {
				s.conns.setState(t, st)
			}
		}
	}
	s.admin = s.httpServer(s.adminRoutes())
	return s
}

func (s *Server) httpServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: headerTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          s.cfg.ErrorLog,
	}
}

func (s *Server) now() time.Time {
	if s.cfg.Now == nil {
		return time.Now()
	}
	return s.cfg.Now()
}

// ServeNetwork serves the signed API over TLS on ln, with a certificate
// made from the identity key (see Certificate). Connections past the
// unauthenticated limits are closed before the handshake.
func (s *Server) ServeNetwork(ln net.Listener) error {
	cert, err := Certificate(s.cfg.Identity, s.now())
	if err != nil {
		ln.Close()
		return err
	}
	limited := &limitListener{Listener: ln, conns: s.conns}
	return s.network.Serve(tls.NewListener(limited, tlsConfig(cert)))
}

// ServeAdmin serves the owner's admin API on ln, a unix socket whose file
// permissions are the authentication: every request acts as the owner.
func (s *Server) ServeAdmin(ln net.Listener) error {
	return s.admin.Serve(ln)
}

// CloseClient closes the network connections whose last signed request
// came from the client name.
func (s *Server) CloseClient(name string) {
	s.conns.closeClient(name)
}

// Shutdown closes both listeners and idle connections, then waits for the
// requests in progress on both servers until they end or ctx does (see
// http.Server.Shutdown). Close after it ends the connections that are left.
func (s *Server) Shutdown(ctx context.Context) error {
	var wg sync.WaitGroup
	var networkErr, adminErr error
	wg.Go(func() { networkErr = s.network.Shutdown(ctx) })
	wg.Go(func() { adminErr = s.admin.Shutdown(ctx) })
	wg.Wait()
	return errors.Join(networkErr, adminErr)
}

// Close closes both listeners and every connection.
func (s *Server) Close() error {
	return errors.Join(s.network.Close(), s.admin.Close())
}
