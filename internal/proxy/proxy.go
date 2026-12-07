// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Package proxy is the broker's data plane: an HTTP proxy, reached over
// TLS only with a certificate from the proxy CA, that accepts CONNECT
// from enrolled clients that pass Proxy-Authorization, intercepts
// the TLS tunnel with a leaf certificate from the credenza CA, and forwards
// each request upstream with the temporary token in its credential header
// (one of policy.CredentialHeaders) replaced by the real secret, when the
// token's scope allows the host, method and path, the secret is bound to
// that header and does not forbid the path, and the client may present
// the token. Clients with direct access can also open opaque tunnels to
// public hosts outside their token scopes.
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dantoac/credenza/internal/audit"
	"github.com/dantoac/credenza/internal/ca"
	"github.com/dantoac/credenza/internal/client"
	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/token"
)

const (
	defaultHandshakeTimeout  = 10 * time.Second
	defaultDirectIdleTimeout = 10 * time.Minute
	maxHeaderBytes           = 32 << 10
	outerIdleTimeout         = 30 * time.Second
	unauditedReportEvery     = time.Minute
	connectEstablished       = "HTTP/1.1 200 Connection Established\r\n\r\n"
)

// Config is what the proxy needs from serve.
type Config struct {
	CA *ca.Live
	// Certificate returns the certificate of the proxy listener, which
	// accepts TLS only (see Listener); nil fails every handshake.
	Certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	Tokens      *token.Registry // the caller runs Tokens.Prune often: it ends the requests in flight of expired tokens
	Secret      SecretSource    // asked on every allowed request, with its context
	Audit       *audit.Log
	// Client returns the current record of a client; nil denies every
	// client. It is called on every CONNECT and on every request in a
	// tunnel, so a change to a record applies from the next request.
	Client func(name string) (client.Client, bool)
	// Profile returns the profile of a renewable secret in the current
	// view, false for a static or unknown secret. nil means no profiles:
	// no host is intercepted for agent refresh.
	Profile func(secret string) (policy.Profile, bool)

	Upstream           http.RoundTripper // nil means NewUpstream()
	ErrorLog           *log.Logger       // operational log; never receives header values
	Now                func() time.Time  // nil means time.Now; drives the unaudited-deny rate limit
	HandshakeTimeout   time.Duration     // 0 means 10s; tests lower it
	MaxConns           int               // 0 means 256: open connections, tunnels included
	MaxUnauth          int               // 0 means 64: open connections not yet authenticated
	MaxUnauthPerIP     int               // 0 means 8: open connections not yet authenticated from one address
	DefaultClientConns int               // 0 means 32: open connections of a client whose MaxConns is 0
	DenyBurst          int               // 0 means 200: audited denies per client before the 1/s rate applies

	Resolver   func(ctx context.Context, host string) ([]netip.Addr, error)     // nil means the system resolver
	DialDirect func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) // nil means a TCP dialer with a 10s timeout
}

// NewUpstream returns the transport the proxy forwards with: no proxy (the
// broker's own HTTPS_PROXY would loop), system roots, TLS 1.2 minimum.
func NewUpstream() *http.Transport {
	return &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          100,
		ExpectContinueTimeout: time.Second,
	}
}

// NewServer returns the outer proxy server. It has no WriteTimeout and no
// ReadTimeout: tunnels and streamed responses are long-lived. IdleTimeout
// bounds a keep-alive connection waiting for its next request; a hijacked
// tunnel is not affected. ReadHeaderTimeout also bounds the TLS handshake
// of the listener (see Listener). With h a *Handler, a failed handshake
// is counted as a tls deny instead of logged: its error may quote what
// the peer sent.
func NewServer(addr string, h http.Handler, errLog *log.Logger) *http.Server {
	if ph, ok := h.(*Handler); ok {
		errLog = log.New(handshakeLog{h: ph, next: errLog}, "", 0)
	}
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       outerIdleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          errLog,
		ConnContext:       connContext,
		// HTTP/1.1 only: CONNECT tunnels are hijacked connections.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
}

// handshakeLog is the outer server's logger output: the server's line
// for a failed TLS handshake becomes a counted deny; any other line goes
// to next.
type handshakeLog struct {
	h    *Handler
	next *log.Logger
}

func (w handshakeLog) Write(p []byte) (int, error) {
	if strings.HasPrefix(string(p), "http: TLS handshake error") {
		if strings.Contains(string(p), plainHTTPServer) {
			// Go answers a plain HTTP request on the TLS port with a
			// 400. That is the client using the wrong scheme, not a
			// failed handshake, so it is neither logged nor counted.
			return len(p), nil
		}
		w.h.count(reasonHandshake)
		return len(p), nil
	}
	w.next.Print(string(p))
	return len(p), nil
}

// plainHTTPServer is the net/http text of a plain HTTP request sent to
// a TLS listener.
const plainHTTPServer = "client sent an HTTP request to an HTTPS server"

// dropLine is the ErrorLog text of a response header dropped because it
// carried a credential; the header's name is remote text and is not logged.
const dropLine = "credenza: proxy: dropped a response header carrying a credential"

// reasonHandshake counts a failed TLS handshake on the proxy listener in
// the unaudited summary. It is never audited and never answered, so it is
// not one of the deny reasons below; reasonTLS is the inner handshake of
// an intercepted tunnel.
const reasonHandshake = "tls-handshake"

// Deny reasons written to the audit log and to deny bodies.
const (
	reasonClient       = "client" // a failed Proxy-Authorization: counted, not audited; audited in a tunnel whose client record changed
	reasonNotConnect   = "not-connect"
	reasonConnLimit    = "conn-limit"   // counted at accept, never answered; audited with a 429 over a client's quota
	reasonRateLimited  = "rate-limited" // a deny over its client's rate: the first audited, the rest counted
	reasonPort         = "port"
	reasonHost         = "host"
	reasonTLS          = "tls"
	reasonHostMismatch = "host-mismatch"
	reasonUpgrade      = "upgrade"
	reasonNoToken      = "no-token"
	reasonToken        = "token"
	reasonPresenter    = "presenter"
	reasonHeader       = "header"          // the token came in a header other than its secret's
	reasonElsewhere    = "token-elsewhere" // the token text also appears in another header, the path or the query
	reasonBadQuery     = "bad-query"       // the query does not decode, so it cannot be searched for the token
	reasonPath         = "path"
	reasonForbidden    = "forbidden-path" // a deny path of the secret
	reasonScope        = "scope"
	reasonSecret       = "secret"

	// reasonWebSocket is the reason of an allowed WebSocket opening.
	reasonWebSocket = "websocket"
)

// Handler is the proxy: it serves CONNECT itself and denies every
// other method. Listener wraps its TCP listener.
type Handler struct {
	cfg               Config
	rp                *httputil.ReverseProxy
	directIdleTimeout time.Duration

	limiter   *denyLimiter
	conns     *connTable
	mu        sync.Mutex
	unaudited unaudited
	certLog   certLog
}

// certLog bounds the log of a failing listener certificate to one line a
// minute, which says how many failures it did not log. The failures held
// back are written with the next unaudited summary a minute on, or at
// Close, so their count is not lost when the failures stop.
type certLog struct {
	mu      sync.Mutex
	last    time.Time
	skipped int
	lastErr string // the text of the last failure held back
}

// certFailed logs err unless a line was logged less than a minute ago.
func (h *Handler) certFailed(err error) {
	now := h.cfg.Now()
	l := &h.certLog
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.last.IsZero() && now.Sub(l.last) < unauditedReportEvery {
		l.skipped++
		l.lastErr = err.Error()
		return
	}
	if l.skipped > 0 {
		h.cfg.ErrorLog.Printf("credenza: proxy: listener certificate: %v (%d more since the last line)", err, l.skipped)
	} else {
		h.cfg.ErrorLog.Printf("credenza: proxy: listener certificate: %v", err)
	}
	l.last, l.skipped, l.lastErr = now, 0, ""
}

// flushCertLog writes the failures held back, if any, with the text of
// the last one. Unless force, only once a minute has passed since the
// last line, so the log keeps its bound.
func (h *Handler) flushCertLog(now time.Time, force bool) {
	l := &h.certLog
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.skipped == 0 || (!force && now.Sub(l.last) < unauditedReportEvery) {
		return
	}
	h.cfg.ErrorLog.Printf("credenza: proxy: listener certificate: %s (%d more since the last line)", l.lastErr, l.skipped)
	l.last, l.skipped, l.lastErr = now, 0, ""
}

// Close writes what the bounded logs still hold back: the unaudited
// denials counted since the last summary line and the listener
// certificate failures not logged yet. Call it once the server is closed.
func (h *Handler) Close() {
	now := h.cfg.Now()
	h.mu.Lock()
	if h.unaudited.total() > 0 {
		h.reportUnaudited(now)
	}
	h.mu.Unlock()
	h.flushCertLog(now, true)
}

// unaudited counts the denies that write no audit event.
type unaudited struct {
	client, notConnect, connLimit, rateLimited, handshake int
	since                                                 time.Time
	reported                                              bool
}

// New returns the proxy handler.
func New(cfg Config) *Handler {
	if cfg.Upstream == nil {
		cfg.Upstream = NewUpstream()
	}
	if cfg.Resolver == nil {
		cfg.Resolver = resolveDirect
	}
	if cfg.DialDirect == nil {
		cfg.DialDirect = dialDirect
	}
	if cfg.ErrorLog == nil {
		cfg.ErrorLog = log.New(os.Stderr, "", log.LstdFlags)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultHandshakeTimeout
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = defaultMaxConns
	}
	if cfg.MaxUnauth <= 0 {
		cfg.MaxUnauth = defaultMaxUnauth
	}
	if cfg.MaxUnauthPerIP <= 0 {
		cfg.MaxUnauthPerIP = defaultMaxUnauthPerIP
	}
	if cfg.DefaultClientConns <= 0 {
		cfg.DefaultClientConns = defaultClientConns
	}
	if cfg.DenyBurst <= 0 {
		cfg.DenyBurst = defaultDenyBurst
	}
	if cfg.Client == nil {
		cfg.Client = func(string) (client.Client, bool) { return client.Client{}, false }
	}
	h := &Handler{
		cfg: cfg, limiter: newDenyLimiter(denyRate, cfg.DenyBurst),
		conns: newConnTable(), directIdleTimeout: defaultDirectIdleTimeout,
	}
	h.rp = &httputil.ReverseProxy{
		Rewrite:        rewrite,
		FlushInterval:  -1,
		Transport:      cfg.Upstream,
		ErrorLog:       log.New(withheld{cfg.ErrorLog}, "", 0),
		ErrorHandler:   h.upstreamError,
		ModifyResponse: h.scrubResponse,
	}
	return h
}

// ServeHTTP serves the CONNECT requests of the outer server, in order:
// Proxy-Authorization (a 407 challenge on failure, counted, connection
// kept open for the repeated CONNECT), the client's connection quota, the
// port and the host. A host allowed by a token the client may present, or
// the refresh host of one of its renewable secrets (refreshHost), is
// intercepted. Other hosts need the client's direct access permission.
//
// net/http closes a connection after any answer to a CONNECT, so every
// CONNECT is hijacked and answered here: git sends Proxy-Authorization
// only after a 407 and repeats the CONNECT on the same connection.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		// Close the connection, so a peer cannot keep it open.
		w.Header().Set("Connection", "close")
		h.countDeny(w, reasonNotConnect)
		return
	}
	lc := connOf(r.Context())
	if lc == nil {
		h.cfg.ErrorLog.Printf("credenza: proxy: connection not accepted by the proxy listener")
		w.Header().Set("Connection", "close")
		http.Error(w, "credenza: proxy misconfigured", http.StatusInternalServerError)
		return
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		h.cfg.ErrorLog.Printf("credenza: proxy: hijack: %v", err)
		return
	}
	defer conn.Close()
	h.serveConnect(r.Context(), lc, conn, brw.Reader, r)
}

// serveConnect answers the CONNECT r on its hijacked connection. Every
// answer but the 407 and the 200 closes the connection.
func (h *Handler) serveConnect(ctx context.Context, lc *limitConn, conn net.Conn, br *bufio.Reader, r *http.Request) {
	if hasBody(r) {
		return // as readConnect does for a repeated CONNECT
	}
	name, secret, c, ok := h.authenticate(r)
	for !ok {
		// The connection stays unauthenticated, within the
		// unauthenticated lifetime the listener enforces.
		h.count(reasonClient)
		if writeResponse(conn, http.StatusProxyAuthRequired, "credenza: proxy authentication required",
			"Proxy-Authenticate: Basic realm=\"credenza\"\r\n", false) != nil {
			return
		}
		next, nbr, err := readConnect(conn, br)
		if err != nil {
			return
		}
		if next.Method != http.MethodConnect {
			h.count(reasonNotConnect)
			writeDeny(conn, http.StatusForbidden, reasonNotConnect)
			return
		}
		next.RemoteAddr = r.RemoteAddr
		r, br = next, nbr
		name, secret, c, ok = h.authenticate(r)
	}
	ev := audit.Event{Event: "proxy", Method: r.Method, Client: name, Addr: lc.addr.String()}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, port = r.Host, ""
	}
	host = strings.ToLower(host)
	ev.Host = host
	limit := c.MaxConns
	if limit <= 0 {
		limit = h.cfg.DefaultClientConns
	}
	switch h.conns.promote(lc, name, limit) {
	case quotaFull:
		h.audit(ev, reasonConnLimit)
		writeDeny(conn, http.StatusTooManyRequests, reasonConnLimit)
		return
	case connGone:
		return // closed or expired meanwhile: nobody to answer
	}
	// The record may have changed since the check above, before the
	// connection was counted where CloseClient finds it: check again.
	current, ok := h.checkClient(name, secret, lc.addr)
	if !ok {
		h.count(reasonClient)
		writeResponse(conn, http.StatusProxyAuthRequired, "credenza: proxy authentication required",
			"Proxy-Authenticate: Basic realm=\"credenza\"\r\n", true)
		return
	}
	if !policy.ValidHost(host) {
		h.audit(ev, reasonPort)
		writeDeny(conn, http.StatusForbidden, reasonPort)
		return
	}
	if port != "443" {
		reason := reasonPort
		if current.Direct {
			reason = reasonHost
		}
		h.audit(ev, reason)
		writeDeny(conn, http.StatusForbidden, reason)
		return
	}
	// A refresh host is intercepted before direct access is considered,
	// so an agent's own refresh never reaches the real server.
	tokenHost := h.cfg.Tokens.HostAllowedFor(name, host) || h.refreshHost(name, host)
	if !tokenHost {
		if current.Direct {
			h.serveDirect(ctx, lc, conn, br, ev)
			return
		}
		h.audit(ev, reasonHost)
		writeDeny(conn, http.StatusForbidden, reasonHost)
		return
	}
	tc, err := h.handshake(ctx, conn, br, host)
	if err != nil {
		h.audit(ev, reasonTLS)
		return
	}
	h.serveTunnel(tc, host, name, secret, lc.addr)
}

// readConnect reads the next request head on a hijacked outer connection,
// as the outer server would: within outerIdleTimeout and maxHeaderBytes.
// It returns the request and the reader that holds what followed it.
func readConnect(conn net.Conn, br *bufio.Reader) (*http.Request, *bufio.Reader, error) {
	if err := conn.SetReadDeadline(time.Now().Add(outerIdleTimeout)); err != nil {
		return nil, nil, err
	}
	nbr := bufio.NewReader(io.LimitReader(&prereadConn{Conn: conn, r: br}, maxHeaderBytes))
	req, err := http.ReadRequest(nbr)
	if err != nil {
		return nil, nil, err
	}
	if hasBody(req) {
		return nil, nil, errors.New("CONNECT with a body")
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, nil, err
	}
	return req, nbr, nil
}

// hasBody reports whether a CONNECT request announces a body. Its bytes
// would otherwise be read as the next request after a 407; the connection
// is closed without an answer instead.
func hasBody(r *http.Request) bool {
	return r.ContentLength != 0 || len(r.TransferEncoding) > 0
}

// writeDeny answers a denied CONNECT and asks the peer to close.
func writeDeny(conn net.Conn, status int, reason string) {
	writeResponse(conn, status, "credenza: denied ("+reason+")", "", true)
}

// writeResponse writes a plain-text answer on a hijacked outer connection,
// with the extra header lines in header, within outerIdleTimeout.
func writeResponse(conn net.Conn, status int, body, header string, closeConn bool) error {
	if err := conn.SetWriteDeadline(time.Now().Add(outerIdleTimeout)); err != nil {
		return err
	}
	if closeConn {
		header += "Connection: close\r\n"
	}
	body += "\n"
	_, err := fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: %d\r\n%s\r\n%s",
		status, http.StatusText(status), len(body), header, body)
	if err != nil {
		return err
	}
	return conn.SetWriteDeadline(time.Time{})
}

// handshake answers the CONNECT and runs the TLS server handshake with a
// leaf for host, all under one deadline of HandshakeTimeout.
func (h *Handler) handshake(ctx context.Context, conn net.Conn, buffered *bufio.Reader, host string) (*tls.Conn, error) {
	if err := conn.SetDeadline(time.Now().Add(h.cfg.HandshakeTimeout)); err != nil {
		return nil, err
	}
	if _, err := io.WriteString(conn, connectEstablished); err != nil {
		return nil, err
	}
	tc := tls.Server(&prereadConn{Conn: conn, r: buffered}, &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != "" && !strings.EqualFold(hello.ServerName, host) {
				return nil, errors.New("SNI does not match the CONNECT host")
			}
			cert, err := h.cfg.CA.Leaf(host)
			if err != nil {
				h.cfg.ErrorLog.Printf("credenza: proxy: leaf for %s: %v", host, err)
			}
			return cert, err
		},
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return tc, nil
}

// serveTunnel serves the requests of one decrypted tunnel until it
// closes. A tunnel hijacked by a WebSocket opening is served until the
// handler that hijacked it returns, so the caller does not close the
// outer connection under it. Bytes a client sends after the opening
// request and before the 101 are not forwarded (ReverseProxy copies from
// the connection, not from its read buffer); clients wait for the 101.
func (h *Handler) serveTunnel(tc *tls.Conn, host, client, secret string, addr netip.Addr) {
	ln := newOneConnListener(tc)
	t := &tunnel{h: h, host: host, client: client, secret: secret, addr: addr, ln: ln}
	srv := &http.Server{
		Handler:           t,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       5 * time.Minute,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          h.cfg.ErrorLog,
		ConnState: func(_ net.Conn, s http.ConnState) {
			switch s {
			case http.StateClosed:
				ln.Close()
			case http.StateHijacked:
				t.hijacked.Store(true) // ServeHTTP closes ln when done
			}
		},
	}
	srv.Serve(ln)
}

// tunnel handles the requests inside one CONNECT tunnel to host, opened
// by client from addr with its proxy secret. The server calls it for one
// request at a time.
type tunnel struct {
	h        *Handler
	host     string
	client   string
	secret   string
	addr     netip.Addr
	denies   int
	ln       *oneConnListener
	hijacked atomic.Bool // set when the server hands the conn to a hijacker
}

func (t *tunnel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := t.h
	found, err := FindCredential(r.Header, func(tok string) bool {
		_, ok := h.cfg.Tokens.Lookup(tok)
		return ok
	})
	path, liveInPath := h.auditPath(r, found, err == nil)
	ev := audit.Event{Event: "proxy", Host: t.host, Method: r.Method, Path: path, Client: t.client, Addr: t.addr.String()}
	rec, ok := h.checkClient(t.client, t.secret, t.addr)
	if !ok {
		// The client's record no longer admits this tunnel: end it.
		w.Header().Set("Connection", "close")
		t.deny(w, ev, reasonClient)
		return
	}
	if !strings.EqualFold(stripPort(r.Host), t.host) {
		t.deny(w, ev, reasonHostMismatch)
		return
	}
	// Only a WebSocket opening may upgrade; it goes through every check
	// below like any other request, credential rewrite included.
	kind, upgrade := upgradeKind(r.Header)
	if t.agentRefresh(w, r, ev, rec, upgrade) {
		return
	}
	websocket := upgrade && kind == "websocket" && r.Method == http.MethodGet
	if upgrade && !websocket {
		t.deny(w, ev, reasonUpgrade)
		return
	}
	if errors.Is(err, errNoCredential) {
		w.Header().Set("WWW-Authenticate", `Basic realm="credenza"`)
		t.denyStatus(w, ev, reasonNoToken, http.StatusUnauthorized)
		return
	}
	if err != nil {
		t.deny(w, ev, reasonToken)
		return
	}
	scope, ok := h.cfg.Tokens.Lookup(found.Cred.Token)
	if !ok {
		t.deny(w, ev, reasonToken) // revoked or expired since FindCredential
		return
	}
	ev.Lease, ev.Scope, ev.Secret = scope.Lease, scope.ScopeName, scope.Secret
	if !t.presents(rec, scope) {
		t.deny(w, ev, reasonPresenter)
		return
	}
	if found.Header != scope.Header {
		t.deny(w, ev, reasonHeader)
		return
	}
	if liveInPath || tokenInPath(r.URL, found.Cred.Token) {
		t.deny(w, ev, reasonElsewhere)
		return
	}
	query, err := url.QueryUnescape(r.URL.RawQuery)
	if err != nil {
		t.deny(w, ev, reasonBadQuery)
		return
	}
	if tokenElsewhere(r, found, query) {
		t.deny(w, ev, reasonElsewhere)
		return
	}
	cleanPath, ok := policy.CleanRequestPath(r.URL)
	if !ok {
		t.deny(w, ev, reasonPath)
		return
	}
	if policy.DeniesPath(scope.DenyPaths, cleanPath) {
		t.deny(w, ev, reasonForbidden)
		return
	}
	if !allows(scope.Rules, t.host, r.Method, cleanPath) {
		t.deny(w, ev, reasonScope)
		return
	}
	secret, scheme, renewable, ok := t.secretValue(r.Context(), w, ev, found.Cred.Token, scope)
	if !ok {
		return
	}
	ev.Decision = "allow"
	if websocket {
		ev.Reason = reasonWebSocket
	}
	if err := h.cfg.Audit.Write(ev); err != nil {
		h.cfg.ErrorLog.Printf("credenza: proxy: audit log write failed, request not forwarded: %v", err)
		http.Error(w, "credenza: audit log unavailable", http.StatusServiceUnavailable)
		return
	}
	fw := &forward{
		host: t.host, lease: scope.Lease, name: scope.Secret, renewable: renewable,
		secret: secret, header: found.Header,
		value: found.Cred.WithSecret(secret), cred: found.Cred.credential(secret),
	}
	if renewable {
		// The scheme is the profile's, whatever the agent sent.
		fw.value, fw.cred = scheme+" "+secret, secret
	}
	// The allow holds while the token stays in the registry: Done closes
	// on revoke, when a renew drops the token and when Prune drops it
	// expired, so a renewed lease keeps a long stream open and a lapsed
	// one ends it within serve's prune interval. The inner server has no
	// timeouts, so without this a streamed response would outlive both.
	// For a WebSocket, ReverseProxy closes the upstream connection when ctx
	// ends, which ends its copy and closes the tunnel.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	select {
	case <-scope.Done:
		cancel() // revoked after the last check: ReverseProxy sends nothing
	default:
	}
	go func() {
		select {
		case <-scope.Done:
			cancel()
		case <-ctx.Done():
		}
	}()
	h.rp.ServeHTTP(&interimScrubber{ResponseWriter: w, h: h, fw: fw}, r.WithContext(context.WithValue(ctx, forwardKey{}, fw)))
	if t.hijacked.Load() {
		// ReverseProxy hijacked the conn for a 101 and has closed it.
		t.ln.Close()
	}
}

// presents reports whether the tunnel's client, whose current record is
// rec, may present a token of scope: it is one of the lease's presenters
// and rec accepts the lease's owner.
func (t *tunnel) presents(rec client.Client, scope token.Scope) bool {
	return slices.Contains(scope.Presenters, t.client) && rec.Accepts(scope.Owner, t.client)
}

// deny answers 403 for a denied request inside the tunnel.
func (t *tunnel) deny(w http.ResponseWriter, ev audit.Event, reason string) {
	t.denyStatus(w, ev, reason, http.StatusForbidden)
}

// denyStatus audits a deny and answers status. The maxTunnelDenies-th
// deny on one tunnel also closes it, so a client looping on a denied
// request must reconnect, and the per-address connection limit applies.
func (t *tunnel) denyStatus(w http.ResponseWriter, ev audit.Event, reason string, status int) {
	t.h.audit(ev, reason)
	if t.denies++; t.denies >= maxTunnelDenies {
		w.Header().Set("Connection", "close")
	}
	http.Error(w, "credenza: denied ("+reason+")", status)
}

// redactedPath replaces, in audit events, a path that may hold a token.
const redactedPath = "<redacted>"

// auditPath returns the path of r to audit, and true when it holds a live
// token. Every audit event of a tunnel request uses it, whatever check
// denies the request, and it is computed before any check runs.
//
// With an identified credential (FindCredential succeeded), only that
// token counts, so another credential header value cannot hide the path:
// the path is redactedPath when it holds that token or when one of its
// segments is a live token, and the request is then denied
// (token-elsewhere) before it can be forwarded. An allowed request thus
// always audits its real path.
//
// Without one (no credential header, an unparsable value, no live token,
// ambiguity), the token in play is unknown: the path is redactedPath
// unless it provably holds no token (see hasTokenRun).
func (h *Handler) auditPath(r *http.Request, found Found, identified bool) (string, bool) {
	p := r.URL.Path
	if !identified {
		if hasTokenRun(p) {
			return redactedPath, false
		}
		return p, false
	}
	if strings.Contains(p, found.Cred.Token) {
		return redactedPath, true
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "" {
			continue
		}
		if _, ok := h.cfg.Tokens.Lookup(seg); ok {
			return redactedPath, true
		}
	}
	return p, false
}

// tokenRunLen is the shortest run of base64url characters a token holds:
// every token is a prefix in that alphabet followed by 32 random bytes in
// base64.RawURLEncoding (43 characters). TestTokenRunLen ties it to Mint.
const tokenRunLen = 43

// hasTokenRun reports whether s holds tokenRunLen or more consecutive
// base64url characters, so it may contain a token. Without such a run, s
// provably holds none.
func hasTokenRun(s string) bool {
	run := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
			if run++; run >= tokenRunLen {
				return true
			}
			continue
		}
		run = 0
	}
	return false
}

// tokenInPath reports whether tok appears in the path of u, decoded or as
// sent.
func tokenInPath(u *url.URL, tok string) bool {
	return strings.Contains(u.Path, tok) || strings.Contains(u.EscapedPath(), tok)
}

// tokenElsewhere reports whether the token text of found appears in a
// header other than found.Header or in the query, raw or decoded (query is
// the decoded RawQuery): a copy there would reach upstream untouched.
// Only these plain forms are detected: a double-encoded, base64 or
// otherwise transformed copy is not.
func tokenElsewhere(r *http.Request, found Found, query string) bool {
	tok := found.Cred.Token
	for name, vals := range r.Header {
		if name == found.Header {
			continue
		}
		for _, v := range vals {
			if strings.Contains(v, tok) {
				return true
			}
		}
	}
	return strings.Contains(r.URL.RawQuery, tok) || strings.Contains(query, tok)
}

func allows(rules []policy.Rule, host, method, cleanPath string) bool {
	for _, rule := range rules {
		if rule.Allows(host, method, cleanPath) {
			return true
		}
	}
	return false
}

// forward is what the ReverseProxy hooks need about an allowed request.
type forward struct {
	host, lease string
	name        string // the secret's name
	renewable   bool   // a renewable secret: a 401 upstream marks secret stale
	secret      string // the real secret, kept only for the scrub and for Stale
	header      string // the credential header the token came in
	value       string // the rewritten value of header
	cred        string // value without its scheme: Basic holds the secret only in base64
}

type forwardKey struct{}

func forwardOf(ctx context.Context) *forward {
	fw, _ := ctx.Value(forwardKey{}).(*forward)
	return fw
}

// rewrite sends the request to the tunnel host with the real credential
// in the header the token came in; no other header changes. The path is
// left as received, so the path checked is the path forwarded.
func rewrite(pr *httputil.ProxyRequest) {
	fw := forwardOf(pr.In.Context())
	pr.Out.URL.Scheme = "https"
	pr.Out.URL.Host = fw.host
	pr.Out.Host = fw.host
	pr.Out.Header.Set(fw.header, fw.value)
}

// scrubResponse drops every response header and trailer whose value
// carries the real secret or the rewritten credential; interimScrubber
// does the same for 1xx responses. Bodies are streamed, not scanned: the
// upstream is the credential's own issuer, and a credential it echoes in
// a body reaches the agent (accepted residual risk). A 401 to a request
// with a renewable secret marks the value it used stale; the response
// reaches the agent as it is and the request is not repeated. The reason
// phrase of a 101, which ReverseProxy writes back as received, is
// replaced by the standard text.
func (h *Handler) scrubResponse(resp *http.Response) error {
	fw := forwardOf(resp.Request.Context())
	if fw == nil {
		return nil
	}
	if fw.renewable && resp.StatusCode == http.StatusUnauthorized {
		h.cfg.Secret.Stale(fw.name, fw.secret)
	}
	h.scrubHeader(resp.Header, fw)
	if resp.StatusCode == http.StatusSwitchingProtocols {
		resp.Status = "101 " + http.StatusText(http.StatusSwitchingProtocols)
		// The body is the upgraded connection: ReverseProxy needs it
		// writable, and a 101 has no trailers.
		return nil
	}
	// The transport fills resp.Trailer when the body is closed, and
	// ReverseProxy copies it right after closing the body.
	resp.Body = &trailerScrubber{ReadCloser: resp.Body, close: func() { h.scrubHeader(resp.Trailer, fw) }}
	return nil
}

func (h *Handler) scrubHeader(hdr http.Header, fw *forward) {
	for name, vals := range hdr {
		for _, v := range vals {
			// cred is a substring of the rewritten header value, so
			// this also catches an echo of the whole value.
			if strings.Contains(v, fw.secret) || strings.Contains(v, fw.cred) {
				delete(hdr, name)
				h.cfg.ErrorLog.Printf("%s (lease %s)", dropLine, fw.lease)
				break
			}
		}
	}
}

// interimScrubber scrubs the headers of each 1xx response but the 101
// (a final response, scrubbed by scrubResponse) before ReverseProxy
// writes it: ReverseProxy forwards interim responses from its round trip,
// before ModifyResponse runs. Unwrap keeps Flush and Hijack reachable
// through http.ResponseController.
type interimScrubber struct {
	http.ResponseWriter
	h  *Handler
	fw *forward
}

func (s *interimScrubber) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		s.h.scrubHeader(s.Header(), s.fw)
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *interimScrubber) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// withheld is the writer of ReverseProxy's own logger: its lines may
// quote remote text, so each becomes one fixed line.
type withheld struct{ l *log.Logger }

func (w withheld) Write(p []byte) (int, error) {
	w.l.Print("credenza: proxy: reverse proxy error (details withheld)")
	return len(p), nil
}

// trailerScrubber runs close after the body it wraps is closed.
type trailerScrubber struct {
	io.ReadCloser
	close func()
}

func (b *trailerScrubber) Close() error {
	err := b.ReadCloser.Close()
	b.close()
	return err
}

func (h *Handler) upstreamError(w http.ResponseWriter, r *http.Request, err error) {
	lease := ""
	if fw := forwardOf(r.Context()); fw != nil {
		lease = fw.lease
	}
	h.cfg.ErrorLog.Printf("credenza: proxy: upstream error (lease %s): %s", lease, upstreamCategory(err))
	http.Error(w, "credenza: upstream error", http.StatusBadGateway)
}

// upstreamCategory returns a fixed category for an upstream failure. The
// error text is never logged: the HTTP parser quotes remote bytes in it,
// which may hold the injected credential.
func upstreamCategory(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.As(err, new(*tls.CertificateVerificationError)), errors.As(err, new(tls.AlertError)), errors.As(err, new(tls.RecordHeaderError)):
		return "tls"
	case errors.As(err, new(*net.OpError)):
		return "connect"
	}
	return "transport"
}

// audit writes a deny event, or counts it when the client is over its
// rate of audited denies (see limiterKey): a client looping on a denied
// request must not fill the audit log. The first deny over the rate is
// written with reason rate-limited instead of its own, so the log shows
// where an episode of counted denies starts. Allows are never limited. A
// failed deny write still denies.
func (h *Handler) audit(ev audit.Event, reason string) {
	if ok, first := h.limiter.allow(limiterKey(ev), h.cfg.Now()); !ok {
		if !first {
			h.count(reasonRateLimited)
			return
		}
		reason = reasonRateLimited
	}
	ev.Decision, ev.Reason = "deny", reason
	if err := h.cfg.Audit.Write(ev); err != nil {
		h.cfg.ErrorLog.Printf("credenza: proxy: audit log write failed for a %s deny: %v", reason, err)
	}
}

// limiterKey is the deny limiter's bucket for ev: the client name once
// authenticated, the address before. The prefixes keep the two apart: a
// client name may look like an address.
func limiterKey(ev audit.Event) string {
	if ev.Client != "" {
		return "client:" + ev.Client
	}
	return "addr:" + ev.Addr
}

// countDeny answers 403 without an audit event: anyone on the LAN can send
// these at line rate.
func (h *Handler) countDeny(w http.ResponseWriter, reason string) {
	h.count(reason)
	http.Error(w, "credenza: denied ("+reason+")", http.StatusForbidden)
}

// count records a deny that writes no audit event. It reports the counts
// to ErrorLog at most once a minute, the first one at once.
func (h *Handler) count(reason string) {
	now := h.cfg.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	u := &h.unaudited
	switch reason {
	case reasonClient:
		u.client++
	case reasonNotConnect:
		u.notConnect++
	case reasonConnLimit:
		u.connLimit++
	case reasonHandshake:
		u.handshake++
	default:
		u.rateLimited++
	}
	if u.since.IsZero() {
		u.since = now
	}
	if !u.reported || now.Sub(u.since) >= unauditedReportEvery {
		h.reportUnaudited(now)
		h.flushCertLog(now, false)
	}
}

// reportUnaudited writes the summary line of the unaudited denials and
// starts a new count. h.mu is held.
func (h *Handler) reportUnaudited(now time.Time) {
	u := &h.unaudited
	h.cfg.ErrorLog.Printf("credenza: proxy: %d unaudited denials (client %d, not-connect %d, conn-limit %d, rate-limited %d, tls-handshake %d) since %s",
		u.total(), u.client, u.notConnect, u.connLimit, u.rateLimited, u.handshake,
		u.since.UTC().Format(time.RFC3339))
	*u = unaudited{since: now, reported: true}
}

// total is the number of denials counted since the last summary line.
func (u *unaudited) total() int {
	return u.client + u.notConnect + u.connLimit + u.rateLimited + u.handshake
}

// upgradeKind reports whether h asks for a protocol upgrade (an Upgrade
// header, or "upgrade" among the Connection tokens) and, if so, the
// protocol asked for, in lower case. The protocol is "" unless Upgrade
// names exactly one protocol and Connection carries "upgrade", the only
// form ReverseProxy forwards as an upgrade.
func upgradeKind(h http.Header) (string, bool) {
	var protos []string
	for _, v := range h.Values("Upgrade") {
		for p := range strings.SplitSeq(v, ",") {
			protos = append(protos, strings.TrimSpace(p))
		}
	}
	conn := false
	for _, v := range h.Values("Connection") {
		for tok := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				conn = true
			}
		}
	}
	if len(protos) == 0 && !conn {
		return "", false
	}
	if len(protos) != 1 || !conn {
		return "", true
	}
	return strings.ToLower(protos[0]), true
}

func stripPort(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return hostport
}

// prereadConn reads what the hijacked bufio.Reader already holds (it may
// hold the ClientHello) before reading from the conn.
type prereadConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *prereadConn) Read(p []byte) (int, error) {
	if c.r != nil {
		if c.r.Buffered() > 0 {
			return c.r.Read(p)
		}
		c.r = nil
	}
	return c.Conn.Read(p)
}

// oneConnListener hands out one conn, then blocks in Accept until Close.
type oneConnListener struct {
	mu   sync.Mutex
	conn net.Conn
	addr net.Addr
	done chan struct{}
	once sync.Once
}

func newOneConnListener(c net.Conn) *oneConnListener {
	return &oneConnListener{conn: c, addr: c.LocalAddr(), done: make(chan struct{})}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	c := l.conn
	l.conn = nil
	l.mu.Unlock()
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.addr }
