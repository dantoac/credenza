// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dantoac/credenza/v4/internal/api"
	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/ca"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/proxy"
	"github.com/dantoac/credenza/v4/internal/refresh"
	"github.com/dantoac/credenza/v4/internal/service"
	"github.com/dantoac/credenza/v4/internal/sign"
	"github.com/dantoac/credenza/v4/internal/state"
	"github.com/dantoac/credenza/v4/internal/store"
	"github.com/dantoac/credenza/v4/internal/token"
)

const (
	passphraseAttempts = 3
	// pruneEvery bounds how long a request in flight, or an open
	// WebSocket, outlives its token's lease when nobody renews it.
	pruneEvery = 5 * time.Second
	// spaceEvery is the free-space check's interval (runbook R15).
	spaceEvery = time.Minute
	// drainTimeout bounds how long a stopping serve waits for the API
	// requests in progress; a store save takes one key derivation.
	drainTimeout      = 10 * time.Second
	minLeaseLimit     = time.Minute
	maxLeaseLimit     = 720 * time.Hour
	defaultBackupKeep = 30
	maxBackupKeep     = 10000
)

// stdlibWithheld is the line serve writes in place of each line of the
// process-wide standard logger (see stdlibSink).
const stdlibWithheld = "credenza: a standard library log line was withheld (it may quote remote bytes)"

// Test hooks for the proxy; nil in production.
var (
	upstreamForTest http.RoundTripper
	resolverForTest func(ctx context.Context, host string) ([]netip.Addr, error)
)

// defaultUnlockHint is what a client is told when -unlock-hint is not
// set: fixed text, so no state dir or flag value reaches the clients.
const defaultUnlockHint = "credenza serve"

const serveSyntax = "credenza serve [-dir <dir>] [-proxy-listen <addr>] [-proxy-name <name>]... [-self-proxy-name <name>] [-api-listen <addr>] [-max-session <dur>] [-max-self <dur>] [-backup-keep <n>] [-unlock-hint <text>]"

// defaultProxyName is the proxy listener's name when no -proxy-name is
// given.
const defaultProxyName = "localhost"

// serveFlags is a parsed serve command line.
type serveFlags struct {
	dir, proxyListen, apiListen, unlockHint string
	proxyNames                              []string // sorted, no repeats
	// selfProxyName is the one of proxyNames GET /v1/self and the CA
	// metadata publish.
	selfProxyName       string
	maxSession, maxSelf time.Duration
	backupKeep          int
}

// stringList is a flag that may be repeated.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

// parseServe parses and checks the serve flags. On false the caller
// returns code.
func (c *cli) parseServe(args []string) (serveFlags, int, bool) {
	cmd := newCommand("serve", serveSyntax)
	proxyListen := cmd.fs.String("proxy-listen", ":8888", "proxy listen address")
	apiListen := cmd.fs.String("api-listen", ":8443", "API listen address")
	maxSession := cmd.fs.String("max-session", service.DefaultMaxSession.String(), "absolute limit of a renewed lease, 1m to 720h")
	maxSelf := cmd.fs.String("max-self", service.DefaultMaxSelf.String(), "lifetime of a lease for its own client, 1m to 720h")
	backupKeep := cmd.fs.Int("backup-keep", defaultBackupKeep, "store backups to keep")
	unlockHint := cmd.fs.String("unlock-hint", "", "how a client is told to unlock this serve; default \""+defaultUnlockHint+"\"")
	var proxyNames stringList
	cmd.fs.Var(&proxyNames, "proxy-name", "DNS name clients reach the proxy by, repeatable; default "+defaultProxyName)
	selfProxyName := cmd.fs.String("self-proxy-name", "", "the -proxy-name GET /v1/self publishes; required with several -proxy-name")
	if code, ok := c.parse(cmd, args, 0); !ok {
		return serveFlags{}, code, false
	}
	f := serveFlags{dir: *cmd.dir, proxyListen: *proxyListen, apiListen: *apiListen, unlockHint: *unlockHint, backupKeep: *backupKeep}
	for _, d := range []struct {
		name string
		text string
		out  *time.Duration
	}{{"-max-session", *maxSession, &f.maxSession}, {"-max-self", *maxSelf, &f.maxSelf}} {
		v, err := time.ParseDuration(d.text)
		if err != nil || v < minLeaseLimit || v > maxLeaseLimit {
			return serveFlags{}, usage(c.e, "invalid "+d.name+" (want a duration from 1m to 720h, such as 24h)", serveSyntax), false
		}
		*d.out = v
	}
	if f.backupKeep < 1 || f.backupKeep > maxBackupKeep {
		return serveFlags{}, usage(c.e, fmt.Sprintf("invalid -backup-keep (want 1 to %d)", maxBackupKeep), serveSyntax), false
	}
	for _, l := range []struct{ name, addr string }{{"-proxy-listen", f.proxyListen}, {"-api-listen", f.apiListen}} {
		if _, _, err := net.SplitHostPort(l.addr); err != nil {
			return serveFlags{}, usage(c.e, "invalid "+l.name+" address (want host:port or :port)", serveSyntax), false
		}
	}
	if f.unlockHint == "" {
		f.unlockHint = defaultUnlockHint
	}
	if len(proxyNames) == 0 {
		proxyNames = stringList{defaultProxyName}
	}
	for _, n := range proxyNames {
		// The value is not quoted: it may be a secret pasted in the
		// wrong place.
		if ca.ValidProxyName(n) != nil {
			return serveFlags{}, usage(c.e, "invalid -proxy-name (want a lowercase DNS name such as localhost, not an IP address)", serveSyntax), false
		}
	}
	slices.Sort(proxyNames)
	f.proxyNames = slices.Compact(proxyNames)
	switch {
	case *selfProxyName != "":
		// Not quoted, like -proxy-name.
		if !slices.Contains(f.proxyNames, *selfProxyName) {
			return serveFlags{}, usage(c.e, "-self-proxy-name must be one of the -proxy-name values", serveSyntax), false
		}
		f.selfProxyName = *selfProxyName
	case len(f.proxyNames) > 1:
		return serveFlags{}, usage(c.e, "several -proxy-name values: choose the one GET /v1/self publishes with -self-proxy-name", serveSyntax), false
	default:
		f.selfProxyName = f.proxyNames[0]
	}
	return f, exitOK, true
}

func (c *cli) serve(args []string) int {
	// Flags first: a usage error needs no hardening and no passphrase.
	f, code, ok := c.parseServe(args)
	if !ok {
		return code
	}
	// Before the passphrase exists in memory.
	if code, ok := c.hardened(); !ok {
		return code
	}
	// The state dir is usually a separate filesystem's mount point (a USB
	// stick on the reference deployment). Nothing is created before this
	// check, so an unmounted one leaves the root filesystem untouched.
	storeFile := filepath.Join(f.dir, "store.enc")
	if _, err := os.Stat(storeFile); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return c.fail(fmt.Errorf("store not found at %s (is its filesystem mounted?)", storeFile))
		}
		return c.fail(err)
	}
	// The store lock is held from before the store is loaded until the
	// listeners are up: an offline writer (passwd, ca init) either runs
	// before this load, or finds the lock held, or finds the admin socket
	// under the lock and refuses. No offline change can land between the
	// load and the live view. The unlock is idempotent; it runs again on
	// the early returns.
	unlockStore, err := store.Lock(storeFile)
	if err != nil {
		return c.fail(err)
	}
	defer unlockStore()
	// A serve already running is refused before the prompt: one waiting
	// for a passphrase holds the lock, which the running serve needs for
	// every save.
	adminSocket := filepath.Join(f.dir, "run", "admin.sock")
	if serving(adminSocket) {
		return c.fail(fmt.Errorf("another credenza serve is running on %s", adminSocket))
	}
	// store.Load validates the data, which also fills each grant's TTL.
	// A credenza 2 store fails here with store.ErrLegacy, whose text
	// says to run credenza migrate.
	d, pass, stale, err := c.unlockServe(storeFile)
	if err != nil {
		return c.fail(err)
	}
	if d.CA == nil {
		return c.fail(errors.New("no CA in store; run credenza ca init"))
	}
	authority, err := ca.Load([]byte(d.CA.CertPEM), []byte(d.CA.KeyPEM), c.e.now)
	if err != nil {
		return c.fail(err)
	}
	identity, err := identityKey(d)
	if err != nil {
		return c.fail(err)
	}
	auditPath := filepath.Join(f.dir, "audit.log")
	auditLog, err := audit.Open(auditPath)
	if err != nil {
		return c.fail(err)
	}
	// One logger for every line from here on, so writes to stderr from
	// the listeners' goroutines are serialized.
	errLog := log.New(c.e.stderr, "", 0)
	// net/http writes some events through the process-wide standard
	// logger, among them the first bytes of an unsolicited response on an
	// idle upstream connection, which may quote a credential. None of
	// that text reaches any output while serve runs.
	defer log.SetOutput(log.Writer())
	log.SetOutput(stdlibSink{errLog})
	warnNotAppendOnly(errLog, auditPath)
	adminLn, proxyLn, apiLn, err := c.listen(adminSocket, f.proxyListen, f.apiListen)
	if err != nil {
		auditLog.Close()
		return c.fail(err)
	}
	// From here the live state takes the lock for each save.
	unlockStore()
	proxyAddr, apiAddr := proxyLn.Addr().String(), apiLn.Addr().String()
	_, portText, _ := net.SplitHostPort(proxyAddr)
	proxyPort, _ := strconv.Atoi(portText)

	// pass is kept, not cleared: the state saves the store with it for
	// serve's whole life.
	st := state.New(storeFile, pass, d, filepath.Join(f.dir, "backup"), f.backupKeep, c.e.now)
	if stale != "" {
		if err := staleCounter(st, auditLog, errLog, stale); err != nil {
			adminLn.Close()
			proxyLn.Close()
			apiLn.Close()
			auditLog.Close()
			return c.fail(err)
		}
	}
	proxyCA, err := ensureProxyCA(st, auditLog, errLog, f.proxyNames, c.e.now)
	if err == nil {
		// Each name verified against the CA's constraint now, so a CA
		// that cannot serve one fails here and not at every handshake.
		err = checkProxyNames(proxyCA, f.proxyNames)
	}
	if err == nil {
		_, err = proxyCA.ServerLeaf(f.proxyNames)
	}
	if err != nil {
		adminLn.Close()
		proxyLn.Close()
		apiLn.Close()
		auditLog.Close()
		return c.fail(err)
	}
	live := ca.NewLive(authority)
	tokens := token.NewRegistry(c.e.now)
	renewer := refresh.New(refresh.Config{
		Secrets: func() map[string]refresh.Entry { return refresh.Entries(st.View()) },
		Secret:  func(name string) (refresh.Entry, bool) { return refresh.EntryOf(st.View(), name) },
		Rotate:  st.Rotate,
		Live:    tokens.SecretLive,
		Audit: func(ev audit.Event) {
			// The event's fields are names and fixed codes; the error
			// is the local file's. Neither holds text from a remote
			// party.
			if err := auditLog.Write(ev); err != nil {
				errLog.Printf("credenza: refresh: audit write failed for secret %s: %v", ev.Secret, err)
			}
		},
		Exchange: c.e.exchange,
		Now:      c.e.now,
		ErrorLog: errLog,
	})
	handler := proxy.New(proxy.Config{
		CA: live,
		Certificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return proxyCA.ServerLeaf(f.proxyNames)
		},
		Tokens: tokens,
		Secret: &refresh.Source{View: st.View, Manager: renewer},
		Audit:  auditLog,
		Client: func(name string) (client.Client, bool) {
			cl, ok := st.View().Clients[name]
			return cl, ok
		},
		Profile: func(secret string) (policy.Profile, bool) {
			e, ok := refresh.EntryOf(st.View(), secret)
			return e.Profile, ok
		},
		Upstream: upstreamForTest,
		Resolver: resolverForTest,
		ErrorLog: errLog,
		Now:      c.e.now,
	})
	svc := &service.Service{
		State:      st,
		Tokens:     tokens,
		Audit:      auditLog,
		CA:         live,
		Refresh:    renewer,
		MaxSession: f.maxSession,
		MaxSelf:    f.maxSelf,
		Now:        c.e.now,
	}
	apiSrv := api.New(api.Config{
		Service:    svc,
		Identity:   identity,
		ProxyPort:  proxyPort,
		ProxyName:  f.selfProxyName,
		ProxyCA:    proxyCA.CertPEM(),
		UnlockHint: f.unlockHint,
		Now:        c.e.now,
		ErrorLog:   errLog,
	})
	// Removing a client, or taking its proxy permission, closes its
	// tunnels and its API connections.
	svc.Closers = []service.ConnCloser{handler, apiSrv}
	srv := proxy.NewServer(proxyAddr, handler, errLog)

	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	failed := make(chan error, 3)
	var wg sync.WaitGroup
	wg.Go(func() { renewer.Run(ctx) })
	wg.Go(func() {
		if err := apiSrv.ServeAdmin(adminLn); !errors.Is(err, http.ErrServerClosed) {
			failed <- fmt.Errorf("admin socket: %w", err)
		}
	})
	wg.Go(func() {
		if err := apiSrv.ServeNetwork(apiLn); !errors.Is(err, http.ErrServerClosed) {
			failed <- fmt.Errorf("api: %w", err)
		}
	})
	wg.Go(func() {
		if err := srv.Serve(handler.Listener(proxyLn)); !errors.Is(err, http.ErrServerClosed) {
			failed <- fmt.Errorf("proxy: %w", err)
		}
	})
	fp := sign.Fingerprint(identity.Public().(ed25519.PublicKey))
	errLog.Printf("credenza: serving proxy on %s, api on %s (key %s), admin on %s", proxyAddr, apiAddr, fp, adminSocket)
	if c.e.ready != nil {
		c.e.ready(proxyAddr, apiAddr, adminSocket)
	}

	prune := time.NewTicker(pruneEvery)
	defer prune.Stop()
	spaceTick := time.NewTicker(spaceEvery)
	defer spaceTick.Stop()
	var space spaceWarner
	var serveErr error
wait:
	for {
		select {
		case <-c.ctx.Done():
			break wait
		case serveErr = <-failed:
			break wait
		case <-prune.C:
			// Ends the requests in flight and the WebSockets of expired
			// tokens.
			tokens.Prune()
		case <-spaceTick.C:
			space.check(errLog, auditPath, c.e.now())
		}
	}
	// Closing the unix listener removes the socket file. Hijacked tunnels
	// are not tracked by Close; their audit writes fail closed once the
	// log is closed, and process exit ends them.
	cancel()
	srv.Close()
	handler.Close()
	// An owner or client change saves the store, then writes its audit
	// line: the API requests in progress get drainTimeout to finish both
	// before the log closes. Close then ends what is left.
	drainCtx, drainCancel := context.WithTimeout(context.Background(), drainTimeout)
	apiSrv.Shutdown(drainCtx)
	drainCancel()
	apiSrv.Close()
	wg.Wait()
	// A renewal in progress may have sent the refresh token already: wait
	// for its rotation to reach the store, and for its audit line, before
	// the log closes. No renewal starts after this.
	renewer.Close()
	// The API requests have returned, unless drainTimeout cut them, and
	// the renewer loop and its renewals have returned. Hijacked tunnels
	// and proxy requests may still write to the log; those writes fail
	// once it is closed.
	if err := auditLog.Close(); err != nil && serveErr == nil {
		serveErr = fmt.Errorf("close audit log: %w", err)
	}
	if serveErr != nil {
		return c.fail(serveErr)
	}
	return exitOK
}

// stdlibSink is the output of the process-wide standard logger while
// serve runs. A line there may quote bytes a remote server sent (net/http
// logs the start of an unsolicited response on an idle connection), so
// each is replaced by the fixed line stdlibWithheld.
type stdlibSink struct{ errLog *log.Logger }

func (s stdlibSink) Write(p []byte) (int, error) {
	s.errLog.Print(stdlibWithheld)
	return len(p), nil
}

// identityKey returns the server's Ed25519 identity key from the store.
func identityKey(d *store.Data) (ed25519.PrivateKey, error) {
	if d.Identity == nil {
		return nil, errors.New("no server identity in store (a store made by credenza init has one)")
	}
	block, _ := pem.Decode([]byte(d.Identity.KeyPEM))
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("server identity in store is not a PKCS#8 PEM key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("server identity in store is not a PKCS#8 PEM key")
	}
	ed, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("server identity in store is not an Ed25519 key")
	}
	return ed, nil
}

// unlockServe reads the passphrase up to passphraseAttempts times and
// returns the store, the passphrase that opened it and why its restore
// counter does not match ("" when it does; see store.LoadChecked). An
// interrupt at the prompt or during the key derivation stops at once.
func (c *cli) unlockServe(path string) (*store.Data, []byte, string, error) {
	for attempt := 1; ; attempt++ {
		if c.ctx.Err() != nil {
			return nil, nil, "", errInterrupted
		}
		pass, err := c.prompt("passphrase: ")
		if err != nil {
			return nil, nil, "", err
		}
		d, stale, err := store.LoadChecked(path, pass)
		if c.ctx.Err() != nil {
			return nil, nil, "", errInterrupted
		}
		if err == nil {
			return d, []byte(pass), stale, nil
		}
		if !errors.Is(err, store.ErrWrongPassphrase) || attempt == passphraseAttempts {
			return nil, nil, "", err
		}
	}
}

// staleCounter handles a store whose restore counter did not match its
// counter file at start, stale being the reason from store.LoadChecked:
// the store was put back by other means than credenza restore, or the
// file is missing. Every writer is already marked for reauthorization in
// the published view. The marks are saved now with a counter that
// matches, and a "restore" deny event names the reason and the number of
// writers. A save that fails is only a warning: every later change loads
// the store from disk and finds the same mismatch, so no writer gets
// through meanwhile. The audit event must be written.
func staleCounter(st *state.State, auditLog *audit.Log, errLog *log.Logger, stale string) error {
	writers := len(st.View().Writers)
	if _, err := st.Apply(func(*store.Data) error { return nil }); err != nil {
		errLog.Printf("credenza: warning: the store's restore counter is %s; saving the reauthorization marks failed: %v", stale, err)
	}
	errLog.Printf("credenza: warning: %s", staleText(stale, writers))
	if err := auditLog.Write(staleEvent(stale, writers)); err != nil {
		return fmt.Errorf("restore counter %s, but its audit event was not written: %w", stale, err)
	}
	return nil
}

// listen opens the admin socket and the proxy and API listeners. The
// caller holds the store lock, which covers the socket's stale check, so
// two serves cannot both decide the socket is stale; a running serve is
// refused by that check.
func (c *cli) listen(adminSocket, proxyAddr, apiAddr string) (adminLn, proxyLn, apiLn net.Listener, err error) {
	// A Ctrl-C after the last prompt still stops before listening.
	if c.ctx.Err() != nil {
		return nil, nil, nil, errInterrupted
	}
	adminLn, err = listenUnix(adminSocket)
	if err != nil {
		return nil, nil, nil, err
	}
	proxyLn, err = net.Listen("tcp", proxyAddr)
	if err != nil {
		adminLn.Close()
		return nil, nil, nil, err
	}
	apiLn, err = net.Listen("tcp", apiAddr)
	if err != nil {
		adminLn.Close()
		proxyLn.Close()
		return nil, nil, nil, err
	}
	return adminLn, proxyLn, apiLn, nil
}

// listenUnix creates the socket directory with mode 0700 and listens on
// path with mode 0600: the file permissions are the admin API's
// authentication. A socket left at path by a serve that died is removed;
// a socket that still answers means another serve runs, and listenUnix
// fails. The parent of the socket directory must exist: nothing above it
// is created, so a missing state directory is not recreated.
func listenUnix(path string) (net.Listener, error) {
	dir := filepath.Dir(path)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("socket directory %s is not a directory", dir)
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		return nil, fmt.Errorf("socket directory %s has mode %04o, want 0700", dir, perm)
	}
	if err := removeStale(path); err != nil {
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// removeStale removes a socket at path that refuses connections. It
// leaves anything else in place and returns an error for it.
func removeStale(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSocket == 0 {
		return fmt.Errorf("%s exists and is not a socket", path)
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		conn.Close()
		return fmt.Errorf("another credenza serve is running on %s", path)
	}
	// Treat only a refused connection as stale. On Linux a live server
	// with a full backlog gives EAGAIN, not ECONNREFUSED; darwin and
	// FreeBSD refuse in that case too, which needs a stopped serve.
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("check socket %s: %w", path, err)
	}
	return os.Remove(path)
}

// serving reports whether a serve answers on the admin socket at path.
func serving(path string) bool {
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
