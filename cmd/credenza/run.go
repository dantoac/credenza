// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/dantoac/credenza/v4/internal/apiclient"
	"github.com/dantoac/credenza/v4/internal/policy"
)

const runSyntax = "credenza run [-config <file>] [-scope <scope>] -- <command> [args...]"

// revokeTimeout bounds the revocation of the lease when the command
// ends; requestTimeout bounds the lease request; preflightTimeout bounds
// the CA request and the proxy handshake together; signalGrace is how
// long they may still take once a signal is caught.
const (
	revokeTimeout    = 10 * time.Second
	requestTimeout   = 60 * time.Second
	preflightTimeout = 20 * time.Second
	signalGrace      = 2 * time.Second
)

// issued is one token of a lease: the env it is exported as, its value,
// and the public description of its secret (type, and profile and meta
// for a renewable one).
type issued struct {
	Env     string            `json:"env"`
	Token   string            `json:"token"`
	Type    string            `json:"type"`
	Profile string            `json:"profile,omitempty"`
	Meta    map[string]string `json:"meta,omitempty"`
}

// mintedLease is the answer of POST /v1/leases that run uses.
type mintedLease struct {
	Lease      string   `json:"lease"`
	Tokens     []issued `json:"tokens"`
	Unset      []string `json:"unset"`
	LocalLogin []string `json:"local_login"`
}

// forwardedSignals reach run and are passed on to the command, under
// the rule of forwardSignal.
var forwardedSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}

// inForeground reports whether run is in the foreground process group of
// its controlling terminal. Tests replace it.
var inForeground = terminalForeground

// beforeLaunch is called just before the check for a signal caught
// before the command starts. Tests use it to send one.
var beforeLaunch = func(chan<- os.Signal) {}

// fetchCA asks the CAs as raw PEM: the credenza CA, then the proxy CA.
// Tests replace it.
var fetchCA = func(ctx context.Context, api *apiclient.Client) ([]byte, error) {
	var b []byte
	err := api.Do(ctx, "GET", "/v1/ca", nil, &b)
	return b, err
}

// askLease asks the lease of POST /v1/leases. Tests replace it.
var askLease = func(ctx context.Context, api *apiclient.Client, req any, l *mintedLease) error {
	return api.Do(ctx, "POST", "/v1/leases", req, l)
}

// fixedVars are the variables run sets itself; no token may use them.
var fixedVars = []string{"HTTPS_PROXY", "https_proxy", "NO_PROXY", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO", "GIT_PROXY_SSL_CAINFO", "CODEX_CA_CERTIFICATE", "SSL_CERT_FILE"}

// proxyVars are dropped from the inherited environment: run sets the
// proxy itself. No token may use them either.
var proxyVars = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"}

// systemRoots are the system CA bundles bundle.pem starts with, the
// first that exists: macOS and the BSDs, Debian and its kin, Fedora and
// its kin. An inherited SSL_CERT_FILE comes before them.
var systemRoots = []string{"/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"}

var (
	envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	leaseID = regexp.MustCompile(`^ls_[A-Za-z0-9_-]+$`)
)

// runAgent asks a lease of the scope (or of the client's default scope)
// for this client itself, and runs the command with its tokens, the
// proxy (https, verified first with a handshake) and the credenza and
// proxy CAs in the environment. When the command ends it
// revokes the lease, removes the temporary CA files and exits with the
// command's code. No token and no proxy secret is ever written to stdout
// or stderr.
func (c *cli) runAgent(args []string) int {
	fset := flag.NewFlagSet("run", flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	config := fset.String("config", "", "client configuration file; default $CREDENZA_CONFIG or credenza/client.json in the user configuration directory")
	scope := fset.String("scope", "", "scope to ask tokens of; default the client's default scope")
	if err := fset.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(c.e.stderr, "usage: %s\n", runSyntax)
			return exitOK
		}
		return usage(c.e, "unknown flag or bad flag value", runSyntax)
	}
	argv := fset.Args()
	if len(argv) == 0 {
		return usage(c.e, "missing command", runSyntax)
	}

	// Caught from here on: a signal no longer ends run before it revokes
	// the lease and removes its files.
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, forwardedSignals...)
	defer signal.Stop(sigs)

	path := *config
	if path == "" {
		p, err := apiclient.DefaultConfigPath()
		if err != nil {
			return c.fail(err)
		}
		path = p
	}
	cfg, err := apiclient.LoadConfig(path)
	if err != nil {
		return c.fail(err)
	}
	if cfg.Name == "" || cfg.ProxySecret == "" || cfg.ProxyPort <= 0 {
		return c.fail(fmt.Errorf("client configuration %s has no proxy access; enroll again or ask the owner for the proxy permission", path))
	}
	// The proxy is reached by the name the credenza published or, when it
	// published none, by the host of its URL; its certificate names DNS
	// names only.
	proxyHost, err := proxyHostFor(cfg)
	if err != nil {
		return c.fail(err)
	}
	api, err := apiclient.New(cfg)
	if err != nil {
		return c.fail(err)
	}

	// A signal does not cancel the requests at once: a lease the server
	// created is read, so it can be revoked. Once a signal is caught they
	// get signalGrace more (sigCtx ends), then run ends before the command
	// starts.
	sigCtx, cancel := context.WithCancel(context.WithoutCancel(c.ctx))
	defer cancel()
	w := watchSignals(sigs, cancel, signalGrace)
	defer w.end()

	// The CAs and the proxy are checked before the lease is asked, so a
	// proxy that cannot prove its name costs no mint and no revoke. They
	// have their own short deadline: the lease gets its full budget after.
	preCtx, preCancel := context.WithTimeout(sigCtx, preflightTimeout)
	defer preCancel()
	caPEM, err := fetchCA(preCtx, api)
	if s := w.caught(); s != nil {
		return c.signaled(s)
	}
	if err != nil {
		return c.fail(err)
	}
	proxyRoots, err := proxyCAPool(caPEM)
	if err != nil {
		return c.fail(err)
	}
	// A proxy that cannot prove the name fails here, with a message that
	// says what to do, not in the command with a client's own error.
	err = checkProxy(preCtx, proxyHost, cfg.ProxyPort, proxyRoots)
	preCancel()
	if s := w.caught(); s != nil {
		return c.signaled(s)
	}
	if err != nil {
		return c.fail(err)
	}

	leaseCtx, leaseCancel := context.WithTimeout(sigCtx, requestTimeout)
	defer leaseCancel()
	var l mintedLease
	req := map[string]any{"scope": *scope, "presenters": []string{}}
	err = askLease(leaseCtx, api, req, &l)
	if err == nil && leaseID.MatchString(l.Lease) {
		defer c.revoke(api, l.Lease)
	}
	if s := w.caught(); s != nil {
		return c.signaled(s)
	}
	if err != nil {
		return c.fail(err)
	}
	if !leaseID.MatchString(l.Lease) {
		return c.fail(errors.New("the credenza answered a lease without a valid id"))
	}

	dir, err := os.MkdirTemp("", "credenza-run-")
	if err != nil {
		return c.fail(err)
	}
	defer os.RemoveAll(dir)

	caFile, bundleFile, roots, err := writeCA(dir, caPEM, os.Getenv("SSL_CERT_FILE"))
	if err != nil {
		return c.fail(err)
	}
	if !roots {
		fmt.Fprintf(c.e.stderr, "credenza: note: no system CA bundle found; bundle.pem holds only the credenza and proxy CAs\n")
	}
	// An unknown home only means no Codex configuration is linked.
	home, _ := os.UserHomeDir()
	note := func(msg string) { fmt.Fprintf(c.e.stderr, "credenza: note: %s\n", msg) }
	ad, err := prepareAdapters(dir, l.Tokens, argv[0], time.Now(), os.Getenv, home, note)
	if err != nil {
		return c.fail(err)
	}
	childEnv, err := agentEnv(os.Environ(), cfg, proxyHost, l, caFile, bundleFile, ad)
	if err != nil {
		return c.fail(err)
	}
	c.noteLocalLogins(l.LocalLogin)

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = childEnv
	cmd.Stdin, cmd.Stdout, cmd.Stderr = c.e.stdin, c.e.stdout, c.e.stderr
	// A signal that came before the command started ends run here.
	if s := w.end(); s != nil {
		return c.signaled(s)
	}
	beforeLaunch(sigs)
	// A SIGINT or SIGQUIT the terminal sends between this check and the
	// start is not passed on by forwardLoop when run is in the foreground
	// group, though the command did not exist yet to get it from the
	// terminal. The window is a few microseconds and the user can press
	// the key again; accepted.
	select {
	case s := <-sigs:
		return c.signaled(s)
	default:
	}
	if err := cmd.Start(); err != nil {
		return c.startFailed(err)
	}
	stopForward := make(chan struct{})
	forwarded := make(chan struct{})
	go func() {
		defer close(forwarded)
		foreground := func() bool { return inForeground() && sameGroup(cmd.Process.Pid) }
		forwardLoop(sigs, stopForward, foreground, func(s os.Signal) { cmd.Process.Signal(s) })
	}()
	cmd.Wait()
	close(stopForward)
	<-forwarded
	return exitCode(cmd.ProcessState)
}

// forwardSignal reports whether run passes s on to the command. A
// terminal sends SIGINT and SIGQUIT to its whole foreground group, so run
// passes them on only when foreground is false: run is not in that
// group, or the command left run's group; SIGTERM and SIGHUP always.
func forwardSignal(s os.Signal, foreground func() bool) bool {
	if s == os.Interrupt || s == syscall.SIGQUIT {
		return !foreground()
	}
	return true
}

// forwardLoop passes each signal of sigs that forwardSignal allows to
// send, until stop is closed.
func forwardLoop(sigs <-chan os.Signal, stop <-chan struct{}, foreground func() bool, send func(os.Signal)) {
	for {
		select {
		case s := <-sigs:
			if forwardSignal(s, foreground) {
				send(s)
			}
		case <-stop:
			return
		}
	}
}

// sameGroup reports whether process pid is in run's process group. When
// its group cannot be read run treats it as another group and passes the
// signal on.
func sameGroup(pid int) bool {
	g, err := syscall.Getpgid(pid)
	return err == nil && g == syscall.Getpgrp()
}

// signalWatch holds the first signal caught while run waits on the
// credenza, before the command starts.
type signalWatch struct {
	mu   sync.Mutex
	sig  os.Signal
	stop chan struct{}
	done chan struct{}
	once sync.Once
}

// watchSignals reads sigs until end is called; on the first signal it
// calls cancel after grace, so a request in flight ends.
func watchSignals(sigs <-chan os.Signal, cancel func(), grace time.Duration) *signalWatch {
	w := &signalWatch{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(w.done)
		select {
		case s := <-sigs:
			w.mu.Lock()
			w.sig = s
			w.mu.Unlock()
			t := time.AfterFunc(grace, cancel)
			<-w.stop
			t.Stop()
		case <-w.stop:
		}
	}()
	return w
}

// caught is the signal caught so far, or nil.
func (w *signalWatch) caught() os.Signal {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sig
}

// end stops the watch, after which signals stay in sigs, and returns the
// signal caught, or nil. It may be called more than once.
func (w *signalWatch) end() os.Signal {
	w.once.Do(func() { close(w.stop) })
	<-w.done
	return w.caught()
}

// signaled ends run for signal s caught before the command started.
func (c *cli) signaled(s os.Signal) int {
	fmt.Fprintf(c.e.stderr, "credenza: interrupted\n")
	return 128 + signalNumber(s)
}

// startFailed reports a command that did not start, with a shell's exit
// codes: 127 when it is not found, 126 when it cannot be executed. The
// messages are fixed: the command line may hold a value pasted in the
// wrong place.
func (c *cli) startFailed(err error) int {
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(c.e.stderr, "credenza: command not found\n")
		return 127
	}
	if errors.Is(err, fs.ErrPermission) {
		fmt.Fprintf(c.e.stderr, "credenza: command is not executable\n")
		return 126
	}
	fmt.Fprintf(c.e.stderr, "credenza: the command could not be started\n")
	return 126
}

// revoke deletes the lease with a fresh context, so it runs even when
// run's own context ended. A failure is reported; it does not change the
// exit code.
func (c *cli) revoke(api *apiclient.Client, id string) {
	ctx, cancel := context.WithTimeout(context.Background(), revokeTimeout)
	defer cancel()
	if err := api.Do(ctx, "DELETE", "/v1/leases/"+id, nil, nil); err != nil {
		msg := oneLine(err)
		fmt.Fprintf(c.e.stderr, "credenza: warning: could not revoke lease %s; its tokens stay valid until they expire: %s\n", id, msg)
	}
}

// proxyHostFor is the name run reaches the proxy by: the one the credenza
// published, else the host of its URL.
func proxyHostFor(cfg *apiclient.Config) (string, error) {
	if cfg.ProxyName != "" {
		return cfg.ProxyName, nil
	}
	return proxyHostOf(cfg.URL)
}

// proxyHostOf is the host of the credenza URL raw. An IP address is
// refused: the proxy certificate holds DNS names only.
func proxyHostOf(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("client configuration has no valid URL")
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		return "", fmt.Errorf("the proxy needs a DNS name; enroll with a name, not %s", ip)
	}
	return host, nil
}

// proxyCAPool is a pool holding the proxy CA, the last of the
// certificates the credenza answered after its own CA.
func proxyCAPool(caPEM []byte) (*x509.CertPool, error) {
	var certs []*x509.Certificate
	for rest := caPEM; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if b.Type != "CERTIFICATE" || err != nil {
			return nil, errors.New("the credenza answered a CA that is not a PEM certificate")
		}
		certs = append(certs, cert)
	}
	if len(certs) < 2 {
		return nil, errors.New("the credenza answered no proxy CA; update credenza on the credenza host")
	}
	pool := x509.NewCertPool()
	pool.AddCert(certs[len(certs)-1])
	return pool, nil
}

// errNotCovered is checkProxy's error for a proxy certificate from the
// proxy CA that does not name the host.
var errNotCovered = errors.New("the proxy certificate does not cover the host")

// checkProxy runs a TLS handshake with the proxy at host:port that
// verifies its certificate for host against roots, as the command's
// clients will. The chain is verified first and the name after, so that
// only a certificate from the proxy CA for other names gets the advice to
// change -proxy-name: another TLS server on the port, or a validity error
// (a clock far off), gets the second message. Its errors are fixed text
// and the host, never the handshake error, which may quote what the peer
// sent.
func checkProxy(ctx context.Context, host string, port int, roots *x509.CertPool) error {
	d := tls.Dialer{Config: &tls.Config{
		ServerName: host, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
		// Only Go's built-in check is off: VerifyConnection runs on every
		// handshake and does the full verification (chain against the
		// proxy CA alone, then the name), and the connection carries no
		// data. Never remove VerifyConnection while this is set;
		// TestRunProxyOtherServer fails if the verification is gone.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyProxy(cs.PeerCertificates, host, roots)
		},
	}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err == nil {
		conn.Close()
		return nil
	}
	name := printableName(host)
	if errors.Is(err, errNotCovered) {
		return fmt.Errorf("the proxy certificate does not cover %s; run serve with -proxy-name %s", name, name)
	}
	return fmt.Errorf("the proxy at %s did not complete a TLS handshake", net.JoinHostPort(name, strconv.Itoa(port)))
}

// verifyProxy verifies the proxy's chain against roots for server
// authentication, then that the leaf names host (errNotCovered).
func verifyProxy(certs []*x509.Certificate, host string, roots *x509.CertPool) error {
	if len(certs) == 0 {
		return errors.New("the proxy sent no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if _, err := certs[0].Verify(opts); err != nil {
		return err
	}
	if certs[0].VerifyHostname(host) != nil {
		return errNotCovered
	}
	return nil
}

// writeCA writes ca.pem, the credenza CA and the proxy CA, and
// bundle.pem, the system roots followed by both, in dir, both mode 0600. The roots are the
// first regular file that can be read of inherited (an SSL_CERT_FILE, may
// be empty) and systemRoots; any other is skipped, whatever the error, so
// no error text naming it is printed. roots is false when none can.
func writeCA(dir string, caPEM []byte, inherited string) (caFile, bundleFile string, roots bool, err error) {
	if b, _ := pem.Decode(caPEM); b == nil || b.Type != "CERTIFICATE" {
		return "", "", false, errors.New("the credenza CA is not a PEM certificate")
	}
	candidates := systemRoots
	if inherited != "" {
		candidates = append([]string{inherited}, systemRoots...)
	}
	var bundle []byte
	for _, p := range candidates {
		if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		bundle, roots = b, true
		break
	}
	if len(bundle) > 0 && bundle[len(bundle)-1] != '\n' {
		bundle = append(bundle, '\n')
	}
	bundle = append(bundle, caPEM...)
	caFile = filepath.Join(dir, "ca.pem")
	bundleFile = filepath.Join(dir, "bundle.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		return "", "", false, err
	}
	if err := os.WriteFile(bundleFile, bundle, 0o600); err != nil {
		return "", "", false, err
	}
	return caFile, bundleFile, roots, nil
}

// agentEnv is the command's environment: base without the proxy
// variables, the lease's and the adapters' unset names and every name run
// sets, then the proxy at proxyHost (the host run checked) with the
// client's credentials, the CA files, what the adapters set and one
// variable per token no adapter took. Its errors never carry a value.
func agentEnv(base []string, cfg *apiclient.Config, proxyHost string, l mintedLease, caFile, bundleFile string, ad adapted) ([]string, error) {
	proxy := (&url.URL{
		Scheme: "https",
		User:   url.UserPassword(cfg.Name, cfg.ProxySecret),
		Host:   net.JoinHostPort(proxyHost, strconv.Itoa(cfg.ProxyPort)),
	}).String()
	set := [][2]string{
		{"HTTPS_PROXY", proxy},
		{"https_proxy", proxy},
		{"NO_PROXY", "localhost,127.0.0.1,::1"},
		{"NODE_EXTRA_CA_CERTS", caFile},
		{"GIT_SSL_CAINFO", bundleFile},
		// git verifies an https proxy with its own setting.
		{"GIT_PROXY_SSL_CAINFO", caFile},
		{"CODEX_CA_CERTIFICATE", bundleFile},
		{"SSL_CERT_FILE", bundleFile},
	}
	// taken says why a name cannot hold a token: what run does with it,
	// or "" for the env of a token already seen.
	taken := map[string]string{}
	for _, n := range l.Unset {
		taken[n] = "which the lease unsets"
	}
	for _, n := range ad.unset {
		taken[n] = "which the " + ad.by[n] + " adapter unsets"
	}
	for n := range ad.set {
		taken[n] = "which the " + ad.by[n] + " adapter sets"
	}
	for _, n := range proxyVars {
		taken[n] = "which run removes"
	}
	for _, n := range fixedVars {
		taken[n] = "which run sets itself"
	}
	for _, t := range l.Tokens {
		if err := checkEnvName(t.Env); err != nil {
			return nil, err
		}
		// A token an adapter took is not exported: only two tokens for
		// one name are refused for it.
		if ad.took[t.Env] {
			if why, ok := taken[t.Env]; ok && why == "" {
				return nil, fmt.Errorf("the credenza answered two tokens for %s", t.Env)
			}
			taken[t.Env] = ""
			continue
		}
		// The name is checked above, so it is safe to print.
		if why, ok := taken[t.Env]; ok {
			if why == "" {
				return nil, fmt.Errorf("the credenza answered two tokens for %s", t.Env)
			}
			return nil, fmt.Errorf("the credenza answered a token for %s, %s", t.Env, why)
		}
		taken[t.Env] = ""
		set = append(set, [2]string{t.Env, t.Token})
	}
	for _, n := range slices.Sorted(maps.Keys(ad.set)) {
		set = append(set, [2]string{n, ad.set[n]})
	}
	// An inherited value of a token an adapter took is dropped too: the
	// command sees no variable of that token.
	drop := slices.Concat(proxyVars, l.Unset, ad.unset, slices.Collect(maps.Keys(ad.took)))
	for _, kv := range set {
		drop = append(drop, kv[0])
	}
	env := make([]string, 0, len(base)+len(set))
	for _, kv := range base {
		name, _, _ := strings.Cut(kv, "=")
		if !slices.Contains(drop, name) {
			env = append(env, kv)
		}
	}
	for _, kv := range set {
		env = append(env, kv[0]+"="+kv[1])
	}
	return env, nil
}

// noteLocalLogins says which local login files of the lease exist: an
// agent started without credenza run would use them.
func (c *cli) noteLocalLogins(paths []string) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return
	}
	for _, p := range paths {
		// The scope grammar's rule again, and printable characters only.
		if !policy.ValidLocalLogin(p) || strings.ContainsFunc(p, func(r rune) bool { return !unicode.IsPrint(r) }) {
			continue
		}
		full := filepath.Join(home, strings.TrimPrefix(p, "~/"))
		if _, err := os.Lstat(full); err == nil {
			fmt.Fprintf(c.e.stderr, "credenza: note: %s holds a local login; an agent started without credenza run would use it\n", full)
		}
	}
}

// oneLine is err's text on one line, as c.fail prints it.
func oneLine(err error) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(err.Error())
}

// printableName bounds and cleans a name sent by the server for an error.
func printableName(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// exitCode is the command's exit code, or 128 plus the signal that ended
// it.
func exitCode(ps *os.ProcessState) int {
	if ps == nil {
		return exitErr
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ps.ExitCode()
}

func signalNumber(s os.Signal) int {
	if n, ok := s.(syscall.Signal); ok {
		return int(n)
	}
	return 1
}
