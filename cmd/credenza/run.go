// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/dantoac/credenza/internal/apiclient"
	"github.com/dantoac/credenza/internal/policy"
)

const runSyntax = "credenza run [-config <file>] [-scope <scope>] -- <command> [args...]"

// revokeTimeout bounds the revocation of the lease when the command
// ends; requestTimeout bounds the lease and CA requests, which signals do
// not cancel.
const (
	revokeTimeout  = 10 * time.Second
	requestTimeout = 60 * time.Second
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

// fixedVars are the variables run sets itself; no token may use them.
var fixedVars = []string{"HTTPS_PROXY", "https_proxy", "NO_PROXY", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO", "CODEX_CA_CERTIFICATE", "SSL_CERT_FILE"}

// proxyVars are dropped from the inherited environment: run sets the
// proxy itself.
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
// proxy and the credenza CA in the environment. When the command ends it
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
	api, err := apiclient.New(cfg)
	if err != nil {
		return c.fail(err)
	}

	// A signal does not cancel the requests: a lease the server created
	// is always read, so it can be revoked. A signal caught meanwhile ends
	// run before the command starts.
	reqCtx, cancel := context.WithTimeout(context.WithoutCancel(c.ctx), requestTimeout)
	defer cancel()
	var l mintedLease
	req := map[string]any{"scope": *scope, "presenters": []string{}}
	if err := api.Do(reqCtx, "POST", "/v1/leases", req, &l); err != nil {
		return c.fail(err)
	}
	if !leaseID.MatchString(l.Lease) {
		return c.fail(errors.New("the credenza answered a lease without a valid id"))
	}
	defer c.revoke(api, l.Lease)

	dir, err := os.MkdirTemp("", "credenza-run-")
	if err != nil {
		return c.fail(err)
	}
	defer os.RemoveAll(dir)

	var caPEM []byte
	if err := api.Do(reqCtx, "GET", "/v1/ca", nil, &caPEM); err != nil {
		return c.fail(err)
	}
	caFile, bundleFile, roots, err := writeCA(dir, caPEM, os.Getenv("SSL_CERT_FILE"))
	if err != nil {
		return c.fail(err)
	}
	if !roots {
		fmt.Fprintf(c.e.stderr, "credenza: note: no system CA bundle found; bundle.pem holds only the credenza CA\n")
	}
	childEnv, err := agentEnv(os.Environ(), cfg, l, caFile, bundleFile)
	if err != nil {
		return c.fail(err)
	}
	c.noteLocalLogins(l.LocalLogin)

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = childEnv
	cmd.Stdin, cmd.Stdout, cmd.Stderr = c.e.stdin, c.e.stdout, c.e.stderr
	// A signal that came before the command started ends run here.
	beforeLaunch(sigs)
	select {
	case s := <-sigs:
		fmt.Fprintf(c.e.stderr, "credenza: interrupted\n")
		return 128 + signalNumber(s)
	default:
	}
	if err := cmd.Start(); err != nil {
		return c.startFailed(err)
	}
	stopForward := make(chan struct{})
	forwarded := make(chan struct{})
	go func() {
		defer close(forwarded)
		forwardLoop(sigs, stopForward, inForeground, func(s os.Signal) { cmd.Process.Signal(s) })
	}()
	cmd.Wait()
	close(stopForward)
	<-forwarded
	return exitCode(cmd.ProcessState)
}

// forwardSignal reports whether run passes s on to the command. A
// terminal sends SIGINT and SIGQUIT to its whole foreground group, the
// command included, so run passes them on only when it is not in that
// group; SIGTERM and SIGHUP always.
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

// writeCA writes ca.pem, the credenza CA, and bundle.pem, the system
// roots followed by the CA, in dir, both mode 0600. The roots are the
// first that exist of inherited (an SSL_CERT_FILE, may be empty) and
// systemRoots; roots is false when none does.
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
			return "", "", false, err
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
// variables, the lease's unset names and every name run sets, then the
// proxy with the client's credentials, the CA files and one variable per
// token. Its errors never carry a value.
func agentEnv(base []string, cfg *apiclient.Config, l mintedLease, caFile, bundleFile string) ([]string, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, errors.New("client configuration has no valid URL")
	}
	proxy := (&url.URL{
		Scheme: "http",
		User:   url.UserPassword(cfg.Name, cfg.ProxySecret),
		Host:   net.JoinHostPort(u.Hostname(), strconv.Itoa(cfg.ProxyPort)),
	}).String()
	// In the order of fixedVars.
	set := [][2]string{
		{"HTTPS_PROXY", proxy},
		{"https_proxy", proxy},
		{"NO_PROXY", "localhost,127.0.0.1,::1"},
		{"NODE_EXTRA_CA_CERTS", caFile},
		{"GIT_SSL_CAINFO", bundleFile},
		{"CODEX_CA_CERTIFICATE", bundleFile},
		{"SSL_CERT_FILE", bundleFile},
	}
	for _, t := range l.Tokens {
		if !envName.MatchString(t.Env) {
			return nil, fmt.Errorf("the credenza answered a token for %q, which is not a variable name", printableName(t.Env))
		}
		// The name is checked above, so it is safe to print.
		if slices.Contains(fixedVars, t.Env) {
			return nil, fmt.Errorf("the credenza answered a token for %s, which run sets itself", t.Env)
		}
		if slices.ContainsFunc(set[len(fixedVars):], func(kv [2]string) bool { return kv[0] == t.Env }) {
			return nil, fmt.Errorf("the credenza answered two tokens for %s", t.Env)
		}
		set = append(set, [2]string{t.Env, t.Token})
	}
	drop := slices.Concat(proxyVars, l.Unset)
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
