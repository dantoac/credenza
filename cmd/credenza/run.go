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
)

const runSyntax = "credenza run [-config <file>] [-scope <scope>] -- <command> [args...]"

// revokeTimeout bounds the revocation of the lease when the command ends.
const revokeTimeout = 10 * time.Second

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

// forwardedSignals reach run and are passed on to the command.
var forwardedSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}

// proxyVars are dropped from the inherited environment: run sets the
// proxy itself.
var proxyVars = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"}

// systemRoots are the system CA bundles bundle.pem starts with, the
// first that exists: macOS and the BSDs, Debian and its kin, Fedora and
// its kin.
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

	var l mintedLease
	req := map[string]any{"scope": *scope, "presenters": []string{}}
	if err := api.Do(c.ctx, "POST", "/v1/leases", req, &l); err != nil {
		return c.fail(c.interrupted(err))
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
	if err := api.Do(c.ctx, "GET", "/v1/ca", nil, &caPEM); err != nil {
		return c.fail(c.interrupted(err))
	}
	caFile, bundleFile, err := writeCA(dir, caPEM)
	if err != nil {
		return c.fail(err)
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
	select {
	case s := <-sigs:
		fmt.Fprintf(c.e.stderr, "credenza: interrupted\n")
		return 128 + signalNumber(s)
	default:
	}
	if err := cmd.Start(); err != nil {
		return c.fail(err)
	}
	stopForward := make(chan struct{})
	forwarded := make(chan struct{})
	go func() {
		defer close(forwarded)
		for {
			select {
			case s := <-sigs:
				cmd.Process.Signal(s)
			case <-stopForward:
				return
			}
		}
	}()
	cmd.Wait()
	close(stopForward)
	<-forwarded
	return exitCode(cmd.ProcessState)
}

// revoke deletes the lease with a fresh context, so it runs even when
// run's own context ended. A failure is reported; it does not change the
// exit code.
func (c *cli) revoke(api *apiclient.Client, id string) {
	ctx, cancel := context.WithTimeout(context.Background(), revokeTimeout)
	defer cancel()
	if err := api.Do(ctx, "DELETE", "/v1/leases/"+id, nil, nil); err != nil {
		msg := strings.NewReplacer("\r", " ", "\n", " ").Replace(err.Error())
		fmt.Fprintf(c.e.stderr, "credenza: warning: could not revoke lease %s; its tokens stay valid until they expire: %s\n", id, msg)
	}
}

// writeCA writes ca.pem, the credenza CA, and bundle.pem, the system
// roots followed by the CA, in dir, both mode 0600.
func writeCA(dir string, caPEM []byte) (caFile, bundleFile string, err error) {
	if b, _ := pem.Decode(caPEM); b == nil || b.Type != "CERTIFICATE" {
		return "", "", errors.New("the credenza CA is not a PEM certificate")
	}
	var bundle []byte
	for _, p := range systemRoots {
		roots, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", "", err
		}
		bundle = roots
		break
	}
	if len(bundle) > 0 && bundle[len(bundle)-1] != '\n' {
		bundle = append(bundle, '\n')
	}
	bundle = append(bundle, caPEM...)
	caFile = filepath.Join(dir, "ca.pem")
	bundleFile = filepath.Join(dir, "bundle.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(bundleFile, bundle, 0o600); err != nil {
		return "", "", err
	}
	return caFile, bundleFile, nil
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
		rest, ok := strings.CutPrefix(p, "~/")
		if !ok || strings.ContainsFunc(rest, unicode.IsControl) {
			continue
		}
		full := filepath.Join(home, rest)
		if _, err := os.Lstat(full); err == nil {
			fmt.Fprintf(c.e.stderr, "credenza: note: %s holds a local login; an agent started without credenza run would use it\n", full)
		}
	}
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
