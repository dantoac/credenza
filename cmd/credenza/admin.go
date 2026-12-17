// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/dantoac/credenza/v4/internal/ca"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/service"
	"github.com/dantoac/credenza/v4/internal/store"
)

const minPassphrase = 12

var errInterrupted = errors.New("interrupted")

// cli runs the store management commands for one process.
type cli struct {
	ctx context.Context
	e   env
}

// command is one subcommand's flag set; every subcommand takes -dir.
type command struct {
	fs     *flag.FlagSet
	dir    *string
	syntax string
}

func newCommand(name, syntax string) *command {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	// The flag package prints its error and the usage on separate lines;
	// usage() prints both on one.
	fs.SetOutput(io.Discard)
	return &command{fs: fs, dir: fs.String("dir", defaultDir, "state directory"), syntax: syntax}
}

// parse parses args and checks that exactly nargs positional arguments
// remain; a negative nargs leaves the count to the caller (see args).
// When ok is false the caller returns code.
func (c *cli) parse(cmd *command, args []string, nargs int) (code int, ok bool) {
	if err := cmd.fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(c.e.stderr, "usage: %s\n", cmd.syntax)
			return exitOK, false
		}
		// The flag package's error quotes the flag, which may be a value
		// pasted in the wrong place.
		return usage(c.e, "unknown flag or bad flag value", cmd.syntax), false
	}
	if nargs < 0 {
		return exitOK, true
	}
	return c.args(cmd, nargs)
}

// args checks that exactly nargs positional arguments remain after a
// parse of cmd. When ok is false the caller returns code.
func (c *cli) args(cmd *command, nargs int) (code int, ok bool) {
	if n := cmd.fs.NArg(); n != nargs {
		for _, a := range cmd.fs.Args() {
			if strings.HasPrefix(a, "-") {
				return usage(c.e, "flags go before the arguments", cmd.syntax), false
			}
		}
		return usage(c.e, fmt.Sprintf("want %d argument(s), got %d", nargs, n), cmd.syntax), false
	}
	return exitOK, true
}

// fail prints err as one line and returns exitErr.
func (c *cli) fail(err error) int {
	fmt.Fprintf(c.e.stderr, "credenza: %s\n", oneLine(err))
	return exitErr
}

func (c *cli) done(format string, a ...any) int {
	fmt.Fprintf(c.e.stderr, "credenza: "+format+"\n", a...)
	return exitOK
}

// prompt reads one hidden line. Any sign of cancellation becomes
// errInterrupted, so the caller stops before touching the disk.
func (c *cli) prompt(text string) (string, error) {
	s, err := c.e.readSecret(c.ctx, text)
	if err != nil {
		if c.ctx.Err() != nil || errors.Is(err, context.Canceled) {
			return "", errInterrupted
		}
		return "", err
	}
	return s, nil
}

// newPassphrase reads a new passphrase twice.
func (c *cli) newPassphrase(first, again string) (string, error) {
	p, err := c.prompt(first)
	if err != nil {
		return "", err
	}
	if len(p) < minPassphrase {
		return "", fmt.Errorf("passphrase must be at least %d bytes", minPassphrase)
	}
	q, err := c.prompt(again)
	if err != nil {
		return "", err
	}
	if p != q {
		return "", errors.New("passphrases do not match")
	}
	return p, nil
}

// storePath returns <dir>/store.enc after checking that it exists, so a
// missing store fails before any prompt.
func storePath(dir string) (string, error) {
	p := filepath.Join(dir, "store.enc")
	if _, err := os.Stat(p); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("no store at %s; run credenza init", p)
		}
		return "", err
	}
	return p, nil
}

// unlock reads the passphrase with text as the prompt and loads the store.
func (c *cli) unlock(path, text string) (*store.Data, string, error) {
	pass, err := c.prompt(text)
	if err != nil {
		return nil, "", err
	}
	d, err := store.Load(path, pass)
	if err != nil {
		return nil, "", err
	}
	return d, pass, nil
}

// edit unlocks the store in dir and runs fn on it, then saves the store
// under the passphrase fn returns. The lock covers the whole
// read-modify-write; nothing is written when fn fails. A running serve is
// refused under the lock, before any prompt: serve holds the lock from
// before it loads the store until it listens, so an edit either sees its
// socket or runs before serve loads.
func (c *cli) edit(dir, text string, fn func(d *store.Data, pass string) (string, error)) error {
	path, err := storePath(dir)
	if err != nil {
		return err
	}
	unlock, err := store.Lock(path)
	if err != nil {
		return err
	}
	defer unlock()
	if err := refuseServing(dir); err != nil {
		return err
	}
	pass, err := c.prompt(text)
	if err != nil {
		return err
	}
	d, stale, err := store.LoadChecked(path, pass)
	if err != nil {
		return err
	}
	if stale != "" {
		// The save below keeps the marks with a matching counter, so
		// serve will not see the mismatch: say it and audit it here.
		writers := len(d.Writers)
		fmt.Fprintf(c.e.stderr, "credenza: warning: %s\n", staleText(stale, writers))
		if err := auditRestore(filepath.Join(dir, "audit.log"), staleEvent(stale, writers)); err != nil {
			return fmt.Errorf("restore counter %s, but its audit event was not written: %w", stale, err)
		}
	}
	if pass, err = fn(d, pass); err != nil {
		return err
	}
	return c.save(path, d, pass)
}

func (c *cli) init(args []string) int {
	cmd := newCommand("init", "credenza init [-dir <dir>]")
	if code, ok := c.parse(cmd, args, 0); !ok {
		return code
	}
	// The state dir is usually a separate filesystem's mount point: never
	// create it, so an unmounted one does not get a store on the root
	// filesystem.
	if fi, err := os.Stat(*cmd.dir); err != nil || !fi.IsDir() {
		return c.fail(fmt.Errorf("state directory %s not found (is its filesystem mounted?)", *cmd.dir))
	}
	path := filepath.Join(*cmd.dir, "store.enc")
	if err := c.create(path); err != nil {
		return c.fail(err)
	}
	return c.done("store created at %s", path)
}

func (c *cli) create(path string) error {
	if err := refuseExisting(path); err != nil {
		return err
	}
	unlock, err := store.Lock(path)
	if err != nil {
		return err
	}
	defer unlock()
	// Again under the lock: another init may have finished meanwhile.
	if err := refuseExisting(path); err != nil {
		return err
	}
	pass, err := c.newPassphrase("new passphrase: ", "repeat passphrase: ")
	if err != nil {
		return err
	}
	id, err := newIdentity()
	if err != nil {
		return err
	}
	return c.save(path, &store.Data{
		Version:  store.DataVersion,
		Identity: id,
		Secrets:  map[string]store.Secret{},
		Scopes:   map[string]policy.Scope{},
		Clients:  map[string]client.Client{},
	}, pass)
}

// newIdentity returns a new server identity: an Ed25519 key, PKCS#8 PEM.
func newIdentity() (*store.Identity, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate server identity: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode server identity: %w", err)
	}
	return &store.Identity{KeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}, nil
}

// save validates d and writes the store unless the context was cancelled
// meanwhile: a Ctrl-C during the key derivation, after the last prompt,
// still aborts. Data that would not load again is never written.
func (c *cli) save(path string, d *store.Data, pass string) error {
	if c.ctx.Err() != nil {
		return errInterrupted
	}
	if err := d.Validate(); err != nil {
		return err
	}
	return store.Save(path, d, pass)
}

// refuseServing fails when a serve runs on dir: the offline verbs would
// change the store under it, and serve would later save over them.
func refuseServing(dir string) error {
	if serving(adminSocket(dir)) {
		return fmt.Errorf("credenza serve is running on %s; stop it to edit the store offline", dir)
	}
	return nil
}

func refuseExisting(path string) error {
	_, err := os.Lstat(path)
	if err == nil {
		return fmt.Errorf("store already exists at %s", path)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (c *cli) secret(args []string) int {
	const syntax = "credenza secret add|rm|list|status [-dir <dir>] ..."
	if len(args) == 0 {
		return usage(c.e, "missing secret command", syntax)
	}
	switch args[0] {
	case "add":
		return c.secretAdd(args[1:])
	case "rm":
		return c.secretRm(args[1:])
	case "list":
		return c.secretList(args[1:])
	case "status":
		return c.secretStatus(args[1:])
	default:
		return usage(c.e, "unknown secret command", syntax)
	}
}

// secretName returns the one positional argument when it is a valid
// secret name. An invalid name is not quoted: it may be a value pasted
// in the wrong place.
func (c *cli) secretName(cmd *command) (string, int, bool) {
	name := cmd.fs.Arg(0)
	if !store.ValidSecretName(name) {
		return "", usage(c.e, "invalid secret name (want lowercase letters, digits, '.', '_' or '-', at most 64)", cmd.syntax), false
	}
	return name, exitOK, true
}

// maxSecretValue bounds a secret value read from a pipe.
const maxSecretValue = 64 << 10

func (c *cli) secretAdd(args []string) int {
	cmd := newCommand("secret add", "credenza secret add [-dir <dir>] [-replace] [-type static|refresh] [-profile <profile>] [-meta k=v]... [-import codex-auth] -host h1[,h2] [-header "+strings.Join(policy.CredentialHeaders, "|")+"] [-deny-path p1,p2] <name>")
	replace := cmd.fs.Bool("replace", false, "overwrite an existing secret")
	hosts := cmd.fs.String("host", "", "comma-separated hosts the secret may be sent to")
	header := cmd.fs.String("header", policy.CredentialHeaders[0], "header the secret travels in")
	denyPaths := cmd.fs.String("deny-path", "", "comma-separated path prefixes the secret is never sent to")
	renewable := addRenewableFlags(cmd.fs)
	if code, ok := c.parse(cmd, args, 1); !ok {
		return code
	}
	name, code, ok := c.secretName(cmd)
	if !ok {
		return code
	}
	if *hosts == "" {
		return usage(c.e, "secret add needs -host", cmd.syntax)
	}
	if !slices.Contains(policy.CredentialHeaders, *header) {
		return usage(c.e, "invalid -header (want "+strings.Join(policy.CredentialHeaders, " or ")+")", cmd.syntax)
	}
	if reason := renewable.check(cmd.fs, *header); reason != "" {
		return usage(c.e, reason, cmd.syntax)
	}
	if err := needServe(*cmd.dir); err != nil {
		return c.fail(err)
	}
	body := map[string]any{
		"hosts":      splitList(*hosts),
		"header":     *header,
		"deny_paths": splitList(*denyPaths),
		"replace":    *replace,
	}
	if renewable.typ == store.TypeRefresh {
		if err := c.loadRenewable(renewable, body); err != nil {
			return c.fail(err)
		}
	} else {
		v, err := c.readValue("secret value: ", "secret value")
		if err != nil {
			return c.fail(err)
		}
		if err := service.CheckSecretValue(v); err != nil {
			return c.fail(err)
		}
		body["value"] = v
	}
	if err := adminDo(*cmd.dir, "PUT", "/v1/admin/secrets/"+name, body, nil); err != nil {
		return c.fail(err)
	}
	return c.done("secret %s saved", name)
}

// readValue reads a secret value or a refresh token, named what in
// errors: without echo from a terminal, with text as the prompt, else the
// whole standard input without one final newline, so a value can come
// from a file or over ssh.
func (c *cli) readValue(text, what string) (string, error) {
	if c.e.stdinTerminal {
		return c.prompt(text)
	}
	raw, err := io.ReadAll(io.LimitReader(c.e.stdin, maxSecretValue+1))
	defer clear(raw)
	if err != nil {
		return "", fmt.Errorf("read the %s: %w", what, err)
	}
	if len(raw) > maxSecretValue {
		return "", fmt.Errorf("%s is longer than %d bytes", what, maxSecretValue)
	}
	v := string(raw)
	if strings.HasSuffix(v, "\n") {
		v = strings.TrimSuffix(strings.TrimSuffix(v, "\n"), "\r")
	}
	return v, nil
}

// splitList splits a comma-separated flag value; an empty one is nil.
func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// adminSocket is the admin socket of a serve on dir.
func adminSocket(dir string) string {
	return filepath.Join(dir, "run", "admin.sock")
}

func (c *cli) secretRm(args []string) int {
	cmd := newCommand("secret rm", "credenza secret rm [-dir <dir>] <name>")
	if code, ok := c.parse(cmd, args, 1); !ok {
		return code
	}
	name, code, ok := c.secretName(cmd)
	if !ok {
		return code
	}
	if err := adminDo(*cmd.dir, "DELETE", "/v1/admin/secrets/"+name, nil, nil); err != nil {
		return c.fail(err)
	}
	return c.done("secret %s removed", name)
}

// secretList prints one line per secret: name, type, profile, hosts,
// header and public metadata. The admin answer has no value to print.
func (c *cli) secretList(args []string) int {
	cmd := newCommand("secret list", "credenza secret list [-dir <dir>]")
	if code, ok := c.parse(cmd, args, 0); !ok {
		return code
	}
	var secrets []struct {
		Name    string            `json:"name"`
		Hosts   []string          `json:"hosts"`
		Header  string            `json:"header"`
		Type    string            `json:"type"`
		Profile string            `json:"profile"`
		Meta    map[string]string `json:"meta"`
	}
	if err := adminDo(*cmd.dir, "GET", "/v1/admin/secrets", nil, &secrets); err != nil {
		return c.fail(err)
	}
	w := table(c.e.stdout, "NAME", "TYPE", "PROFILE", "HOSTS", "HEADER", "META")
	for _, s := range secrets {
		typ := s.Type
		if typ == "" {
			typ = store.TypeStatic
		}
		profile := s.Profile
		if profile == "" {
			profile = "-"
		}
		row(w, s.Name, typ, profile, list(s.Hosts), s.Header, metaCell(s.Meta))
	}
	return flushTable(c, w)
}

// table returns a writer that aligns the rows of a listing, with header as
// its first row.
func table(out io.Writer, header ...string) *tabwriter.Writer {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	row(w, header...)
	return w
}

func row(w *tabwriter.Writer, cells ...string) {
	fmt.Fprintln(w, strings.Join(cells, "\t"))
}

func flushTable(c *cli, w *tabwriter.Writer) int {
	if err := w.Flush(); err != nil {
		return c.fail(err)
	}
	return exitOK
}

// list joins a listing cell's values with commas; none is "-".
func list(values []string) string {
	if len(values) == 0 {
		return "-"
	}
	return strings.Join(values, ",")
}

func (c *cli) scope(args []string) int {
	const syntax = "credenza scope set|rm|list|show [-dir <dir>] ..."
	if len(args) == 0 {
		return usage(c.e, "missing scope command", syntax)
	}
	switch args[0] {
	case "set":
		return c.scopeSet(args[1:])
	case "rm":
		return c.scopeRm(args[1:])
	case "list":
		return c.scopeList(args[1:])
	case "show":
		return c.scopeShow(args[1:])
	default:
		return usage(c.e, "unknown scope command", syntax)
	}
}

// scopeName returns the one positional argument when it is a valid scope
// name; an invalid one is not quoted.
func (c *cli) scopeName(cmd *command) (string, int, bool) {
	name := cmd.fs.Arg(0)
	if !policy.ValidScopeName(name) {
		return "", usage(c.e, "invalid scope name (want up to four '/'-separated parts of letters, digits, '.', '_' or '-')", cmd.syntax), false
	}
	return name, exitOK, true
}

// breakGlassQuery is the query that lets the owner change a scope under a
// client's scope prefix, a revision without live leases; "" when on is
// false. See docs/spec.md. No flag changes or removes a scope with a live
// lease: serve answers 409 with the reason, which the command prints.
func breakGlassQuery(on bool) string {
	if on {
		return "?break_glass=1"
	}
	return ""
}

// maxScope bounds a scope read from standard input; the admin socket
// takes request bodies up to 256 KiB.
const maxScope = 256 << 10

func (c *cli) scopeSet(args []string) int {
	cmd := newCommand("scope set", "credenza scope set [-dir <dir>] [-break-glass] <name> < scope.json")
	breakGlass := cmd.fs.Bool("break-glass", false, "change a scope under a client's scope prefix (never one with live leases)")
	if code, ok := c.parse(cmd, args, 1); !ok {
		return code
	}
	name, code, ok := c.scopeName(cmd)
	if !ok {
		return code
	}
	if err := needServe(*cmd.dir); err != nil {
		return c.fail(err)
	}
	raw, err := io.ReadAll(io.LimitReader(c.e.stdin, maxScope+1))
	if err != nil {
		return c.fail(fmt.Errorf("read the scope: %w", err))
	}
	if len(raw) > maxScope {
		return c.fail(fmt.Errorf("scope is longer than %d bytes", maxScope))
	}
	if err := adminDo(*cmd.dir, "PUT", "/v1/admin/scopes/"+name+breakGlassQuery(*breakGlass), raw, nil); err != nil {
		return c.fail(err)
	}
	return c.done("scope %s saved", name)
}

func (c *cli) scopeRm(args []string) int {
	cmd := newCommand("scope rm", "credenza scope rm [-dir <dir>] [-break-glass] <name>")
	breakGlass := cmd.fs.Bool("break-glass", false, "remove a scope under a client's scope prefix (never one with live leases)")
	if code, ok := c.parse(cmd, args, 1); !ok {
		return code
	}
	name, code, ok := c.scopeName(cmd)
	if !ok {
		return code
	}
	if err := adminDo(*cmd.dir, "DELETE", "/v1/admin/scopes/"+name+breakGlassQuery(*breakGlass), nil, nil); err != nil {
		return c.fail(err)
	}
	return c.done("scope %s removed", name)
}

// scopes returns every scope from the admin socket, by name, each as the
// JSON the server answered.
func scopes(dir string) (map[string]json.RawMessage, error) {
	var out map[string]json.RawMessage
	if err := adminDo(dir, "GET", "/v1/admin/scopes", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *cli) scopeList(args []string) int {
	cmd := newCommand("scope list", "credenza scope list [-dir <dir>]")
	if code, ok := c.parse(cmd, args, 0); !ok {
		return code
	}
	all, err := scopes(*cmd.dir)
	if err != nil {
		return c.fail(err)
	}
	for _, name := range slices.Sorted(maps.Keys(all)) {
		fmt.Fprintln(c.e.stdout, name)
	}
	return exitOK
}

// scopeShow prints one scope as indented JSON; a scope names secrets,
// never their values.
func (c *cli) scopeShow(args []string) int {
	cmd := newCommand("scope show", "credenza scope show [-dir <dir>] <name>")
	if code, ok := c.parse(cmd, args, 1); !ok {
		return code
	}
	name, code, ok := c.scopeName(cmd)
	if !ok {
		return code
	}
	all, err := scopes(*cmd.dir)
	if err != nil {
		return c.fail(err)
	}
	raw, ok := all[name]
	if !ok {
		return c.fail(fmt.Errorf("scope %s not found", name))
	}
	var b bytes.Buffer
	if err := json.Indent(&b, raw, "", "  "); err != nil {
		return c.fail(err)
	}
	b.WriteByte('\n')
	c.e.stdout.Write(b.Bytes())
	return exitOK
}

func (c *cli) ca(args []string) int {
	const syntax = "credenza ca init|add-domain [-dir <dir>] ..."
	if len(args) == 0 {
		return usage(c.e, "missing ca command", syntax)
	}
	switch args[0] {
	case "init":
		return c.caInit(args[1:], "credenza ca init [-dir <dir>] [-force] [-name <cn>] (-domains d1,d2 | -unconstrained)")
	case "add-domain":
		return c.caAddDomain(args[1:])
	default:
		return usage(c.e, "unknown ca command", syntax)
	}
}

// caAddDomain adds a domain to the live CA's name constraints. The server
// checks the domain and audits a refusal.
func (c *cli) caAddDomain(args []string) int {
	cmd := newCommand("ca add-domain", "credenza ca add-domain [-dir <dir>] <domain>")
	if code, ok := c.parse(cmd, args, 1); !ok {
		return code
	}
	domain := cmd.fs.Arg(0)
	if err := adminDo(*cmd.dir, "POST", "/v1/admin/ca/domains", map[string]string{"domain": domain}, nil); err != nil {
		return c.fail(err)
	}
	return c.done("CA domain %s added; clients get the new CA with credenza ca-cert", domain)
}

func (c *cli) caInit(args []string, syntax string) int {
	cmd := newCommand("ca init", syntax)
	force := cmd.fs.Bool("force", false, "replace an existing CA")
	domainList := cmd.fs.String("domains", "", "comma-separated DNS name constraints")
	unconstrained := cmd.fs.Bool("unconstrained", false, "create a CA without name constraints")
	name := cmd.fs.String("name", ca.DefaultName, "CA certificate common name")
	if code, ok := c.parse(cmd, args, 0); !ok {
		return code
	}
	domainsSet := false
	cmd.fs.Visit(func(f *flag.Flag) { domainsSet = domainsSet || f.Name == "domains" })
	if domainsSet == *unconstrained {
		return usage(c.e, "ca init needs exactly one of -domains or -unconstrained", syntax)
	}
	if err := ca.ValidName(*name); err != nil {
		return usage(c.e, err.Error(), syntax)
	}
	var domains []string // nil only with -unconstrained
	if domainsSet {
		var err error
		if domains, err = parseDomains(*domainList); err != nil {
			return usage(c.e, err.Error(), syntax)
		}
	}
	err := c.edit(*cmd.dir, "passphrase: ", func(d *store.Data, pass string) (string, error) {
		if d.CA != nil && !*force {
			return "", errors.New("CA already exists; use -force to replace it")
		}
		certPEM, keyPEM, err := ca.New(*name, domains, c.e.now())
		if err != nil {
			return "", err
		}
		d.CA = &store.CA{CertPEM: string(certPEM), KeyPEM: string(keyPEM)}
		return pass, nil
	})
	if err != nil {
		return c.fail(err)
	}
	return c.done("CA created; clients fetch it from credenza serve")
}

// parseDomains splits a -domains value. ca.New checks neither DNS syntax
// nor duplicates, so both are checked here.
func parseDomains(list string) ([]string, error) {
	domains := strings.Split(list, ",")
	for i, d := range domains {
		if !policy.ValidHost(d) {
			return nil, fmt.Errorf("invalid CA domain %q (want a lowercase DNS name with a dot)", d)
		}
		if slices.Contains(domains[:i], d) {
			return nil, fmt.Errorf("duplicate CA domain %q", d)
		}
	}
	return domains, nil
}

func (c *cli) caCert(args []string) int {
	cmd := newCommand("ca-cert", "credenza ca-cert [-dir <dir>]")
	if code, ok := c.parse(cmd, args, 0); !ok {
		return code
	}
	// A running serve answers its live CA, which add-domain may have
	// changed, without a passphrase.
	if serving(adminSocket(*cmd.dir)) {
		var certPEM []byte
		if err := adminDo(*cmd.dir, "GET", "/v1/admin/ca", nil, &certPEM); err != nil {
			return c.fail(err)
		}
		c.e.stdout.Write(certPEM)
		return exitOK
	}
	path, err := storePath(*cmd.dir)
	if err != nil {
		return c.fail(err)
	}
	d, _, err := c.unlock(path, "passphrase: ")
	if err != nil {
		return c.fail(err)
	}
	if d.CA == nil {
		return c.fail(errors.New("no CA in store; run credenza ca init"))
	}
	// Load checks that the certificate is a CA and matches its key, and
	// keeps only the first PEM block.
	loaded, err := ca.Load([]byte(d.CA.CertPEM), []byte(d.CA.KeyPEM), c.e.now)
	if err != nil {
		return c.fail(err)
	}
	c.e.stdout.Write(loaded.CertPEM())
	return exitOK
}

func (c *cli) passwd(args []string) int {
	cmd := newCommand("passwd", "credenza passwd [-dir <dir>]")
	if code, ok := c.parse(cmd, args, 0); !ok {
		return code
	}
	err := c.edit(*cmd.dir, "old passphrase: ", func(*store.Data, string) (string, error) {
		return c.newPassphrase("new passphrase: ", "repeat new passphrase: ")
	})
	if err != nil {
		return c.fail(err)
	}
	return c.done("passphrase changed")
}

func (c *cli) version(args []string) int {
	cmd := newCommand("version", "credenza version")
	if code, ok := c.parse(cmd, args, 0); !ok {
		return code
	}
	fmt.Fprintln(c.e.stdout, version)
	return exitOK
}
