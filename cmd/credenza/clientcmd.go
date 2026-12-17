// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/sign"
)

const specSyntax = "[-perm mint,proxy,scopes,hosts] [-from cidr,...] [-mint s1,s2] [-default-scope s] [-accept c1,c2] [-scope-prefix p] [-scope-secrets a,b] [-host-prefix p] [-direct] [-max-conns n]"

// clientSpec is what the owner decides about a client, as the admin
// socket takes it.
type clientSpec struct {
	Perms        []string `json:"perms"`
	From         []string `json:"from"`
	Mint         []string `json:"mint"`
	DefaultScope string   `json:"default_scope"`
	Accept       []string `json:"accept"`
	ScopePrefix  string   `json:"scope_prefix"`
	ScopeSecrets []string `json:"scope_secrets"`
	HostPrefix   string   `json:"host_prefix"`
	Direct       bool     `json:"direct"`
	MaxConns     int      `json:"max_conns"`
}

// clientRecord is a client as the admin socket lists it, without its
// proxy secret.
type clientRecord struct {
	Key       string `json:"key"`
	CreatedBy string `json:"created_by"`
	clientSpec
}

// specFlags are the [spec] flags of client approve and client set.
type specFlags struct {
	perm, from, mint, defaultScope, accept, scopePrefix, scopeSecrets, hostPrefix *string
	direct                                                                        *bool
	maxConns                                                                      *int
}

func addSpecFlags(fs *flag.FlagSet) *specFlags {
	return &specFlags{
		perm:         fs.String("perm", "", "comma-separated permissions: mint, proxy, scopes, hosts"),
		from:         fs.String("from", "", "comma-separated networks the client may connect from"),
		mint:         fs.String("mint", "", "comma-separated scopes the client may mint"),
		defaultScope: fs.String("default-scope", "", "scope minted when none is named"),
		accept:       fs.String("accept", "", "comma-separated clients whose tokens this one may present"),
		scopePrefix:  fs.String("scope-prefix", "", "prefix of the scopes the client may manage"),
		scopeSecrets: fs.String("scope-secrets", "", "comma-separated secrets the client's scopes may use"),
		hostPrefix:   fs.String("host-prefix", "", "prefix of the clients the client may manage"),
		direct:       fs.Bool("direct", false, "allow direct pass-through on port 443"),
		maxConns:     fs.Int("max-conns", 0, "simultaneous proxy connections, 0 for the default"),
	}
}

// apply sets on s each spec flag given on the command line; the others
// leave s as it is. A -from that is not a list of CIDR prefixes is an
// error.
func (f *specFlags) apply(fs *flag.FlagSet, s *clientSpec) error {
	var err error
	fs.Visit(func(fl *flag.Flag) {
		switch fl.Name {
		case "perm":
			s.Perms = splitList(*f.perm)
		case "from":
			s.From = splitList(*f.from)
			for _, p := range s.From {
				if _, perr := netip.ParsePrefix(p); perr != nil {
					err = fmt.Errorf("invalid -from (want CIDR prefixes such as 192.0.2.0/24)")
				}
			}
		case "mint":
			s.Mint = splitList(*f.mint)
		case "default-scope":
			s.DefaultScope = *f.defaultScope
		case "accept":
			s.Accept = splitList(*f.accept)
		case "scope-prefix":
			s.ScopePrefix = *f.scopePrefix
		case "scope-secrets":
			s.ScopeSecrets = splitList(*f.scopeSecrets)
		case "host-prefix":
			s.HostPrefix = *f.hostPrefix
		case "direct":
			s.Direct = *f.direct
		case "max-conns":
			s.MaxConns = *f.maxConns
		}
	})
	return err
}

func (c *cli) client(args []string) int {
	const syntax = "credenza client pending|approve|set|rm|rekey|list [-dir <dir>] ..."
	if len(args) == 0 {
		return usage(c.e, "missing client command", syntax)
	}
	switch args[0] {
	case "pending":
		return c.clientPending(args[1:])
	case "approve":
		return c.clientApprove(args[1:])
	case "set":
		return c.clientSet(args[1:])
	case "rm":
		return c.clientRm(args[1:])
	case "rekey":
		return c.clientRekey(args[1:])
	case "list":
		return c.clientList(args[1:])
	default:
		return usage(c.e, "unknown client command", syntax)
	}
}

// clientName returns the first positional argument when it is a valid
// client name; an invalid one is not quoted.
func (c *cli) clientName(cmd *command) (string, int, bool) {
	name := cmd.fs.Arg(0)
	if !client.ValidName(name) {
		return "", usage(c.e, "invalid client name (want lowercase letters, digits, '.', '_' or '-', at most 64, not owner)", cmd.syntax), false
	}
	return name, exitOK, true
}

func (c *cli) clientPending(args []string) int {
	cmd := newCommand("client pending", "credenza client pending [-dir <dir>]")
	if code, ok := c.parse(cmd, args, 0); !ok {
		return code
	}
	var pending []struct {
		Fingerprint string    `json:"fingerprint"`
		Addr        string    `json:"addr"`
		Since       time.Time `json:"since"`
	}
	if err := adminDo(*cmd.dir, "GET", "/v1/admin/clients/pending", nil, &pending); err != nil {
		return c.fail(err)
	}
	w := table(c.e.stdout, "FINGERPRINT", "ADDR", "SINCE")
	for _, p := range pending {
		row(w, p.Fingerprint, p.Addr, p.Since.UTC().Format(time.RFC3339))
	}
	return flushTable(c, w)
}

func (c *cli) clientApprove(args []string) int {
	cmd := newCommand("client approve", "credenza client approve [-dir <dir>] [-yes] "+specSyntax+" <name> <fingerprint>")
	yes := cmd.fs.Bool("yes", false, "approve without asking")
	flags := addSpecFlags(cmd.fs)
	if code, ok := c.parse(cmd, args, 2); !ok {
		return code
	}
	name, code, ok := c.clientName(cmd)
	if !ok {
		return code
	}
	var spec clientSpec
	if err := flags.apply(cmd.fs, &spec); err != nil {
		return usage(c.e, err.Error(), cmd.syntax)
	}
	fp := strings.ToUpper(cmd.fs.Arg(1))
	if err := c.confirm(*cmd.dir, fp, *yes); err != nil {
		return c.fail(err)
	}
	body := struct {
		Fingerprint string `json:"fingerprint"`
		clientSpec
	}{fp, spec}
	if err := adminDo(*cmd.dir, "POST", "/v1/admin/clients/"+name+"/approve", body, nil); err != nil {
		return c.fail(err)
	}
	return c.done("client %s approved", name)
}

// confirm shows the server's own fingerprint and the client's, for the
// owner to compare with what the client showed, and asks for "yes"
// unless yes is set. Any other answer is an error and nothing changes.
func (c *cli) confirm(dir, clientFP string, yes bool) error {
	var server struct {
		Key string `json:"key"`
	}
	if err := adminDo(dir, "GET", "/v1/admin/server", nil, &server); err != nil {
		return err
	}
	fmt.Fprintf(c.e.stderr, "server key: %s\nclient key: %s\n", server.Key, clientFP)
	if yes {
		return nil
	}
	fmt.Fprint(c.e.stderr, "type yes to approve: ")
	line, _ := bufio.NewReader(c.e.stdin).ReadString('\n')
	if c.ctx.Err() != nil {
		return errInterrupted
	}
	if strings.TrimSpace(line) != "yes" {
		// The prompt line has no newline when the input ended without one.
		if !strings.HasSuffix(line, "\n") {
			fmt.Fprintln(c.e.stderr)
		}
		return fmt.Errorf("not approved")
	}
	return nil
}

// clientSet changes only the spec flags given; the client's other
// settings stay as they are.
func (c *cli) clientSet(args []string) int {
	cmd := newCommand("client set", "credenza client set [-dir <dir>] "+specSyntax+" <name>")
	flags := addSpecFlags(cmd.fs)
	if code, ok := c.parse(cmd, args, 1); !ok {
		return code
	}
	name, code, ok := c.clientName(cmd)
	if !ok {
		return code
	}
	// Checked before the current record is read, so a bad flag is a usage
	// error with or without serve.
	if err := flags.apply(cmd.fs, &clientSpec{}); err != nil {
		return usage(c.e, err.Error(), cmd.syntax)
	}
	all, err := clientRecords(*cmd.dir)
	if err != nil {
		return c.fail(err)
	}
	rec, ok := all[name]
	if !ok {
		return c.fail(fmt.Errorf("client %s not found", name))
	}
	spec := rec.clientSpec
	// The same flags were checked above, so apply cannot fail here.
	_ = flags.apply(cmd.fs, &spec)
	if err := adminDo(*cmd.dir, "PUT", "/v1/admin/clients/"+name, spec, nil); err != nil {
		return c.fail(err)
	}
	return c.done("client %s changed", name)
}

func (c *cli) clientRm(args []string) int {
	cmd := newCommand("client rm", "credenza client rm [-dir <dir>] <name>")
	if code, ok := c.parse(cmd, args, 1); !ok {
		return code
	}
	name, code, ok := c.clientName(cmd)
	if !ok {
		return code
	}
	if err := adminDo(*cmd.dir, "DELETE", "/v1/admin/clients/"+name, nil, nil); err != nil {
		return c.fail(err)
	}
	return c.done("client %s removed", name)
}

func (c *cli) clientRekey(args []string) int {
	cmd := newCommand("client rekey", "credenza client rekey [-dir <dir>] [-yes] <name> <fingerprint>")
	yes := cmd.fs.Bool("yes", false, "rekey without asking")
	if code, ok := c.parse(cmd, args, 2); !ok {
		return code
	}
	name, code, ok := c.clientName(cmd)
	if !ok {
		return code
	}
	fp := strings.ToUpper(cmd.fs.Arg(1))
	if err := c.confirm(*cmd.dir, fp, *yes); err != nil {
		return c.fail(err)
	}
	if err := adminDo(*cmd.dir, "POST", "/v1/admin/clients/"+name+"/rekey", map[string]string{"fingerprint": fp}, nil); err != nil {
		return c.fail(err)
	}
	return c.done("client %s rekeyed", name)
}

// clientRecords returns every client from the admin socket, by name.
func clientRecords(dir string) (map[string]clientRecord, error) {
	var out map[string]clientRecord
	if err := adminDo(dir, "GET", "/v1/admin/clients", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// clientList prints one line per client: name, key fingerprint,
// permissions, scopes it may mint and networks it may connect from.
func (c *cli) clientList(args []string) int {
	cmd := newCommand("client list", "credenza client list [-dir <dir>]")
	if code, ok := c.parse(cmd, args, 0); !ok {
		return code
	}
	all, err := clientRecords(*cmd.dir)
	if err != nil {
		return c.fail(err)
	}
	w := table(c.e.stdout, "NAME", "KEY", "PERMS", "MINT", "FROM")
	for _, name := range slices.Sorted(maps.Keys(all)) {
		r := all[name]
		row(w, name, keyFingerprint(r.Key), list(r.Perms), list(r.Mint), list(r.From))
	}
	return flushTable(c, w)
}

// keyFingerprint is the fingerprint of a base64 Ed25519 public key, "-"
// when it is not one.
func keyFingerprint(key string) string {
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return "-"
	}
	return sign.Fingerprint(ed25519.PublicKey(raw))
}
