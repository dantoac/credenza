// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"net/url"
	"regexp"

	"github.com/dantoac/credenza/v4/internal/policy"
)

// mintedLeaseID is the exact shape of a minted lease id: "ls_" and 16
// bytes in base64url without padding.
var mintedLeaseID = regexp.MustCompile(`^ls_[A-Za-z0-9_-]{22}$`)

// leaseRef is one lease the owner revoked, as the admin socket answers.
type leaseRef struct {
	Lease  string `json:"lease"`
	Scope  string `json:"scope"`
	Client string `json:"client"`
}

func (c *cli) lease(args []string) int {
	const syntax = "credenza lease revoke [-dir <dir>] <id> | -scope <name>"
	if len(args) == 0 {
		return usage(c.e, "missing lease command", syntax)
	}
	switch args[0] {
	case "revoke":
		return c.leaseRevoke(args[1:])
	default:
		return usage(c.e, "unknown lease command", syntax)
	}
}

// leaseRevoke revokes one live lease of any client by its id, or every
// live lease of a scope, through the admin socket. Each lease revoked is
// audited on its own. The by-scope form is idempotent: no live lease is
// not an error.
func (c *cli) leaseRevoke(args []string) int {
	cmd := newCommand("lease revoke", "credenza lease revoke [-dir <dir>] <id> | credenza lease revoke [-dir <dir>] -scope <name>")
	scope := cmd.fs.String("scope", "", "revoke every live lease minted from this scope")
	if code, ok := c.parse(cmd, args, -1); !ok {
		return code
	}
	byScope := false
	cmd.fs.Visit(func(f *flag.Flag) { byScope = byScope || f.Name == "scope" })
	if byScope {
		if code, ok := c.args(cmd, 0); !ok {
			return code
		}
		// Not quoted: it may be a value pasted in the wrong place.
		if !policy.ValidScopeName(*scope) {
			return usage(c.e, "invalid scope name (want up to four '/'-separated parts of letters, digits, '.', '_' or '-')", cmd.syntax)
		}
		var out struct {
			Revoked []leaseRef `json:"revoked"`
		}
		if err := adminDo(*cmd.dir, "DELETE", "/v1/admin/leases?scope="+url.QueryEscape(*scope), nil, &out); err != nil {
			return c.fail(err)
		}
		if len(out.Revoked) > 0 {
			w := table(c.e.stdout, "LEASE", "CLIENT")
			for _, l := range out.Revoked {
				row(w, l.Lease, l.Client)
			}
			if code := flushTable(c, w); code != exitOK {
				return code
			}
		}
		return c.done("scope %s: %d lease(s) revoked", *scope, len(out.Revoked))
	}
	if code, ok := c.args(cmd, 1); !ok {
		return code
	}
	id := cmd.fs.Arg(0)
	if !mintedLeaseID.MatchString(id) {
		return usage(c.e, "invalid lease id (want ls_ and 22 base64url characters, as GET /v1/leases lists them)", cmd.syntax)
	}
	var out struct {
		Revoked []leaseRef `json:"revoked"`
	}
	if err := adminDo(*cmd.dir, "DELETE", "/v1/admin/leases/"+id, nil, &out); err != nil {
		return c.fail(err)
	}
	if len(out.Revoked) != 1 {
		return c.done("lease %s revoked", id)
	}
	l := out.Revoked[0]
	return c.done("lease %s of %s on %s revoked", l.Lease, l.Client, l.Scope)
}
