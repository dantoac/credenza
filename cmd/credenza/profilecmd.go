// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/dantoac/credenza/v4/internal/policy"
)

// maxProfile bounds a refresh profile read from standard input.
const maxProfile = 64 << 10

func (c *cli) profile(args []string) int {
	const syntax = "credenza profile add|rm|list|show [-dir <dir>] ..."
	if len(args) == 0 {
		return usage(c.e, "missing profile command", syntax)
	}
	switch args[0] {
	case "add":
		return c.profileAdd(args[1:])
	case "rm":
		return c.profileRm(args[1:])
	case "list":
		return c.profileList(args[1:])
	case "show":
		return c.profileShow(args[1:])
	default:
		return usage(c.e, "unknown profile command", syntax)
	}
}

// profileName returns the one positional argument when it is a valid
// profile name; an invalid one is not quoted.
func (c *cli) profileName(cmd *command) (string, int, bool) {
	name := cmd.fs.Arg(0)
	if !policy.ValidProfileName(name) {
		return "", usage(c.e, "invalid profile name (want lowercase letters, digits, '.', '_' or '-', at most 64)", cmd.syntax), false
	}
	return name, exitOK, true
}

// profileAdd stores a refresh profile read from standard input. The
// server refuses a built-in name and, with agent refresh, a token URL
// host the CA does not cover; it never changes the CA.
func (c *cli) profileAdd(args []string) int {
	cmd := newCommand("profile add", "credenza profile add [-dir <dir>] [-replace] <name> < profile.json")
	replace := cmd.fs.Bool("replace", false, "overwrite an existing profile")
	if code, ok := c.parse(cmd, args, 1); !ok {
		return code
	}
	name, code, ok := c.profileName(cmd)
	if !ok {
		return code
	}
	if err := needServe(*cmd.dir); err != nil {
		return c.fail(err)
	}
	raw, err := io.ReadAll(io.LimitReader(c.e.stdin, maxProfile+1))
	if err != nil {
		return c.fail(fmt.Errorf("read the profile: %w", err))
	}
	if len(raw) > maxProfile {
		return c.fail(fmt.Errorf("profile is longer than %d bytes", maxProfile))
	}
	// Checked here too, so a bad file fails before the request.
	if _, err := policy.ParseProfile(raw); err != nil {
		return c.fail(fmt.Errorf("profile %s: %w", name, err))
	}
	body := map[string]any{"profile": json.RawMessage(raw), "replace": *replace}
	if err := adminDo(*cmd.dir, "PUT", "/v1/admin/profiles/"+name, body, nil); err != nil {
		return c.fail(err)
	}
	return c.done("profile %s saved", name)
}

func (c *cli) profileRm(args []string) int {
	cmd := newCommand("profile rm", "credenza profile rm [-dir <dir>] <name>")
	if code, ok := c.parse(cmd, args, 1); !ok {
		return code
	}
	name, code, ok := c.profileName(cmd)
	if !ok {
		return code
	}
	if err := adminDo(*cmd.dir, "DELETE", "/v1/admin/profiles/"+name, nil, nil); err != nil {
		return c.fail(err)
	}
	return c.done("profile %s removed", name)
}

// profileEntry is one profile of the admin answer, the profile as the
// JSON the server sent.
type profileEntry struct {
	Name    string          `json:"name"`
	Builtin bool            `json:"builtin"`
	Profile json.RawMessage `json:"profile"`
}

// profiles returns the built-in and stored profiles, sorted by name.
func profiles(dir string) ([]profileEntry, error) {
	var out []profileEntry
	if err := adminDo(dir, "GET", "/v1/admin/profiles", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// profileList prints one line per profile: its name and kind, "builtin"
// or "stored".
func (c *cli) profileList(args []string) int {
	cmd := newCommand("profile list", "credenza profile list [-dir <dir>]")
	if code, ok := c.parse(cmd, args, 0); !ok {
		return code
	}
	all, err := profiles(*cmd.dir)
	if err != nil {
		return c.fail(err)
	}
	w := table(c.e.stdout, "NAME", "KIND")
	for _, p := range all {
		kind := "stored"
		if p.Builtin {
			kind = "builtin"
		}
		row(w, p.Name, kind)
	}
	return flushTable(c, w)
}

// profileShow prints one profile as indented JSON; a profile holds no
// secret.
func (c *cli) profileShow(args []string) int {
	cmd := newCommand("profile show", "credenza profile show [-dir <dir>] <name>")
	if code, ok := c.parse(cmd, args, 1); !ok {
		return code
	}
	name, code, ok := c.profileName(cmd)
	if !ok {
		return code
	}
	all, err := profiles(*cmd.dir)
	if err != nil {
		return c.fail(err)
	}
	for _, p := range all {
		if p.Name != name {
			continue
		}
		var b bytes.Buffer
		if err := json.Indent(&b, p.Profile, "", "  "); err != nil {
			return c.fail(err)
		}
		b.WriteByte('\n')
		if _, err := c.e.stdout.Write(b.Bytes()); err != nil {
			return c.fail(err)
		}
		return exitOK
	}
	return c.fail(fmt.Errorf("profile %s not found", name))
}
