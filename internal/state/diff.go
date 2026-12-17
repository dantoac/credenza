// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/dantoac/credenza/v4/internal/store"
)

// maxDiffBytes bounds a diff: the lines joined with one separator byte
// between them, the truncation marker included.
const maxDiffBytes = 4096

const truncated = " ...(truncated)"

// plainValue is a string shown without JSON quotes in a "~" line.
var plainValue = regexp.MustCompile(`^[A-Za-z0-9._/:@+-]+$`)

// element is one diffable item: its visible fields as canonical JSON and
// its hidden fields, compared but never shown.
type element struct {
	fields map[string]string
	hidden map[string]string
}

// Diff describes the change from before to after for the audit log, one
// line per added, removed or changed element, ordered by kind (identity,
// ca, profile, secret, scope, client) and then by name, such as
// `+ client laptop {"accept":null,...}`, `- scope pool/a` or
// `~ secret example-token hosts=["api.example.com"] value=changed`.
// An added element shows its fields as canonical JSON (sorted keys); a
// changed one shows each changed field with its new value. A secret's
// value or refresh token and a client's proxy secret are never shown,
// only "value=changed", "refresh_token=changed" or "proxy_secret=changed";
// a secret's type, profile and meta are shown. A retired scope (see
// store.Data.Retired) has the field "retired". A profile's extra members
// are hidden the same way ("extra=changed"). The identity and the CAs
// show no content at all. The whole diff is cut to maxDiffBytes, ending in
// " ...(truncated)".
func Diff(before, after *store.Data) []string {
	var lines []string
	lines = append(lines, diffOpaque("identity", before.Identity != nil, after.Identity != nil,
		before.Identity != nil && after.Identity != nil && *before.Identity != *after.Identity)...)
	lines = append(lines, diffOpaque("ca", before.CA != nil, after.CA != nil,
		before.CA != nil && after.CA != nil && *before.CA != *after.CA)...)
	lines = append(lines, diffOpaque("proxy-ca", before.ProxyCA != nil, after.ProxyCA != nil,
		before.ProxyCA != nil && after.ProxyCA != nil && *before.ProxyCA != *after.ProxyCA)...)
	lines = append(lines, diffKind("profile", profiles(before), profiles(after))...)
	lines = append(lines, diffKind("secret", secrets(before), secrets(after))...)
	lines = append(lines, diffKind("scope", scopes(before), scopes(after))...)
	lines = append(lines, diffKind("client", clients(before), clients(after))...)
	return truncate(lines)
}

func diffOpaque(kind string, had, has, changed bool) []string {
	switch {
	case !had && has:
		return []string{"+ " + kind}
	case had && !has:
		return []string{"- " + kind}
	case changed:
		return []string{"~ " + kind}
	}
	return nil
}

func diffKind(kind string, before, after map[string]element) []string {
	names := slices.Sorted(maps.Keys(before))
	for name := range after {
		if _, ok := before[name]; !ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var lines []string
	for _, name := range names {
		b, had := before[name]
		a, has := after[name]
		switch {
		case !had:
			lines = append(lines, "+ "+kind+" "+name+" "+object(a.fields))
		case !has:
			lines = append(lines, "- "+kind+" "+name)
		default:
			if changes := changed(b, a); len(changes) > 0 {
				lines = append(lines, "~ "+kind+" "+name+" "+strings.Join(changes, " "))
			}
		}
	}
	return lines
}

// changed lists the fields that differ from b to a: visible ones as
// key=value in key order, then hidden ones as key=changed.
func changed(b, a element) []string {
	var out []string
	keys := slices.Sorted(maps.Keys(a.fields))
	for k := range b.fields {
		if _, ok := a.fields[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		v, ok := a.fields[k]
		if !ok {
			v = "null"
		}
		if v != b.fields[k] {
			out = append(out, k+"="+shown(v))
		}
	}
	for _, k := range slices.Sorted(maps.Keys(a.hidden)) {
		if a.hidden[k] != b.hidden[k] {
			out = append(out, k+"=changed")
		}
	}
	return out
}

// shown renders canonical JSON v for a "~" line: a plain string without
// quotes, anything else as is.
func shown(v string) string {
	var s string
	if json.Unmarshal([]byte(v), &s) == nil && plainValue.MatchString(s) {
		return s
	}
	return v
}

func secrets(d *store.Data) map[string]element {
	m := make(map[string]element, len(d.Secrets))
	for name, s := range d.Secrets {
		hidden := map[string]string{"value": s.Value, "refresh_token": s.RefreshToken}
		s.Value, s.RefreshToken = "", ""
		f := fields(s)
		delete(f, "value")
		delete(f, "refresh_token")
		m[name] = element{fields: f, hidden: hidden}
	}
	return m
}

func profiles(d *store.Data) map[string]element {
	m := make(map[string]element, len(d.Profiles))
	for name, p := range d.Profiles {
		// Extra members go into the refresh request body and may hold a
		// client secret, so they are compared but never shown.
		extra := fields(p.Extra)
		p.Extra = nil
		f := fields(p)
		delete(f, "extra")
		m[name] = element{fields: f, hidden: map[string]string{"extra": object(extra)}}
	}
	return m
}

func scopes(d *store.Data) map[string]element {
	m := make(map[string]element, len(d.Scopes))
	for name, s := range d.Scopes {
		f := fields(s)
		if d.Retired[name] {
			f["retired"] = "true"
		}
		m[name] = element{fields: f}
	}
	return m
}

func clients(d *store.Data) map[string]element {
	m := make(map[string]element, len(d.Clients))
	for name, c := range d.Clients {
		secret := c.ProxySecret
		c.ProxySecret = ""
		f := fields(c)
		delete(f, "proxy_secret")
		m[name] = element{fields: f, hidden: map[string]string{"proxy_secret": secret}}
	}
	return m
}

// fields returns the JSON members of v, each re-encoded canonically.
func fields(v any) map[string]string {
	raw, err := json.Marshal(v)
	if err != nil {
		return map[string]string{"error": `"cannot encode"`}
	}
	var members map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&members); err != nil {
		return map[string]string{"error": `"cannot encode"`}
	}
	f := make(map[string]string, len(members))
	for k, m := range members {
		b, err := json.Marshal(m) // maps encode with sorted keys
		if err != nil {
			b = []byte(`"cannot encode"`)
		}
		f[k] = string(b)
	}
	return f
}

// object joins canonical member values into a JSON object with sorted keys.
func object(f map[string]string) string {
	m := make(map[string]json.RawMessage, len(f))
	for k, v := range f {
		m[k] = json.RawMessage(v)
	}
	b, err := json.Marshal(m)
	if err != nil {
		return `{"error":"cannot encode"}`
	}
	return string(b)
}

// truncate cuts lines so that, joined with one byte between them, they
// take at most maxDiffBytes, marking the cut with the truncated suffix.
func truncate(lines []string) []string {
	total := len(lines) - 1
	for _, l := range lines {
		total += len(l)
	}
	if total <= maxDiffBytes {
		return lines
	}
	// Keep whole lines while the marker still fits after them.
	budget := maxDiffBytes - len(truncated)
	used := 0
	for i, l := range lines {
		sep := min(i, 1)
		if used+sep+len(l) <= budget {
			used += sep + len(l)
			continue
		}
		if room := budget - used - sep; room > 0 {
			lines[i] = cut(l, room) + truncated
			return lines[:i+1]
		}
		// No room for part of this line: the previous one, which fits
		// within budget, carries the marker.
		lines[i-1] += truncated
		return lines[:i]
	}
	return lines
}

// cut returns the longest prefix of s of at most n bytes that ends on a
// rune boundary.
func cut(s string, n int) string {
	if n >= len(s) {
		return s
	}
	if n <= 0 {
		return ""
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
