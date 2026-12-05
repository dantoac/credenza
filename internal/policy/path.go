// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"errors"
	"net/url"
	"strings"
)

// checkPolicyPath reports why p is not a usable policy path, or nil.
func checkPolicyPath(p string) error {
	switch {
	case !strings.HasPrefix(p, "/"):
		return errors.New(`must start with "/"`)
	case strings.ContainsAny(p, "?#") || hasUnsafeChar(p):
		return errors.New(`must not contain "?", "#", "%", "\", ";" or control characters`)
	case strings.Contains(p, "//"):
		return errors.New(`must not contain "//"`)
	case hasDotSegment(p):
		return errors.New(`must not contain a "." or ".." segment`)
	}
	return nil
}

// Allow and deny paths match differently, each failing closed: a request
// path must match an allow path narrowly, and a deny path broadly.

// allowsPath reports whether cleanPath (the result of CleanRequestPath)
// matches one of the allow rule paths: equal to it, or inside it when it
// ends in "/". The comparison is case-sensitive.
func allowsPath(paths []string, cleanPath string) bool {
	for _, p := range paths {
		if cleanPath == p || (strings.HasSuffix(p, "/") && strings.HasPrefix(cleanPath, p)) {
			return true
		}
	}
	return false
}

// DeniesPath reports whether cleanPath (the result of CleanRequestPath)
// falls under one of denyPaths. A deny path covers itself, its
// trailing-slash form and its whole subtree, segment by segment and
// case-insensitively (see foldEqual), so an upstream that folds case or
// ignores a trailing slash cannot be reached around it: "/admin" and "/admin/" both deny "/admin",
// "/admin/", "/admin/x" and "/Admin/X", but not "/administrator".
func DeniesPath(denyPaths []string, cleanPath string) bool {
	p := strings.Split(cleanPath, "/")
	for _, d := range denyPaths {
		if segmentsUnder(p, strings.Split(strings.TrimSuffix(d, "/"), "/")) {
			return true
		}
	}
	return false
}

// segmentsUnder reports whether the path segments p start with the deny
// segments d, each pair equal under foldEqual. A trailing empty segment of
// p (a trailing "/") is part of the subtree.
func segmentsUnder(p, d []string) bool {
	if len(p) < len(d) {
		return false
	}
	for i := range d {
		if !foldEqual(p[i], d[i]) {
			return false
		}
	}
	return true
}

// CleanRequestPath returns u.Path and true when it is safe to match
// against policy paths: absolute, no encoded slash or backslash, no empty
// segment and no "." or ".." segment. The decoded path also has no "%"
// (double encoding), "\", ";" (path parameters such as "..;") or control
// character, none of which a policy path can contain. Anything else is
// denied, never normalized, so the path matched is the path forwarded.
func CleanRequestPath(u *url.URL) (string, bool) {
	p := u.Path
	if !strings.HasPrefix(p, "/") || hasUnsafeChar(p) || strings.Contains(p, "//") || hasDotSegment(p) {
		return "", false
	}
	esc := strings.ToLower(u.EscapedPath())
	if strings.Contains(esc, "%2f") || strings.Contains(esc, "%5c") {
		return "", false
	}
	return p, true
}

func hasUnsafeChar(p string) bool {
	return strings.ContainsFunc(p, func(r rune) bool {
		return r == '%' || r == '\\' || r == ';' || r < 0x20 || r == 0x7f
	})
}

func hasDotSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// foldEqual reports whether a and b are equal under any of the common
// case foldings an upstream may apply, so a deny fails closed: Unicode
// simple folding (strings.EqualFold: final and ordinary sigma, long s),
// lower casing (dotted capital I to i) or upper casing (dotless i to I).
func foldEqual(a, b string) bool {
	return strings.EqualFold(a, b) || strings.ToLower(a) == strings.ToLower(b) || strings.ToUpper(a) == strings.ToUpper(b)
}
