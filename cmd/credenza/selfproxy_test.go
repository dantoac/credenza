// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// publishedProxyName is proxy_name as GET /v1/self and GET
// /v1/ca/metadata answer it to a client of s; both must agree.
func publishedProxyName(t *testing.T, s *served, name string) string {
	t.Helper()
	c := s.enroll(t, name, map[string]any{"perms": []string{"proxy"}})
	var self, meta struct {
		ProxyName string `json:"proxy_name"`
	}
	for _, r := range []struct {
		path string
		out  any
	}{{"/v1/self", &self}, {"/v1/ca/metadata", &meta}} {
		code, out := c.do(t, "GET", r.path, nil)
		if code != 200 {
			t.Fatalf("GET %s: status %d, body %s", r.path, code, out)
		}
		if err := json.Unmarshal(out, r.out); err != nil {
			t.Fatalf("GET %s: %s (%v)", r.path, out, err)
		}
	}
	if self.ProxyName != meta.ProxyName {
		t.Fatalf("self proxy_name %q, metadata proxy_name %q", self.ProxyName, meta.ProxyName)
	}
	return self.ProxyName
}

// TestServeSelfProxyNameChoosesPublishedName: with several -proxy-name,
// GET /v1/self and the CA metadata publish the one -self-proxy-name
// names, not the first in sorted order.
func TestServeSelfProxyNameChoosesPublishedName(t *testing.T) {
	dir := setupDir(t)
	args := append(serveArgs(dir), "-proxy-name", "localhost", "-proxy-name", "credenza-host", "-self-proxy-name", "localhost")
	s := launchArgs(t, args, newServeIO(pass, time.Now))
	if got := publishedProxyName(t, s, "laptop"); got != "localhost" {
		t.Fatalf("published proxy_name %q, want localhost", got)
	}
	if code := s.stop(); code != 0 {
		t.Fatalf("stop: exit %d", code)
	}
	args = append(serveArgs(dir), "-proxy-name", "localhost", "-proxy-name", "credenza-host", "-self-proxy-name", "credenza-host")
	s = launchArgs(t, args, newServeIO(pass, time.Now))
	if got := publishedProxyName(t, s, "laptop-2"); got != "credenza-host" {
		t.Fatalf("published proxy_name %q, want credenza-host", got)
	}
}

// TestServeOneProxyNameIsPublished: with one -proxy-name (or none, the
// default localhost) that name is published, with or without a
// -self-proxy-name equal to it.
func TestServeOneProxyNameIsPublished(t *testing.T) {
	dir := setupDir(t)
	for i, c := range []struct {
		extra []string
		want  string
	}{
		{nil, "localhost"},
		{[]string{"-self-proxy-name", "localhost"}, "localhost"},
		{[]string{"-proxy-name", "credenza-host"}, "credenza-host"},
		{[]string{"-proxy-name", "credenza-host", "-proxy-name", "credenza-host"}, "credenza-host"},
		{[]string{"-proxy-name", "credenza-host", "-self-proxy-name", "credenza-host"}, "credenza-host"},
	} {
		s := launchArgs(t, append(serveArgs(dir), c.extra...), newServeIO(pass, time.Now))
		if got := publishedProxyName(t, s, "laptop-"+string(rune('a'+i))); got != c.want {
			t.Fatalf("%v: published proxy_name %q, want %q", c.extra, got, c.want)
		}
		if code := s.stop(); code != 0 {
			t.Fatalf("%v: stop: exit %d", c.extra, code)
		}
	}
}

// TestServeSelfProxyNameRequired: several -proxy-name without
// -self-proxy-name, or a -self-proxy-name that is not one of them, is a
// usage error before the passphrase, with a message that says what to
// do; the value is not quoted.
func TestServeSelfProxyNameRequired(t *testing.T) {
	dir := setupDir(t)
	for _, c := range []struct {
		extra []string
		want  string
	}{
		{[]string{"-proxy-name", "localhost", "-proxy-name", "credenza-host"},
			"several -proxy-name values: choose the one GET /v1/self publishes with -self-proxy-name"},
		{[]string{"-proxy-name", "localhost", "-proxy-name", "credenza-host", "-self-proxy-name", "other-host"},
			"-self-proxy-name must be one of the -proxy-name values"},
		{[]string{"-proxy-name", "credenza-host", "-self-proxy-name", "localhost"},
			"-self-proxy-name must be one of the -proxy-name values"},
		{[]string{"-self-proxy-name", "credenza-host"},
			"-self-proxy-name must be one of the -proxy-name values"},
		{[]string{"-proxy-name", "localhost", "-proxy-name", "credenza-host", "-self-proxy-name", "Bad_Name"},
			"-self-proxy-name must be one of the -proxy-name values"},
	} {
		sio := newServeIO(pass, time.Now)
		// A serve that starts instead stops here and fails the check.
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		code := run(ctx, append(serveArgs(dir), c.extra...), sio.env)
		cancel()
		if code != 2 {
			t.Fatalf("%v: exit %d, want 2; stderr %q", c.extra, code, sio.errb)
		}
		got := sio.errb.String()
		assertOneLine(t, got)
		if !strings.Contains(got, c.want) || !strings.Contains(got, "usage: credenza serve") {
			t.Fatalf("%v: stderr %q, want %q and the usage", c.extra, got, c.want)
		}
		if strings.Contains(got, "other-host") || strings.Contains(got, "Bad_Name") {
			t.Fatalf("%v: stderr %q quotes the value", c.extra, got)
		}
		if n := sio.prompts.Load(); n != 0 {
			t.Fatalf("%v: prompted %d times", c.extra, n)
		}
	}
	assertNotExist(t, filepath.Join(dir, "run"))
}
