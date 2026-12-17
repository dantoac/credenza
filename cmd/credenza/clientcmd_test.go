// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/dantoac/credenza/v4/internal/sign"
)

// enrollPending posts a new key to POST /v1/enroll and returns its
// fingerprint, now pending the owner's approval.
func (s *served) enrollPending(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvPub := serverKey(t, s.dir, s.io.pass).Public().(ed25519.PublicKey)
	tr := &http.Transport{TLSClientConfig: pinnedTLS(srvPub)}
	defer tr.CloseIdleConnections()
	body := encodeBody(t, map[string]string{"key": base64.StdEncoding.EncodeToString(pub)})
	r, err := http.NewRequest("POST", "https://"+s.apiAddr+"/v1/enroll", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if code, out := doRequest(t, &http.Client{Transport: tr}, r); code != http.StatusAccepted {
		t.Fatalf("enroll: status %d, body %s", code, out)
	}
	return sign.Fingerprint(pub)
}

// clients returns the client records from admin.sock.
func (s *served) clients(t *testing.T) map[string]map[string]any {
	t.Helper()
	var out map[string]map[string]any
	if err := json.Unmarshal(s.adminOK(t, "GET", "/v1/admin/clients", nil), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestClientApprovePrintsBothFingerprints(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	s.ownerSetup(t)
	fp := s.enrollPending(t)
	serverFP := sign.Fingerprint(serverKey(t, dir, pass).Public().(ed25519.PublicKey))
	approve := []string{"client", "approve", "-dir", dir, "-perm", "mint,proxy", "-mint", "laptop-dev", "-default-scope", "laptop-dev", "-from", "192.0.2.0/24", "laptop", fp}

	pending := credenzaIn(t, 0, "", "client", "pending", "-dir", dir).out.String()
	if lines := strings.Split(strings.TrimSuffix(pending, "\n"), "\n"); len(lines) != 2 || !strings.HasPrefix(lines[1], fp+" ") || !strings.Contains(lines[1], "127.0.0.1") {
		t.Fatalf("pending %q", pending)
	}

	for _, answer := range []string{"no\n", "", "yes please\n"} {
		f := credenzaIn(t, 1, answer, approve...)
		out := f.errb.String()
		if !strings.Contains(out, "server key: "+serverFP+"\n") || !strings.Contains(out, "client key: "+fp+"\n") {
			t.Fatalf("answer %q: stderr %q has not both fingerprints", answer, out)
		}
		if !strings.Contains(out, "type yes to approve") || !strings.HasSuffix(out, "credenza: not approved\n") {
			t.Fatalf("answer %q: stderr %q", answer, out)
		}
		if _, ok := s.clients(t)["laptop"]; ok {
			t.Fatalf("answer %q approved the client", answer)
		}
	}
	f := credenzaIn(t, 0, "yes\n", approve...)
	if !strings.HasSuffix(f.errb.String(), "credenza: client laptop approved\n") {
		t.Fatalf("stderr %q", f.errb)
	}
	c, ok := s.clients(t)["laptop"]
	if !ok {
		t.Fatal("client not approved")
	}
	if got := encodeBody(t, c["perms"]); string(got) != `["mint","proxy"]` {
		t.Fatalf("perms %s", got)
	}
	if got := encodeBody(t, c["from"]); string(got) != `["192.0.2.0/24"]` {
		t.Fatalf("from %s", got)
	}
	if strings.Contains(f.out.String()+f.errb.String(), "proxy_secret") {
		t.Fatal("approve printed the record")
	}

	t.Run("list", func(t *testing.T) {
		out := credenzaIn(t, 0, "", "client", "list", "-dir", dir).out.String()
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) != 2 || !slices.Equal(strings.Fields(lines[0]), []string{"NAME", "KEY", "PERMS", "MINT", "FROM"}) {
			t.Fatalf("list %q", out)
		}
		if got := strings.Fields(lines[1]); !slices.Equal(got, []string{"laptop", fp, "mint,proxy", "laptop-dev", "192.0.2.0/24"}) {
			t.Fatalf("list line %q", got)
		}
	})
	t.Run("set changes only the flags given", func(t *testing.T) {
		credenzaIn(t, 0, "", "client", "set", "-dir", dir, "-max-conns", "4", "laptop")
		c := s.clients(t)["laptop"]
		if c["max_conns"] != float64(4) || string(encodeBody(t, c["perms"])) != `["mint","proxy"]` || c["default_scope"] != "laptop-dev" {
			t.Fatalf("after set %v", c)
		}
		f := credenzaIn(t, 1, "", "client", "set", "-dir", dir, "-mint", "absent", "laptop")
		assertOneLine(t, f.errb.String())
		f = credenzaIn(t, 1, "", "client", "set", "-dir", dir, "-max-conns", "4", "nobody")
		if got := f.errb.String(); got != "credenza: client nobody not found\n" {
			t.Fatalf("set missing: stderr %q", got)
		}
	})
	t.Run("rekey", func(t *testing.T) {
		newFP := s.enrollPending(t)
		f := credenzaIn(t, 1, "no\n", "client", "rekey", "-dir", dir, "laptop", newFP)
		if !strings.Contains(f.errb.String(), "server key: "+serverFP+"\n") || !strings.Contains(f.errb.String(), "client key: "+newFP+"\n") {
			t.Fatalf("rekey stderr %q", f.errb)
		}
		f = credenzaIn(t, 0, "", "client", "rekey", "-dir", dir, "-yes", "laptop", newFP)
		if strings.Contains(f.errb.String(), "type yes") || !strings.HasSuffix(f.errb.String(), "credenza: client laptop rekeyed\n") {
			t.Fatalf("rekey -yes stderr %q", f.errb)
		}
		list := credenzaIn(t, 0, "", "client", "list", "-dir", dir).out.String()
		if !strings.Contains(list, newFP) || strings.Contains(list, fp) {
			t.Fatalf("list after rekey %q", list)
		}
	})
	t.Run("approve a key not pending", func(t *testing.T) {
		f := credenzaIn(t, 1, "yes\n", "client", "approve", "-dir", dir, "-yes", "worker-1", "AAAA-BBBB-CCCC-DDDD")
		if !strings.Contains(f.errb.String(), "no pending enrollment") {
			t.Fatalf("stderr %q", f.errb)
		}
	})
	t.Run("rm", func(t *testing.T) {
		f := credenzaIn(t, 0, "", "client", "rm", "-dir", dir, "laptop")
		if got := f.errb.String(); got != "credenza: client laptop removed\n" {
			t.Fatalf("stderr %q", got)
		}
		if len(s.clients(t)) != 0 {
			t.Fatal("client still stored")
		}
	})
}
