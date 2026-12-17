// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/store"
)

// Values of the test auth.json besides its refresh token (refreshFirst).
const (
	fileAccess  = "EXAMPLE-ACCESS-FROM-FILE"
	fileAccount = "acct-example"
)

// testJWT returns an unsigned JWT with claims as its payload.
func testJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	enc := base64.RawURLEncoding
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return enc.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + enc.EncodeToString(payload) + "."
}

// codexAuthJSON returns a Codex auth.json with placeholder values. tokens nil
// leaves the tokens object out, as an API key login does.
func codexAuthJSON(t *testing.T, tokens map[string]any) string {
	t.Helper()
	auth := map[string]any{"OPENAI_API_KEY": nil, "last_refresh": "2026-12-01T00:00:00Z"}
	if tokens != nil {
		auth["tokens"] = tokens
	} else {
		auth["OPENAI_API_KEY"] = "EXAMPLE-NOT-A-SECRET-3"
	}
	return string(encodeBody(t, auth))
}

// chatgptTokens is the tokens object of a ChatGPT login; idToken is the
// id_token the test checks the output against.
func chatgptTokens(t *testing.T) (tokens map[string]any, idToken string) {
	t.Helper()
	idToken = testJWT(t, map[string]any{
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": fileAccount, "chatgpt_plan_type": "plus"},
	})
	return map[string]any{
		"id_token": idToken, "access_token": fileAccess,
		"refresh_token": refreshFirst, "account_id": fileAccount,
	}, idToken
}

// setupCodexDir is setupDir with a CA that also covers openai.com, the
// token URL domain of the built-in profile chatgpt-codex.
func setupCodexDir(t *testing.T) string {
	t.Helper()
	dir := tempStateDir(t)
	credenza(t, 0, []string{pass, pass}, "init", "-dir", dir)
	credenza(t, 0, []string{pass}, "ca", "init", "-dir", dir, "-domains", "example.com,openai.com")
	return dir
}

// assertNoLeak fails when out holds any of values.
func assertNoLeak(t *testing.T, out string, values ...string) {
	t.Helper()
	for _, v := range values {
		if strings.Contains(out, v) {
			t.Fatal("a token from the input is in the output")
		}
	}
}

func TestSecretAddRefreshFromPipe(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	s.adminOK(t, "PUT", "/v1/admin/profiles/example-oauth", oauthProfile)
	f := credenzaIn(t, 0, refreshFirst+"\n", "secret", "add", "-dir", dir,
		"-type", "refresh", "-profile", "example-oauth", "-host", "api.example.com", "-meta", "tenant=example", "example-oauth")
	if got := f.errb.String(); got != "credenza: secret example-oauth saved\n" {
		t.Fatalf("stderr %q", got)
	}
	if len(f.prompts) != 0 {
		t.Fatalf("prompted %q with a pipe", f.prompts)
	}
	sec := storedSecrets(t, dir)["example-oauth"]
	if sec.Type != store.TypeRefresh || sec.RefreshToken != refreshFirst || sec.Profile != "example-oauth" || sec.Value != "" {
		t.Fatalf("stored type %q profile %q, refresh token matches %v", sec.Type, sec.Profile, sec.RefreshToken == refreshFirst)
	}
	if sec.Header != "Authorization" || sec.Meta["tenant"] != "example" {
		t.Fatalf("header %q meta %v", sec.Header, sec.Meta)
	}
	st := credenzaIn(t, 0, "", "secret", "status", "-dir", dir)
	lines := strings.Split(strings.TrimSuffix(st.out.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("status %q", st.out)
	}
	if got := strings.Fields(lines[1]); len(got) < 3 || got[0] != "example-oauth" || got[1] != "example-oauth" || got[2] != "idle" {
		t.Fatalf("status row %q", got)
	}
	assertNoLeak(t, f.out.String()+f.errb.String()+st.out.String()+st.errb.String(), refreshFirst)

	t.Run("from a terminal", func(t *testing.T) {
		f := fakeEnv("EXAMPLE-REFRESH-7")
		f.stdinTerminal = true
		if got := f.run(t, "secret", "add", "-dir", dir, "-replace", "-type", "refresh", "-profile", "example-oauth", "-host", "api.example.com", "example-oauth"); got != 0 {
			t.Fatalf("exit %d, stderr %q", got, f.errb)
		}
		if !slices.Equal(f.prompts, []string{"refresh token: "}) {
			t.Fatalf("prompts %q", f.prompts)
		}
		if storedRefresh(t, dir, "example-oauth") != "EXAMPLE-REFRESH-7" {
			t.Fatal("refresh token from the terminal not stored")
		}
	})
	t.Run("bad refresh token", func(t *testing.T) {
		before := storeBytes(t, dir)
		for in, want := range map[string]string{
			"\n":                      "credenza: refresh token is empty\n",
			" " + refreshFirst + "\n": "credenza: refresh token starts or ends with a space\n",
			refreshFirst + "\x01\n":   "credenza: refresh token contains a control character\n",
		} {
			f := credenzaIn(t, 1, in, "secret", "add", "-dir", dir, "-replace",
				"-type", "refresh", "-profile", "example-oauth", "-host", "api.example.com", "example-oauth")
			if got := f.errb.String(); got != want {
				t.Fatalf("stderr %q, want %q", got, want)
			}
		}
		if !bytes.Equal(before, storeBytes(t, dir)) {
			t.Fatal("store.enc changed")
		}
	})
	t.Run("usage errors", func(t *testing.T) {
		before := storeBytes(t, dir)
		for _, args := range [][]string{
			{"-type", "refresh", "-host", "api.example.com", "x"},                                                              // no -profile
			{"-type", "other", "-host", "api.example.com", "x"},                                                                // bad type
			{"-profile", "example-oauth", "-host", "api.example.com", "x"},                                                     // profile on a static secret
			{"-meta", "tenant=example", "-host", "api.example.com", "x"},                                                       // meta on a static secret
			{"-type", "refresh", "-profile", "example-oauth", "-meta", "tenant", "-host", "api.example.com", "x"},              // no '='
			{"-type", "refresh", "-profile", "example-oauth", "-meta", "a=1", "-meta", "a=2", "-host", "api.example.com", "x"}, // duplicate key
			{"-type", "refresh", "-profile", "Bad Profile", "-host", "api.example.com", "x"},                                   // bad profile name
			{"-type", "refresh", "-profile", "example-oauth", "-meta", "tenant=", "-host", "api.example.com", "x"},             // empty meta value
			{"-type", "refresh", "-profile", "example-oauth", "-meta", "tenant=a\x01", "-host", "api.example.com", "x"},        // not printable
		} {
			args = append([]string{"secret", "add", "-dir", dir}, args...)
			f := credenzaIn(t, 2, refreshFirst+"\n", args...)
			assertOneLine(t, f.errb.String())
			assertNoLeak(t, f.errb.String(), refreshFirst)
		}
		if !bytes.Equal(before, storeBytes(t, dir)) {
			t.Fatal("store.enc changed")
		}
	})
}

func TestSecretAddImportCodexAuth(t *testing.T) {
	dir := setupCodexDir(t)
	s := startServe(t, dir)
	tokens, idToken := chatgptTokens(t)
	f := credenzaIn(t, 0, codexAuthJSON(t, tokens), "secret", "add", "-dir", dir,
		"-import", "codex-auth", "-host", "api.example.com", "codex")
	if got := f.errb.String(); got != "credenza: secret codex saved\n" {
		t.Fatalf("stderr %q", got)
	}
	sec := storedSecrets(t, dir)["codex"]
	if sec.Type != store.TypeRefresh || sec.RefreshToken != refreshFirst || sec.Profile != "chatgpt-codex" {
		t.Fatalf("stored type %q profile %q, refresh token matches %v", sec.Type, sec.Profile, sec.RefreshToken == refreshFirst)
	}
	if len(sec.Meta) != 1 || sec.Meta["account_id"] != fileAccount {
		t.Fatalf("meta %v", sec.Meta)
	}
	assertNoLeak(t, f.out.String()+f.errb.String(), refreshFirst, fileAccess, idToken)
	list := credenzaIn(t, 0, "", "secret", "list", "-dir", dir).out.String()
	if lines := strings.Split(strings.TrimSuffix(list, "\n"), "\n"); len(lines) != 2 ||
		!slices.Equal(strings.Fields(lines[1]), []string{"codex", "refresh", "chatgpt-codex", "api.example.com", "Authorization", "account_id=" + fileAccount}) {
		t.Fatalf("list %q", list)
	}

	t.Run("explicit meta wins", func(t *testing.T) {
		credenzaIn(t, 0, codexAuthJSON(t, tokens), "secret", "add", "-dir", dir, "-replace",
			"-import", "codex-auth", "-meta", "account_id=acct-other", "-host", "api.example.com", "codex")
		if got := storedSecrets(t, dir)["codex"].Meta["account_id"]; got != "acct-other" {
			t.Fatalf("account_id %q", got)
		}
	})
	t.Run("explicit profile wins", func(t *testing.T) {
		f := credenzaIn(t, 1, codexAuthJSON(t, tokens), "secret", "add", "-dir", dir, "-replace",
			"-import", "codex-auth", "-profile", "absent-profile", "-host", "api.example.com", "codex")
		if !strings.Contains(f.errb.String(), "absent-profile") {
			t.Fatalf("stderr %q", f.errb)
		}
		s.adminOK(t, "PUT", "/v1/admin/profiles/example-oauth", oauthProfile)
		credenzaIn(t, 0, codexAuthJSON(t, tokens), "secret", "add", "-dir", dir, "-replace",
			"-import", "codex-auth", "-profile", "example-oauth", "-host", "api.example.com", "codex")
		sec := storedSecrets(t, dir)["codex"]
		if sec.Profile != "example-oauth" || sec.RefreshToken != refreshFirst || sec.Meta["account_id"] != fileAccount {
			t.Fatalf("stored profile %q meta %v, refresh token matches %v", sec.Profile, sec.Meta, sec.RefreshToken == refreshFirst)
		}
	})
	t.Run("usage errors", func(t *testing.T) {
		for _, args := range [][]string{
			{"-import", "other-auth", "-host", "api.example.com", "codex"},
			{"-import", "codex-auth", "-type", "static", "-host", "api.example.com", "codex"},
		} {
			args = append([]string{"secret", "add", "-dir", dir, "-replace"}, args...)
			f := credenzaIn(t, 2, codexAuthJSON(t, tokens), args...)
			assertOneLine(t, f.errb.String())
		}
	})
	t.Run("bad input", func(t *testing.T) {
		before := storeBytes(t, dir)
		for _, in := range []string{
			"",
			"not json " + refreshFirst,
			`{"tokens":{"refresh_token":"` + refreshFirst + `"`,
			`{"tokens":"` + refreshFirst + `"}`,
			codexAuthJSON(t, tokens) + strings.Repeat(" ", 64<<10),
		} {
			f := credenzaIn(t, 1, in, "secret", "add", "-dir", dir, "-replace", "-import", "codex-auth", "-host", "api.example.com", "codex")
			assertOneLine(t, f.errb.String())
			if !strings.HasPrefix(f.errb.String(), "credenza: codex-auth: ") {
				t.Fatalf("stderr %q", f.errb)
			}
			assertNoLeak(t, f.out.String()+f.errb.String(), refreshFirst, fileAccess, idToken)
		}
		if !bytes.Equal(before, storeBytes(t, dir)) {
			t.Fatal("store.enc changed")
		}
	})
}

func TestSecretAddImportNotChatGPT(t *testing.T) {
	dir := setupCodexDir(t)
	startServe(t, dir)
	before := storeBytes(t, dir)
	for _, in := range []string{
		codexAuthJSON(t, nil),
		codexAuthJSON(t, map[string]any{"account_id": fileAccount, "refresh_token": ""}),
	} {
		f := credenzaIn(t, 1, in, "secret", "add", "-dir", dir, "-import", "codex-auth", "-host", "api.example.com", "codex")
		if got := f.errb.String(); got != "credenza: codex-auth: the input has no refresh token (is it a ChatGPT login?)\n" {
			t.Fatalf("stderr %q", got)
		}
		assertNoLeak(t, f.out.String()+f.errb.String(), "EXAMPLE-NOT-A-SECRET-3")
	}
	if len(storedSecrets(t, dir)) != 0 || !bytes.Equal(before, storeBytes(t, dir)) {
		t.Fatal("secret saved")
	}
}

func TestSecretAddImportLeavesNoPlaintext(t *testing.T) {
	dir := setupCodexDir(t)
	startServe(t, dir)
	tokens, idToken := chatgptTokens(t)
	credenzaIn(t, 0, codexAuthJSON(t, tokens), "secret", "add", "-dir", dir, "-import", "codex-auth", "-host", "api.example.com", "codex")
	if storedRefresh(t, dir, "codex") != refreshFirst {
		t.Fatal("refresh token not stored")
	}
	if backupCount(t, dir) == 0 {
		t.Fatal("no backup written")
	}
	files := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		for _, v := range []string{refreshFirst, fileAccess, idToken} {
			if bytes.Contains(b, []byte(v)) {
				t.Errorf("%s holds a token from the input in plain text", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 2 {
		t.Fatalf("walked %d files", files)
	}
}

// TestSecretAddRefreshUncoveredHint: a profile whose token URL host the
// CA does not cover refuses the secret and names the add-domain command.
func TestSecretAddRefreshUncoveredHint(t *testing.T) {
	dir := tempStateDir(t)
	credenza(t, 0, []string{pass, pass}, "init", "-dir", dir)
	credenza(t, 0, []string{pass}, "ca", "init", "-dir", dir, "-domains", "api.example.com")
	// The profile goes in offline: profile add would refuse it too.
	path := filepath.Join(dir, "store.enc")
	d, err := store.Load(path, pass)
	if err != nil {
		t.Fatal(err)
	}
	pr, err := policy.ParseProfile(encodeBody(t, oauthProfile["profile"]))
	if err != nil {
		t.Fatal(err)
	}
	d.Profiles = map[string]policy.Profile{"example-oauth": pr}
	if err := store.Save(path, d, pass); err != nil {
		t.Fatal(err)
	}
	startServe(t, dir)
	before := storeBytes(t, dir)
	f := credenzaIn(t, 1, refreshFirst+"\n", "secret", "add", "-dir", dir,
		"-type", "refresh", "-profile", "example-oauth", "-host", "api.example.com", "example-oauth")
	want := "credenza: host auth.example.com is not covered by the CA; run: credenza ca add-domain auth.example.com\n"
	if got := f.errb.String(); got != want {
		t.Fatalf("stderr %q, want %q", got, want)
	}
	if !bytes.Equal(before, storeBytes(t, dir)) || len(storedSecrets(t, dir)) != 0 {
		t.Fatal("secret saved")
	}

	t.Run("profile add", func(t *testing.T) {
		raw := string(encodeBody(t, oauthProfile["profile"]))
		f := credenzaIn(t, 1, raw, "profile", "add", "-dir", dir, "other-oauth")
		if got := f.errb.String(); got != want {
			t.Fatalf("stderr %q, want %q", got, want)
		}
		if !bytes.Equal(before, storeBytes(t, dir)) {
			t.Fatal("profile saved")
		}
	})
}

func TestSecretAddRefreshReplace(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	s.adminOK(t, "PUT", "/v1/admin/profiles/example-oauth", oauthProfile)
	args := []string{"secret", "add", "-dir", dir, "-type", "refresh", "-profile", "example-oauth", "-host", "api.example.com", "example-oauth"}
	credenzaIn(t, 0, refreshFirst+"\n", args...)
	f := credenzaIn(t, 1, "EXAMPLE-REFRESH-2\n", args...)
	if !strings.Contains(f.errb.String(), "exists") {
		t.Fatalf("stderr %q", f.errb)
	}
	if storedRefresh(t, dir, "example-oauth") != refreshFirst {
		t.Fatal("refresh token changed without -replace")
	}
	replace := append(slices.Clone(args[:4]), append([]string{"-replace"}, args[4:]...)...)
	credenzaIn(t, 0, "EXAMPLE-REFRESH-2\n", replace...)
	if storedRefresh(t, dir, "example-oauth") != "EXAMPLE-REFRESH-2" {
		t.Fatal("refresh token not replaced")
	}
	// -replace may change the type.
	credenzaIn(t, 0, pipeValue+"\n", "secret", "add", "-dir", dir, "-replace", "-host", "api.example.com", "example-oauth")
	if sec := storedSecrets(t, dir)["example-oauth"]; sec.Type == store.TypeRefresh || sec.Value != pipeValue || sec.Profile != "" {
		t.Fatalf("replace to static: type %q profile %q", sec.Type, sec.Profile)
	}
	credenzaIn(t, 0, refreshFirst+"\n", replace...)
	if sec := storedSecrets(t, dir)["example-oauth"]; sec.Type != store.TypeRefresh || sec.Value != "" {
		t.Fatalf("replace to refresh: type %q", sec.Type)
	}
}

func TestSecretAddRefreshHeaderFixed(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	s.adminOK(t, "PUT", "/v1/admin/profiles/example-oauth", oauthProfile)
	before := storeBytes(t, dir)
	for _, extra := range [][]string{
		{"-type", "refresh", "-profile", "example-oauth"},
		{"-import", "codex-auth"},
	} {
		args := append([]string{"secret", "add", "-dir", dir, "-header", "X-Api-Key", "-host", "api.example.com"}, extra...)
		f := credenzaIn(t, 2, refreshFirst+"\n", append(args, "example-oauth")...)
		if !strings.Contains(f.errb.String(), "Authorization") {
			t.Fatalf("stderr %q", f.errb)
		}
		assertOneLine(t, f.errb.String())
	}
	if !bytes.Equal(before, storeBytes(t, dir)) {
		t.Fatal("store.enc changed")
	}
	// Authorization, given or by default, is accepted.
	credenzaIn(t, 0, refreshFirst+"\n", "secret", "add", "-dir", dir, "-header", "Authorization",
		"-type", "refresh", "-profile", "example-oauth", "-host", "api.example.com", "example-oauth")
}

func TestSecretStatusOutput(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	s.renewableSetup(t)
	s.adminOK(t, "PUT", "/v1/admin/secrets/example-token", staticSecret)
	credenzaIn(t, 0, "EXAMPLE-REFRESH-5\n", "secret", "add", "-dir", dir,
		"-type", "refresh", "-profile", "example-oauth", "-host", "api.example.com", "other-oauth")
	f := credenzaIn(t, 0, "", "secret", "status", "-dir", dir)
	out := f.out.String()
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("stdout %q, want a header and two renewable secrets", out)
	}
	if got := strings.Fields(lines[0]); !slices.Equal(got, []string{"NAME", "PROFILE", "STATE", "EXPIRES", "LAST-REFRESH", "LAST-ERROR"}) {
		t.Fatalf("header %q", got)
	}
	for i, name := range []string{"example-oauth", "other-oauth"} {
		want := []string{name, "example-oauth", "idle", "-", "-", "-"}
		if got := strings.Fields(lines[i+1]); !slices.Equal(got, want) {
			t.Fatalf("row %d %q, want %q", i+1, got, want)
		}
	}
	if strings.Contains(out, "example-token") {
		t.Fatal("static secret in the status")
	}
	assertNoLeak(t, out+f.errb.String(), refreshFirst, "EXAMPLE-REFRESH-5", staticValue)

	t.Run("no renewable secret", func(t *testing.T) {
		dir := setupDir(t)
		startServe(t, dir)
		f := credenzaIn(t, 0, "", "secret", "status", "-dir", dir)
		if got := strings.Fields(f.out.String()); len(got) != 6 {
			t.Fatalf("stdout %q, want the header only", f.out)
		}
	})
}
