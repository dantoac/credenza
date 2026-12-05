// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Package refresh renews the access token of a renewable secret with an
// OAuth refresh token (RFC 6749, section 6), as its profile says.
package refresh

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dantoac/credenza/internal/policy"
)

// DefaultLifetime is how long an access token lives when no source of the
// profile gives an expiry.
const DefaultLifetime = 10 * time.Minute

const (
	maxResponse = 64 << 10
	// maxExpiry keeps every expiry far from time overflow: 9999-12-31.
	maxExpiry = 253402300799
	// maxExpiresIn is the largest expires_in, in seconds, that is
	// accepted; a bigger value does not give a lifetime.
	maxExpiresIn = 100 * 365 * 24 * 3600
)

// errorCode is what an error code of the endpoint must look like to be
// kept; anything else is dropped so no response text reaches an error.
var errorCode = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// Result is a successful renewal.
type Result struct {
	AccessToken string
	// RefreshToken is the new refresh token, or empty when the response
	// has none or repeats the one that was sent.
	RefreshToken string
	Expires      time.Time
	// Source is where Expires comes from: "expires_in", "jwt-exp",
	// "fixed" or "default".
	Source string
}

// PermanentError is a refusal of the endpoint that retrying will not fix:
// status 400 or 401, such as invalid_grant. The secret needs a new login.
type PermanentError struct {
	Status int
	// Code is the endpoint's error code, only if it is 1 to 64 lowercase
	// letters, digits or underscores; otherwise empty.
	Code string
}

func (e *PermanentError) Error() string {
	return fmt.Sprintf("refresh refused: status %d %s", e.Status, e.Code)
}

// NewHTTPClient returns the client credenza renews with: 30 seconds in
// total, no proxy, TLS 1.2 or later with the system roots, and no
// redirects followed.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			MaxIdleConns:          2,
			IdleConnTimeout:       30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Exchange trades refreshToken for a new access token at p.TokenURL. A
// *PermanentError means the endpoint refused the refresh token; any other
// error is transient. No error carries refreshToken or response text.
func Exchange(ctx context.Context, hc *http.Client, p policy.Profile, refreshToken string, now time.Time) (Result, error) {
	if hc == nil {
		hc = NewHTTPClient()
	}
	body, ctype, err := requestBody(p, refreshToken)
	if err != nil {
		return Result{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.TokenURL, bytes.NewReader(body))
	if err != nil {
		return Result{}, errors.New("refresh: bad token URL")
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("Accept", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return Result{}, fmt.Errorf("refresh: request failed: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return Result{}, errors.New("refresh: reading response failed")
	}
	if len(raw) > maxResponse {
		return Result{}, fmt.Errorf("refresh: response over %d bytes", maxResponse)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		return parseSuccess(p, raw, refreshToken, now)
	case http.StatusBadRequest, http.StatusUnauthorized:
		return Result{}, &PermanentError{Status: resp.StatusCode, Code: errorCodeOf(raw)}
	}
	return Result{}, fmt.Errorf("refresh: unexpected status %d", resp.StatusCode)
}

func requestBody(p policy.Profile, refreshToken string) ([]byte, string, error) {
	pairs := make(map[string]string, len(p.Extra)+3)
	for k, v := range p.Extra {
		pairs[k] = v
	}
	pairs["grant_type"] = "refresh_token"
	pairs["client_id"] = p.ClientID
	pairs["refresh_token"] = refreshToken

	if p.Encoding == "form" {
		v := make(url.Values, len(pairs))
		for k, s := range pairs {
			v.Set(k, s)
		}
		return []byte(v.Encode()), "application/x-www-form-urlencoded", nil
	}
	b, err := json.Marshal(pairs, json.Deterministic(true))
	if err != nil {
		return nil, "", errors.New("refresh: cannot encode request")
	}
	return b, "application/json", nil
}

// errorCodeOf returns the error code of a refusal, or "".
func errorCodeOf(raw []byte) string {
	var r struct {
		Error any `json:"error"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return ""
	}
	var code string
	switch e := r.Error.(type) {
	case string:
		code = e
	case map[string]any:
		code, _ = e["code"].(string)
	}
	if !errorCode.MatchString(code) {
		return ""
	}
	return code
}

func parseSuccess(p policy.Profile, raw []byte, sent string, now time.Time) (Result, error) {
	var r struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    any    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return Result{}, errors.New("refresh: response is not a token response")
	}
	if r.AccessToken == "" {
		return Result{}, errors.New("refresh: response has no access_token")
	}
	if !cleanToken(r.AccessToken) {
		return Result{}, errors.New("refresh: access_token is not usable as a header value")
	}
	res := Result{AccessToken: r.AccessToken}
	if r.RefreshToken != "" && r.RefreshToken != sent {
		if !cleanToken(r.RefreshToken) {
			return Result{}, errors.New("refresh: refresh_token is not usable")
		}
		res.RefreshToken = r.RefreshToken
	}
	res.Expires, res.Source = expiry(p, r.ExpiresIn, r.AccessToken, now)
	return res, nil
}

// cleanToken reports whether s has no control bytes and no space at either
// end, so it is safe as a header value.
func cleanToken(s string) bool {
	if s == "" || s[0] == ' ' || s[len(s)-1] == ' ' {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// expiry walks the profile's lifetime sources in order; the first that
// gives a value wins.
func expiry(p policy.Profile, expiresIn any, access string, now time.Time) (time.Time, string) {
	for _, src := range p.Lifetime {
		switch src {
		case "expires_in":
			if d, ok := expiresInDuration(expiresIn); ok {
				return now.Add(d), "expires_in"
			}
		case "jwt-exp":
			if t, ok := jwtExp(access); ok {
				return t, "jwt-exp"
			}
		default:
			if d, err := time.ParseDuration(src); err == nil && d > 0 {
				return now.Add(d), "fixed"
			}
		}
	}
	return now.Add(DefaultLifetime), "default"
}

// expiresInDuration reads expires_in, a number of seconds that servers
// send as a JSON number or, less often, as a string.
func expiresInDuration(v any) (time.Duration, bool) {
	var sec float64
	switch n := v.(type) {
	case float64:
		sec = n
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err != nil {
			return 0, false
		}
		sec = f
	default:
		return 0, false
	}
	if !(sec > 0) || sec > maxExpiresIn {
		return 0, false
	}
	return time.Duration(sec * float64(time.Second)), true
}

// jwtExp reads exp from the body of a three-part JWT. The signature is not
// checked: the value only schedules the next renewal.
func jwtExp(tok string) (time.Time, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return time.Time{}, false
	}
	var c struct {
		Exp float64 `json:"exp"`
	}
	if json.Unmarshal(b, &c) != nil {
		return time.Time{}, false
	}
	if !(c.Exp > 0) || c.Exp > maxExpiry {
		return time.Time{}, false
	}
	sec, frac := math.Modf(c.Exp)
	return time.Unix(int64(sec), int64(frac*1e9)), true
}
