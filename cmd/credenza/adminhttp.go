// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"
)

const (
	// adminTimeout bounds one owner request; a change saves the store,
	// which takes one key derivation, and writes a backup.
	adminTimeout = 2 * time.Minute
	// maxAdminAnswer bounds what is read of an admin answer.
	maxAdminAnswer = 4 << 20
)

// notRunning is the error of an owner verb when no serve answers on dir.
func notRunning(dir string) error {
	return fmt.Errorf("credenza is not running on %s; start credenza serve", dir)
}

// adminDo sends one owner request over HTTP on the admin socket of a serve
// on dir. in is the request body: nil for none, []byte as is, anything
// else as JSON. out receives the answer: nil discards it, *[]byte gets it
// as is, anything else is decoded from JSON. A status other than 2xx is
// the error text the server answered; no serve on dir is notRunning.
func adminDo(dir, method, path string, in, out any) error {
	var body io.Reader
	size := int64(0)
	switch v := in.(type) {
	case nil:
	case []byte:
		body, size = bytes.NewReader(v), int64(len(v))
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		// It may hold a secret value: zeroed when the transport is done.
		body, size = newClearingBody(raw), int64(len(raw))
	}
	sock := adminSocket(dir)
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequest(method, "http://credenza-host"+path, body)
	if err != nil {
		if c, ok := body.(io.Closer); ok {
			c.Close()
		}
		return err
	}
	req.ContentLength = size
	resp, err := (&http.Client{Transport: tr, Timeout: adminTimeout}).Do(req)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
			return notRunning(dir)
		}
		var op *net.OpError
		if errors.As(err, &op) {
			return fmt.Errorf("admin socket %s: %w", sock, op.Err)
		}
		return fmt.Errorf("admin socket %s: %w", sock, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAdminAnswer))
	if err != nil {
		return fmt.Errorf("admin socket %s: %w", sock, err)
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) != nil || e.Error == "" {
			return fmt.Errorf("admin socket %s answered status %d", sock, resp.StatusCode)
		}
		// fail adds the prefix again.
		return errors.New(strings.TrimPrefix(e.Error, "credenza: "))
	}
	switch o := out.(type) {
	case nil:
	case *[]byte:
		*o = raw
	default:
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("admin socket %s: unexpected answer: %w", sock, err)
		}
	}
	return nil
}

// clearingBody is a request body that zeroes its bytes when closed. The
// transport closes a request body once it is written or the request
// failed, possibly after Do returned, so the bytes are never zeroed while
// they are being sent.
type clearingBody struct {
	*bytes.Reader
	b []byte
}

func newClearingBody(b []byte) *clearingBody {
	return &clearingBody{Reader: bytes.NewReader(b), b: b}
}

func (c *clearingBody) Close() error {
	clear(c.b)
	return nil
}

// needServe returns notRunning unless a serve answers on dir. Verbs that
// read a value call it first, so nothing is asked of a serve that is not
// there.
func needServe(dir string) error {
	if !serving(adminSocket(dir)) {
		return notRunning(dir)
	}
	return nil
}
