// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/dantoac/credenza/v4/internal/apiclient"
	"github.com/dantoac/credenza/v4/internal/service"
)

const enrollSyntax = "credenza enroll [-config <file>] [-force] <https-url>"

// enrollEvery is how often enroll asks whether the owner approved the
// key, and enrollTimeout how long it waits: a little less than serve
// keeps a pending enrollment, whose clock starts first, so the wait ends
// with "not approved" and not with the expired key's "invalid
// signature". Tests shorten enrollEvery.
var (
	enrollEvery   = 3 * time.Second
	enrollTimeout = service.PendingTTL - 30*time.Second
)

// saveConfig saves the approved configuration. Tests replace it.
var saveConfig = func(cfg *apiclient.Config, path string) error { return cfg.Save(path) }

// enroll creates a client key, sends it to the credenza at the URL,
// prints both fingerprints and waits for the owner's approval; then it
// saves the client configuration. The key never leaves this machine.
func (c *cli) enroll(args []string) int {
	// No -dir: enroll runs on the client, which has no state directory.
	fset := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	config := fset.String("config", "", "client configuration file; default $CREDENZA_CONFIG or credenza/client.json in the user configuration directory")
	force := fset.Bool("force", false, "replace an existing client configuration")
	if code, ok := c.parse(&command{fs: fset, syntax: enrollSyntax}, args, 1); !ok {
		return code
	}
	path := *config
	if path == "" {
		p, err := apiclient.DefaultConfigPath()
		if err != nil {
			return c.fail(err)
		}
		path = p
	}
	if err := checkConfigTarget(path, *force); err != nil {
		return c.fail(err)
	}

	cfg, serverFP, clientFP, err := apiclient.Enroll(c.ctx, fset.Arg(0))
	if err != nil {
		return c.fail(c.interrupted(err))
	}
	fmt.Fprintf(c.e.stdout, "client key: %s\nserver key: %s\non the credenza host run: credenza client approve <name> %s\n",
		clientFP, serverFP, clientFP)
	fmt.Fprintf(c.e.stdout, "waiting up to %v for the approval; compare the server key with the one approve shows\n", enrollTimeout)

	client, err := apiclient.New(cfg)
	if err != nil {
		return c.fail(err)
	}
	ctx, cancel := context.WithTimeout(c.ctx, enrollTimeout)
	defer cancel()
	until, _ := ctx.Deadline()
	failing := func(cause string) {
		fmt.Fprintf(c.e.stderr, "credenza: cannot reach %s (%s); still waiting until %s\n",
			cfg.URL, cause, until.Format("15:04:05"))
	}
	if err := client.WaitApproved(ctx, enrollEvery, failing); err != nil {
		if errors.Is(err, context.DeadlineExceeded) && c.ctx.Err() == nil {
			return c.fail(notApproved(err))
		}
		return c.fail(c.interrupted(err))
	}
	// A configuration may have appeared at the path during the wait.
	if err := checkConfigTarget(path, *force); err != nil {
		return c.fail(fmt.Errorf("approved as %s, but %w", cfg.Name, err))
	}
	// A failed directory sync leaves a working configuration in place.
	var syncErr *apiclient.DirSyncError
	if err := saveConfig(cfg, path); errors.As(err, &syncErr) {
		fmt.Fprintf(c.e.stderr, "credenza: warning: %v\n", syncErr)
	} else if err != nil {
		return c.fail(fmt.Errorf("approved as %s, but saving %s failed: %w", cfg.Name, path, err))
	}
	return c.done("enrolled as %s; configuration saved to %s", cfg.Name, path)
}

// interrupted turns an error caused by the end of c.ctx into
// errInterrupted.
func (c *cli) interrupted(err error) error {
	if c.ctx.Err() != nil {
		return errInterrupted
	}
	return err
}

// checkConfigTarget refuses, before any network use, a path where the
// configuration could not be saved after the approval: one that holds a
// configuration (unless force), that is not a regular file, or whose
// directory cannot be created or has a mode other than 0700. It creates a
// missing directory with mode 0700.
func checkConfigTarget(path string, force bool) error {
	if fi, err := os.Lstat(path); err == nil {
		if !force {
			return fmt.Errorf("a client configuration exists at %s; use -force to replace it", path)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", path)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return apiclient.CheckDir(dir)
}

// notApproved is enroll's error when the wait ends by its timeout. err
// is WaitApproved's, which may carry the network failure of the last
// attempt.
func notApproved(err error) error {
	var ended *apiclient.WaitEndedError
	if errors.As(err, &ended) && ended.Last != nil {
		return fmt.Errorf("not approved within %v; last attempt: %w; run credenza enroll again", enrollTimeout, ended.Last)
	}
	return fmt.Errorf("not approved within %v; run credenza enroll again", enrollTimeout)
}
