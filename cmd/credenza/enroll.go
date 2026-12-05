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

	"github.com/dantoac/credenza/internal/apiclient"
)

const enrollSyntax = "credenza enroll [-config <file>] [-force] <https-url>"

// enrollEvery is how often enroll asks whether the owner approved the
// key, and enrollTimeout how long it waits: as long as serve keeps a
// pending enrollment. Tests shorten enrollEvery.
var (
	enrollEvery   = 3 * time.Second
	enrollTimeout = 15 * time.Minute
)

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
	if err := client.WaitApproved(ctx, enrollEvery); err != nil {
		if errors.Is(err, context.DeadlineExceeded) && c.ctx.Err() == nil {
			return c.fail(fmt.Errorf("not approved within %v; run credenza enroll again", enrollTimeout))
		}
		return c.fail(c.interrupted(err))
	}
	if err := cfg.Save(path); err != nil {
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

// checkConfigTarget refuses, before any network use, a path that holds a
// configuration (unless force) or whose directory exists with a mode
// other than 0700, where the configuration could not be saved.
func checkConfigTarget(path string, force bool) error {
	if _, err := os.Lstat(path); err == nil {
		if !force {
			return fmt.Errorf("a client configuration exists at %s; use -force to replace it", path)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := apiclient.CheckDir(filepath.Dir(path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
