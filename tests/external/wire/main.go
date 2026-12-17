// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Command wire is a build check, not a tool: it is a module of its own that
// uses the public client of credenza the way an outside program does. It
// compiles only if client/wire exposes every type its signatures need and
// no type of an internal package.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/dantoac/credenza/v4/client/wire"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: wire <config path>")
		os.Exit(2)
	}
	cfg, err := wire.LoadConfig(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	c, err := wire.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	self, err := c.Self(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(self.Name, self.Has(wire.PermMint))
}
