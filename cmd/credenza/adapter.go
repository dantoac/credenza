// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"path/filepath"
	"time"
)

// An adapter prepares, for one tool, what the tool reads to log in, from
// the token of a renewable secret: files under run's temporary directory
// and variables. The token's own variable is then not exported.
type adapter interface {
	name() string
	// prepare writes what the tool reads under dir and returns the
	// variables to set and those to remove. getenv and home are the
	// inherited environment and the user's home ("" when unknown); note
	// takes a fixed one-line note for stderr. Its errors and notes never
	// carry a value.
	prepare(dir string, tok issued, now time.Time, getenv func(string) string, home string, note func(string)) (set map[string]string, unset []string, err error)
}

// adapterFor is the adapter of a secret's profile and a command, or nil.
// The tool is the command's base name. The table is fixed.
func adapterFor(profile, command string) adapter {
	if profile == codexProfile && filepath.Base(command) == "codex" {
		return codexChatGPT{}
	}
	return nil
}

// adapted is what the adapters of a lease prepared: the variables they
// set and those they remove, each with the adapter's name, and the envs
// of the tokens they took.
type adapted struct {
	set   map[string]string
	unset []string
	by    map[string]string
	took  map[string]bool
}

// prepareAdapters runs the adapter of each token of tokens that has one
// for command, in dir. A lease with two tokens for the same adapter is
// refused before anything is written. Its errors never carry a value.
func prepareAdapters(dir string, tokens []issued, command string, now time.Time, getenv func(string) string, home string, note func(string)) (adapted, error) {
	ad := adapted{set: map[string]string{}, by: map[string]string{}, took: map[string]bool{}}
	var jobs []issued
	seen := map[string]bool{}
	for _, t := range tokens {
		a := adapterFor(t.Profile, command)
		if a == nil {
			continue
		}
		if err := checkEnvName(t.Env); err != nil {
			return adapted{}, err
		}
		if seen[a.name()] {
			return adapted{}, fmt.Errorf("scope has two secrets for the %s adapter; narrow it with -scope", a.name())
		}
		seen[a.name()] = true
		jobs = append(jobs, t)
	}
	// One adapter per tool, so the names one sets or removes are its own.
	for _, t := range jobs {
		a := adapterFor(t.Profile, command)
		set, unset, err := a.prepare(dir, t, now, getenv, home, note)
		if err != nil {
			return adapted{}, err
		}
		for k, v := range set {
			ad.set[k], ad.by[k] = v, a.name()
		}
		for _, k := range unset {
			ad.unset = append(ad.unset, k)
			ad.by[k] = a.name()
		}
		ad.took[t.Env] = true
	}
	return ad, nil
}

// checkEnvName refuses a token env that is not a variable name.
func checkEnvName(env string) error {
	if !envName.MatchString(env) {
		return fmt.Errorf("the credenza answered a token for %q, which is not a variable name", printableName(env))
	}
	return nil
}
