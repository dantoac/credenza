# credenza

A credential broker for LLM agents: an encrypted store, named clients enrolled by key fingerprint, temporary tokens per scope, and a TLS-intercepting proxy that swaps each temporary token for the real secret on the way out, so the agent never sees a real credential. Go, standard library only, one static binary.

The name: a credenza was the cabinet where a servant tasted food for poison before it was served (from Latin *credere*, to trust).

Specification: [docs/spec.md](docs/spec.md).

Watch it work — 20 seconds: [docs/credenza-launch.mp4](docs/credenza-launch.mp4).

<p align="center">
  <a href="docs/credenza-launch.mp4">
    <img src="docs/credenza-launch.gif" alt="Launch video preview: AI agents need access. Not your credentials." />
  </a>
</p>

## Commands

Owner commands run on the credenza host and take `-dir <dir>` (default `/srv/credenza`). Flags go before positional arguments. `secret`, `scope`, `client`, `profile` and `ca add-domain` talk to the running `serve` over `<dir>/run/admin.sock` and take effect at once; `init`, `passwd`, `ca init` and `migrate` work on the store and refuse to run while `serve` does.

| Command | What it does |
|---|---|
| `credenza init` | create the encrypted store `<dir>/store.enc` and the server's identity key; asks for a new passphrase twice (at least 12 bytes) |
| `credenza passwd` | change the store passphrase |
| `credenza ca init [-force] [-name <cn>] (-domains d1,d2 \| -unconstrained)` | create the credenza CA, name-constrained to the listed domains |
| `credenza ca add-domain <domain>` | add a domain to the running CA, same key, no restart |
| `credenza ca-cert` | print the credenza CA certificate (PEM) |
| `credenza serve [-proxy-listen :8888] [-api-listen :8443] [-proxy-name <name>]... [-max-self 12h] [-max-session 24h] [-backup-keep 30] [-unlock-hint <text>]` | unlock the store and run the TLS proxy, the signed API and the admin socket |
| `credenza secret add [-replace] [-type static\|refresh] [-profile <p>] [-meta k=v]... [-import codex-auth] -host h1[,h2] [-header Authorization\|X-Api-Key\|X-Auth-Key] [-deny-path p1,p2] <name>` | add or replace a secret bound to its hosts; the value (or refresh token) is asked without echo or read from standard input |
| `credenza secret rm\|list\|status` | remove a secret; list secrets without values; show the state of renewable secrets |
| `credenza profile add [-replace] <name> < profile.json`, `profile rm\|list\|show` | manage refresh profiles |
| `credenza scope set <name> < scope.json`, `scope rm\|list\|show` | manage scopes |
| `credenza client pending\|approve\|set\|rm\|rekey\|list` | admit enrolled keys as named clients and manage their permissions |
| `credenza migrate [-policy <file>]` | convert a credenza 2 store and policy into credenza 3, offline |
| `credenza enroll [-config <file>] [-force] <https-url>` | on a client: create its key, enroll it and wait for the owner's approval |
| `credenza run [-config <file>] [-scope <scope>] -- <command> [args...]` | on a client: run a command with the scope's temporary tokens, the proxy and the CAs in its environment only |
| `credenza version` | print the build version |

Errors are one line starting `credenza: ` on stderr. Exit codes: 0 ok, 1 error, 2 usage; `run` exits with the command's code. Details: [docs/spec.md](docs/spec.md), [docs/policy.md](docs/policy.md) and [docs/user-manual.md](docs/user-manual.md).

## Test and build

```sh
go test -race -timeout 30m ./...
sh scripts/build.sh
```

Tests run on macOS with `-race`. `go test -race` of `cmd/credenza` takes several minutes, more than `go test`'s default 10-minute timeout on a slow machine, hence `-timeout 30m`. On Linux the race detector needs cgo and a C compiler; `TestHardenNotDumpable` runs only on Linux and passes without `-race`, for example in a rootless Podman `golang:1.27.3` container.

`scripts/build.sh` refuses a Go older than go1.27.3, builds static binaries (`CGO_ENABLED=0`) for linux/armv7, linux/arm64, linux/amd64, darwin/arm64, darwin/amd64 and freebsd/amd64 into `dist/credenza-<os>-<arch>`, and writes `dist/SHA256SUMS`.

## Docs

- [docs/user-manual.md](docs/user-manual.md): the user manual: what the owner and a laptop user do, task by task, with troubleshooting, a FAQ and a glossary.
- [docs/spec.md](docs/spec.md): what credenza 3 does and guarantees: clients, secrets, scopes, leases, network, CA, renewable secrets, store, audit log, security model.
- [docs/policy.md](docs/policy.md): the scope, secret and profile formats, path matching and every audit reason.
- [docs/runbook.md](docs/runbook.md): the reference deployment on a Raspberry Pi: install, start after a reboot, enroll a laptop, smoke test, backup, upgrade and migration, audit log rotation, recovery of a lost host and renewable secrets.
- [docs/credenza-launch.mp4](docs/credenza-launch.mp4): the 20-second launch video (animated preview at the top of this page).
- [CHANGELOG.md](CHANGELOG.md).
- [SECURITY.md](SECURITY.md): how to report a vulnerability.

## License

Copyright (C) 2026 Daniel Aguayo.

Licensed under the Apache License, Version 2.0; see [LICENSE](LICENSE).
Unless required by applicable law or agreed to in writing, credenza is
distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND.
