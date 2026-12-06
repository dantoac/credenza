# Changelog

## 3.0.0

Not released yet. credenza 3 replaces the SSH channels, the policy file
and the client address list of credenza 2 with named clients, a signed
API and scopes kept in the store. See [docs/spec.md](docs/spec.md) and,
to upgrade, [docs/runbook.md](docs/runbook.md), R14, "Migrate from
credenza 2".

### Breaking

- `serve -clients` is gone: the address is no longer an identity. Each
  client is enrolled with its own key (`credenza enroll`, `credenza
  client approve`) and may be limited to networks with `-from`.
- `credenza ssh-command` and `credenza ssh-admin` are gone, with their
  forced-command SSH keys. Clients use the signed HTTPS API on
  `serve -api-listen` (`:8443` by default); the owner uses the commands on
  the credenza host.
- `policy.json` and `credenza policy check` are gone. Scopes, which
  replace projects, live in the encrypted store and are managed with
  `credenza scope set|rm|list|show`, or by a client with the `scopes`
  permission through the API.
- The control socket `run/broker.sock` is gone; `run/admin.sock` serves
  the owner commands.
- The store format is version 3 (magic `CRZS`), holding secrets,
  profiles, scopes, clients, the server identity key and both CAs. A
  credenza 2 store (`FBST`) is refused at start with `store is from
  credenza 2; run credenza migrate`; `credenza migrate` converts it and
  the policy file, keeping both as `.v2` copies.
- The default token prefix is `crz_` (was `fbt_`).
- Secrets are bound to destination hosts, a credential header and deny
  paths; `secret add` needs `-host`. A token is accepted only in its
  secret's header and nowhere else in the request.
- `secret add` and `secret rm` need a running `serve`; they no longer
  edit the store offline.
- The proxy listener speaks TLS only, with its own name-constrained proxy
  CA (`serve -proxy-name`, DNS names only, default `localhost`), and asks
  every `CONNECT` for `Proxy-Authorization`.
- Audit lines have new fields (`actor`, `lease`, `scope`, `client`,
  `addr`, `diff`) and events (`direct`, `scope`, `client`, `ca`,
  `enroll`, `refresh`, `profile`); `task` and `project` are gone.
- Exit codes 3, 4 and 5 of the session verbs are gone with them.

### Added

- Named clients with the permissions `mint`, `proxy`, `scopes` and
  `hosts`; enrollment by comparing key fingerprints; `client
  pending|approve|set|rm|rekey|list`, all live.
- `credenza run`: runs a command with a scope's temporary tokens, the
  `https://` proxy and both CAs in its environment only, and revokes the
  tokens when it ends.
- Leases: a lease for its own client lasts `serve -max-self` (12h by
  default); a lease for other presenters is renewable up to
  `-max-session`.
- Renewable secrets (`secret add -type refresh`): credenza holds an OAuth
  refresh token and renews the access token itself (RFC 6749, section
  6), rotating the stored refresh token when the service does. Refresh
  profiles (`credenza profile add|rm|list|show`) and the built-in
  profile `chatgpt-codex`. The agent's own refresh is intercepted and
  never reaches the real server.
- `credenza secret status`: the state of each renewable secret
  (`ok`, `idle`, `retrying`, `needs-login`), never a value.
- `secret add -import codex-auth`: loads a Codex `auth.json` from
  standard input.
- The `codex-chatgpt` adapter of `credenza run`: Codex gets a temporary
  `CODEX_HOME` holding only the credenza token, with the user's
  configuration, sessions and history linked.
- `credenza ca add-domain`: widens the running CA with the same key, no
  restart.
- Deny paths per secret, covering their subtree in any case; the
  `X-Auth-Key` credential header.
- WebSocket openings allowed by the same `GET` rule; direct pass-through
  for clients with `-direct`.
- Automatic store backups after every change (`serve -backup-keep`).
- `serve -unlock-hint`: what clients print when credenza is locked.
- [docs/runbook.md](docs/runbook.md): R17, recover a lost credenza host,
  and R18, load a renewable secret.

### Changed

- credenza is now licensed under the Apache License 2.0 instead of the
  GNU GPL v3 or later. Copies of 2.0.0 already distributed keep their GPL
  terms.
- CI scans the full git history for leaked secrets with gitleaks on every
  push to `main` and on pull requests.
- The runbook names the Pi's host `credenza-host` instead of `credenza`;
  any hostname works.

## 2.0.0

### Breaking

- First public release, under the GNU GPL v3 or later.
- The project is renamed from fleet-broker to credenza. An existing install
  that reissues its CA as `credenza CA` must give every client the new
  certificate and rebuild its images.
  - Go module `github.com/dantoac/fleet-broker` is now
    `github.com/dantoac/credenza`.
  - The command is `credenza` (`cmd/credenza`), built as
    `dist/credenza-<os>-<arch>`; it was `broker` (`dist/broker-<os>-<arch>`).
  - Errors on stderr start with `credenza: ` instead of `broker: `, and the
    proxy's denial bodies read `credenza: denied (<reason>)`.
  - The default `-dir` is `/srv/credenza` (was `/srv/broker`). An install
    that keeps its old directory must pass `-dir /srv/broker` everywhere,
    forced commands included.
  - The 401 answer carries `WWW-Authenticate: Basic realm="credenza"` (was
    `realm="fleet-broker"`).
  - A missing state directory or store now says `(is its filesystem
    mounted?)` instead of `(is the USB stick mounted?)`.
  - The reference deployment (docs/runbook.md) uses user `credenza`,
    `/srv/credenza`, filesystem label `credenzadata`, sshd drop-in
    `10-credenza.conf`, `/usr/local/bin/credenza`, tmux session `credenza`
    and hostname `credenza`.

Unchanged: exit codes, the session and admin protocols, the store, policy
and audit log formats, the socket names (`run/broker.sock`,
`run/admin.sock`). `ssh-command` and `ssh-admin` accept a leading
`credenza` and, for old clients, still a leading `broker`.

### Added

- `credenza ca init -name <cn>` sets the CA certificate's common name,
  `credenza CA` by default (1 to 64 characters, no control characters, no
  leading or trailing space). CAs created before keep their name
  (`fleet-broker CA`) and keep working: nothing checks the common name.
- [docs/spec.md](docs/spec.md): the product specification.

## 1.2.0

- `mint <task> <project> <env>...` narrows a mint to the named grants
  (at most 3).

## 1.1.0

- Renewable leases: `renew` and `serve -max-session`.
- Secrets added, rotated and removed live through `serve`'s admin socket.
- Policy loaded over a separate admin channel (`ssh-admin`,
  `policy-load`).

## 1.0.0

- First release: encrypted store, per-task tokens with leases, TLS
  intercepting proxy, append-only audit log.
