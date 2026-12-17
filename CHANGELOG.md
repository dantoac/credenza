# Changelog

## 4.0.0

Released 2026-12-17.

A program that manages scopes and host clients now reads them in one
snapshot and writes the whole desired set back in one change, guarded by
a generation and by its writer key and epoch. The store moves to data
version 4. See [docs/spec.md](docs/spec.md), "Snapshots and generation",
"Idempotent mint", "Revisions in use" and "Public metadata", and, to
upgrade, [docs/runbook.md](docs/runbook.md), R14, "Upgrade to data
version 4".

### Breaking

- The Go module path is `github.com/dantoac/credenza/v4`, as Go requires
  for a major version of 2 or more. A program that imports `client/wire`
  or `client/codex` imports them from that path and requires
  `github.com/dantoac/credenza/v4 v4.0.0` or later.
- The store's data version is 4. A version 3 store is migrated when it
  is opened and saved as version 4 at its next change; a credenza that
  reads only version 3 refuses it, so there is no way back without a
  backup. A version 3 store whose clients have overlapping scope or host
  prefixes is refused before anything is written: fix the prefixes with
  the previous binary first.
- After the migration every writer client (one with `scopes` and
  `hosts`) is refused snapshot writes and host rekeys (403, reason
  `fenced`) until the owner reauthorizes it, once: enroll it again
  (`credenza enroll -force`) and run `credenza client rekey <name>
  <fingerprint>`. The same holds after restoring one of `serve`'s backup
  copies.
- A store has a restore counter file, `<dir>/store.enc.counter`, next to
  `store.enc`. A store put back by other means than `credenza restore`,
  or one whose counter file is missing, marks every writer for
  reauthorization as above; `serve` prints a warning and audits it. The
  first start after the upgrade does so once (`counter-missing`), for the
  writers the migration already marked. Copy only `store.enc` as an
  off-host backup, and restore it with `credenza restore`.
- `PUT /v1/scopes` and `PUT /v1/hosts` are gone (404). Use
  `GET /v1/snapshot` and `PUT /v1/snapshot`.
- `POST /v1/hosts/{name}/rekey` needs the precondition of a snapshot
  write in its body: `generation`, `writer_id` and `writer_epoch`.
- Every host in a snapshot needs `from`. A host without it, or with
  `null`, is refused with 400; `[]` means any network.
- `credenza scope set` and `credenza scope rm` refuse a scope with live
  leases with 409 (`leased`), for every scope, not only those under a
  client's prefix. They used to replace or remove it and revoke its
  leases. Publish the change under a new name, or wait for the leases to
  end.
- `credenza scope set` and `credenza scope rm` on a scope under a
  client's scope prefix need `-break-glass` (403, reason `managed`,
  without it).
- A renewal of a lease whose scope changed since the mint is refused
  with 409 (reason `revision`) and the lease is revoked; mint a new one.
- `serve` with more than one `-proxy-name` needs `-self-proxy-name
  <name>`, one of them, and refuses to start without it. It used to
  publish the first name in sorted order.
- For programs built against earlier development versions of
  `client/wire`:
  - a `HostSpec` with a nil `From` is refused before it is sent; write
    `[]string{}` for any network;
  - `ApplySnapshot`, `RekeyHost`, `Snapshot` and `Self` return a
    `*BadAnswerError` for answers they used to accept;
  - an `APIError` literal without field names no longer compiles
    (`APIError` has a new `Code` field);
  - `SetScopes`, `SetHosts` and `HostsResult` are gone, with the routes
    they called.

### Added

- Public Go packages for other programs. `client/wire` is the client of
  the signed API: transport, server key pinning, `client.json`,
  enrollment, `self`, the CA and its metadata, leases, secret metadata,
  snapshots and the host rekey; it uses no internal type, and `credenza`
  itself uses it. `client/codex` prepares a temporary Codex home behind a
  credenza proxy, either sharing the user's Codex state, as `credenza
  run` does, or isolated from it with a template configuration that must
  store credentials in a file.
- Enrollment follows the permissions: a client approved without `proxy`
  gets no proxy secret, and one approved with it is refused if the
  server sends none.
- Snapshots: `GET /v1/snapshot` reads the scopes, host clients,
  generation, writer id and writer epoch of a client from one view, with
  a hash per scope; `PUT /v1/snapshot` applies the whole desired set in
  one change only when the generation, writer id (the fingerprint of the
  signing key) and writer epoch are the current ones. Its answer carries
  the new generation, the scopes kept for their leases (`retained`) and
  the proxy secret of each host created, once. A change saved whose
  backup or audit write failed answers 200 with `warning`.
- `credenza restore <file>`, offline: installs a copy of the store (a
  backup copy or an off-host copy of `store.enc`, data version 3 or 4)
  with every writer marked for reauthorization and nothing else changed.
  The file must open with the passphrase of the current store; the
  replaced store is kept under `backup/`; the restore is audited
  (`restore`). See [docs/runbook.md](docs/runbook.md), R17.
- Restore counter: every save of the store raises a counter kept in the
  store and in `store.enc.counter`; `serve` compares them when it starts
  and before every change, and on a difference refuses every writer's
  snapshot writes and host rekeys until `credenza client rekey`, with a
  `restore` deny event (`counter-<missing|differs|invalid> writers=<n>`).
  See [docs/spec.md](docs/spec.md), "Store, backup and unlock".
- Writer fencing: a writer epoch per client, 1 at approval, raised by
  `credenza client rekey`, which also replaces the key. A plan signed by
  another key or carrying another epoch is refused (403, `fenced`).
- Retired scopes: a scope with live leases that a snapshot leaves out is
  kept for those leases only. They still renew; a new mint of it is
  refused (403, `retired`). `scope set` on it, or naming it again in a
  snapshot, clears the mark.
- Stable 409 codes: a conflict answers `{"error": "...", "code": ...}`
  with `generation` (read a new snapshot), `leased` (a scope with live
  leases cannot change) or `foreign` (the host name belongs to another
  client); `client/wire` exposes it as `APIError.Code`.
- Idempotent mint: `POST /v1/leases` takes an optional `operation_id`
  (32 lowercase hex digits). The same id with the same request returns
  the same live lease (audit allow `replay`); with another request it is
  409 (`operation`); after the lease ended it is 404 (`gone`).
  `GET /v1/leases` shows `operation_id` and `created_at`.
- Public metadata: `GET /v1/secrets` gives the assigned secrets' names,
  hosts, header, deny paths, type, profile, public meta and refresh
  routing, never a value; `GET /v1/ca/metadata` gives the credenza CA and
  the proxy CA under their own labels, with `proxy_name` and their
  generation.
- `serve -self-proxy-name <name>` chooses which of several `-proxy-name`
  values `GET /v1/self` and `GET /v1/ca/metadata` publish as
  `proxy_name`. With one `-proxy-name` that name is published, as before.
- `GET /v1/self` publishes `max_session`, the `serve -max-session` in
  force in whole seconds, and `client/wire` exposes it as
  `Self.MaxSessionSeconds`. `Self` refuses a value outside 60 to 2592000,
  and a client with `mint` refuses an answer without it. Enrollment does
  not need it.
- Owner lease revocation: `credenza lease revoke <id>` ends one live
  lease of any client, and `credenza lease revoke -scope <name>` ends
  every live lease of a scope, through the admin socket
  (`DELETE /v1/admin/leases/{id}`, `DELETE /v1/admin/leases?scope=<name>`).
  Each lease revoked has its own `revoke` audit line, actor `owner`,
  reason `by-id client=<client>` or `by-scope client=<client>`. By id an
  unknown or ended lease is a not-found error; by scope, nothing to
  revoke is not an error.
- `lease revoke -scope` retires first: it marks the scope retired (the
  mark of a scope a snapshot keeps for its leases; audit `scope`, reason
  `retire`), then revokes its live leases, so a lease minted while the
  command runs does not survive it and no new lease of the scope is
  minted afterwards. The answer of `DELETE /v1/admin/leases?scope=<name>`
  adds `"retired"`. `scope set`, or the scope named again in its
  writer's snapshot, clears the mark.
- Owner lease list: `credenza lease list [-json]` (`GET
  /v1/admin/leases`) lists every live lease of every client with its id,
  client, scope, `operation_id`, creation and expiry, never a token.
- Audit: `client` lines `add`, `rm` and `from` for each host a snapshot
  created, removed or moved, each with its own diff; the reasons listed
  above. See [docs/policy.md](docs/policy.md), "Reasons".
- `client/wire` types that carry a proxy secret or a token
  (`CreatedHost`, `SnapshotResult`, `RekeyResult`, `Token`, `Lease`)
  have a `LogValue`, so `log/slog` never prints the secret. Log the
  value itself, not a slice of them: `slog` does not ask the elements of
  a slice.

### Changed

- The generation of a snapshot counts scopes, clients without their
  proxy secrets, the public metadata of secrets, routing changes of a
  profile and writer epochs. A secret's value, a refresh token, a proxy
  secret or the CA does not move it.
- Scope and host prefixes of different clients may not overlap.

## 3.0.0

Tagged as v3.0.0. credenza 3 replaces the SSH channels, the policy file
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
