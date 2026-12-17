# credenza specification

credenza is a credential broker for LLM agents. It keeps real secrets in an
encrypted store, hands each client temporary tokens in their place, and
runs an HTTPS proxy that swaps a token for the real secret on the way out.
The agent never holds a real credential.

This document describes credenza 3. Commands and flags:
[README](../README.md). Scope, secret and profile formats:
[policy.md](policy.md). Reference deployment: [runbook.md](runbook.md).
Task by task: [user-manual.md](user-manual.md).

## Hard rule

Secrets never live in the environment of any LLM. credenza never returns a
real secret to anyone, the owner included: it injects it into the outgoing
request. No API answer, no audit line and no log line carries a secret
value, a refresh token or a real access token.

## Roles

- **Owner**: the person who runs `credenza serve` on the credenza host and
  uses the owner verbs there. The owner verbs talk to `serve` over the
  admin socket, `<dir>/run/admin.sock` (mode 0600 in a 0700 directory):
  the file permissions are the authentication. In the audit log the owner
  is the actor `owner`.
- **Client**: a named machine or program enrolled with its own key. Each
  client holds a set of permissions (see "Permissions").
- **Agent**: the program that receives temporary tokens, through
  `credenza run` on a laptop or through a client with the `mint`
  permission that starts it elsewhere.

## Clients

- A client has a name (`^[a-z0-9][a-z0-9._-]{0,63}$`; `owner` is
  reserved), an Ed25519 key, a proxy secret when it has the `proxy`
  permission, and the settings the owner gives it. Clients are added,
  changed and removed while `serve` runs, with no restart and no
  passphrase, and without touching other clients' tokens.
- The network address is not an identity. A client may be limited to a
  list of networks (`-from`, CIDR prefixes); an empty list allows every
  address. Fixed machines get one; a laptop usually does not.
- **Enrollment by fingerprint**, with no code to copy:
  1. On the client, `credenza enroll https://credenza-host:8443` creates
     the key locally and prints two fingerprints: its own and the one of
     the server that answered.
  2. On the credenza host, `credenza client pending` lists waiting keys
     and `credenza client approve <name> <fingerprint>` prints the
     server's own fingerprint next to the client's, for the owner to
     compare with what the client showed, and asks for `yes`. The private
     key never leaves the client.
  3. `enroll` polls every 3 seconds and, once approved, saves its
     configuration (`client.json`, mode 0600 in a 0700 directory).
- A pending enrollment lives in memory only: at most 16 at once, at most
  2 from one source (an IPv4 address or an IPv6 /64), each for 15
  minutes. `POST /v1/enroll` accepts 5 requests a minute per address.
- `credenza client rm <name>` removes the client, revokes its leases,
  drops it as presenter of other leases and closes its open connections.
  `credenza client rekey <name> <fingerprint>` gives it a newly enrolled
  key and a new proxy secret, keeps its leases and closes its connections.
  It is also the break-glass of a snapshot writer: in the same audited
  change the client's writer epoch rises (see "Snapshots and
  generation"), so the old key and every plan made under the old epoch
  are refused.
- A fingerprint is the first 10 bytes of the SHA-256 of the public key,
  base32 without padding, in four groups: `AAAA-BBBB-CCCC-DDDD`.

## Permissions

| Permission | What it allows |
|---|---|
| `mint` | ask for leases on the scopes in its `-mint` list, renew and revoke its own leases |
| `proxy` | use the proxy, presenting tokens of leases that name it as a presenter |
| `scopes` | create, change and delete scopes under its `-scope-prefix`, using only the secrets in its `-scope-secrets`; list those secrets by name, never by value |
| `hosts` | create and remove clients that hold only `proxy`, under its `-host-prefix` |

- Only the owner grants permissions, on the credenza host
  (`client approve` and `client set`).
- `-default-scope` is the scope minted when a request names none; it must
  be in `-mint`. `client approve -mint <scope>` and `client set -mint`
  need the scope to exist.
- A scope a client creates through `PUT /v1/snapshot` joins that client's
  own mint list; the owner does not add it.
- The scope prefixes of two clients never overlap, nor do their host
  prefixes: one may not start with the other (`pool` and `pool2/` overlap,
  since both hold `pool2/x`). A scope prefix and a host prefix are
  separate namespaces and may share text. `client approve` and `client
  set` refuse an overlap.
- A client with `scopes` cannot reach a secret the owner did not assign it,
  nor point a secret at another destination: the binding of a secret is
  the owner's (see "Secrets").
- A client created through `hosts` has only `proxy`, accepts tokens from
  its creator, and has a proxy secret that `PUT /v1/snapshot` shows once.
- `-direct` (needs `proxy`) turns on direct pass-through (see "Network").
  `-max-conns` sets the client's proxy connection limit (0 for the default
  of 32, at most 256).
- Every change made through the API is written to the audit log with the
  client's name and the difference.

## Secrets

A secret has a name (`^[a-z0-9][a-z0-9._-]{0,63}$`), a type and a binding
the owner fixes when loading it:

- the destination hosts (`-host`), lowercase DNS names with a dot;
- the header it travels in (`-header`), from a list fixed in code:
  `Authorization`, `X-Api-Key`, `X-Auth-Key`. `Authorization` keeps the
  scheme the agent sent; the other two carry the raw value;
- the paths it is never sent to (`-deny-path`).

Values enter only through the owner verbs on the credenza host. A static
value must be valid UTF-8 with no control character and no leading or
trailing space; read from standard input it is at most 64 KiB.

- `secret add -replace` replaces the whole secret: value, hosts, header
  and deny paths. It revokes every lease holding a token for it, since a
  token keeps the binding it was minted with.
- `secret rm` refuses a secret a scope uses; otherwise it removes it,
  drops it from every client's `-scope-secrets` and revokes its leases.
- Every binding host must be inside the CA's name constraints, else
  `secret add` fails with the exact `credenza ca add-domain` command to
  run. credenza never widens the CA by itself.

### Deny paths

A deny path covers itself, its trailing-slash form and its whole
subtree, segment by segment and case-insensitively: `/admin` (or
`/admin/`) denies `/admin`, `/admin/`, `/admin/keys` and `/Admin/Keys`,
but not `/administrator`. A request on a deny path is refused with reason
`forbidden-path`, whatever the scope allows.

### One credential header per request

A forwarded request carries the token in exactly one header, the one the
secret is bound to. A token in another header (`header`), the same token
also in a second credential header (`token`), the token in any other
header value, in the path or in the query (`token-elsewhere`), or a
query that does not decode (`bad-query`) is refused. The only exception
is the intercepted agent refresh of a renewable secret, which is never
forwarded (see "Renewable secrets").

## Scopes

A scope is a named set of grants. Its name is one to four `/`-separated
parts of letters, digits, `.`, `_` or `-` (`laptop-dev`, `pool/app`).
Each grant names a secret, the variable the token is exported as, the
token's lifetime, a token prefix, and the hosts, methods and paths the
token may reach. A scope only narrows a secret's binding: every rule host
must be a host of the secret, and no rule path may be a deny path of the
secret or lie inside one. The format is in [policy.md](policy.md).

- A token is the grant's `token_prefix` (`crz_` when empty) followed by
  43 base64url characters (32 random bytes).
- A scope with a live lease is a revision in use: nobody changes or
  removes it (409, see [Revisions in use](#revisions-in-use)). Replacing
  or removing a scope without one revokes the leases left of it.
- A scope under a client's scope prefix belongs to that client, which
  writes it through `PUT /v1/snapshot`. The owner changes or removes it
  only with `credenza scope set|rm -break-glass`, and not while it has a
  live lease (409). Outside every client's prefix the owner verbs are as
  above.

## Leases

A lease is what one mint creates: one token per grant (or per grant named
in the request, at most 3), an owner (the client that asked) and a list
of presenters (the clients that may use its tokens through the proxy).
Its id is `ls_` followed by 16 random bytes in base64url.

- **For its own owner** (no presenters, or only itself): the owner needs
  `proxy`. The lease lasts a fixed `serve -max-self` (12 h by default,
  1m to 720h) and cannot be renewed. `credenza run` asks for this kind.
- **For other presenters**: each presenter must exist, hold `proxy` and
  list the owner in its `-accept`; the owner cannot be among them. Each
  token lasts its grant's `ttl`; `POST /v1/leases/{id}/renew` extends it
  up to `serve -max-session` (24 h by default, 1m to 720h) after the
  mint, and re-reads the scope and the presenters: a lost permission, a
  removed scope or a presenter that no longer accepts the owner revokes
  the lease.
- Only the owner of a lease renews or revokes it through the API. An
  unknown lease and another client's lease get the same 404.
- **Owner revocation.** The owner ends live leases of any client with
  `credenza lease revoke <id>` or `credenza lease revoke -scope <name>`
  (also spelled `--scope`), over the admin socket. Each lease revoked
  loses all its tokens at once, as with `DELETE /v1/leases/{id}`, and
  writes its own `revoke` audit line, actor `owner`, with the lease, its
  scope and reason `by-id client=<client>` or `by-scope client=<client>`
  (see [policy.md](policy.md), "Reasons"). By id, a lease that is
  unknown, already revoked or whose tokens all expired is a not-found
  error that names the id (exit 1).
- **Revoke by scope retires first.** `lease revoke -scope <name>` first
  marks the scope *retired*, the same mark a snapshot sets on a scope it
  keeps for its leases (see [Revisions in use](#revisions-in-use)), and
  then revokes every live lease minted from it, of every client. The mark
  is saved in the store, raises the generation and writes a `scope`
  audit line, actor `owner`, reason `retire`, diff
  `~ scope <name> retired=true`. While the command runs, mints and renews
  wait; a mint of the scope that started before the mark was published
  either ends first and its lease is revoked by the command, or sees the
  mark and is refused (403, deny `retired`). After the command no client
  mints a new lease of the scope; a lease of a retired scope would still
  renew, but the command left none. A scope already retired is not saved
  again, and a scope that does not exist is not marked. No live lease
  revokes nothing and exits 0, so the command can be repeated. The
  command prints the leases it revoked and
  `credenza: scope <name> retired: <n> lease(s) revoked` (without
  `retired` for a scope that does not exist). When the mark cannot be
  saved the leases are still revoked and the command fails, so it can be
  run again.
- **Clearing the mark.** The scope takes new leases again when the owner
  sets it with `credenza scope set <name>` (the same content is enough;
  a scope under a client's scope prefix needs `-break-glass`).
- **The mark under a client's scope prefix.** There the mark set by
  `lease revoke -scope` lasts only until that client's next snapshot that
  includes the scope: a `PUT /v1/snapshot` naming it in the desired set
  clears the mark and puts the scope in that client's own `mint` list,
  also when the owner had taken it out.
- **Retiring such a scope for good.** The owner asks the client with the
  prefix to drop the scope from its desired set. A snapshot that leaves
  it out removes it, since it has no live lease, and it stays removed
  while later snapshots leave it out. To stop only another client, the
  owner removes the scope from that client's `mint` list (`credenza
  client set -mint`); a snapshot does not add it back there. Removing it
  from the `mint` list of the client with the prefix holds only until
  that client's next snapshot that includes the scope.
- **Owner lease list.** `credenza lease list` prints every live lease of
  every client: id, client, scope, `operation_id` (`-` when none),
  creation and expiry, in UTC, sorted by client then creation time;
  `-json` (also `--json`) prints the same as a JSON array. It never
  shows a token. Like the other owner reads it writes no audit line.
- Admin routes: `DELETE /v1/admin/leases/{id}` answers
  `{"revoked": [{"lease", "scope", "client"}]}`;
  `DELETE /v1/admin/leases?scope=<name>` answers
  `{"retired": <bool>, "revoked": [...]}`; `GET /v1/admin/leases`
  answers `[{"lease", "client", "scope", "operation_id", "created_at",
  "expires"}]`, `operation_id` absent for a lease minted without one.
- A token presented by a client not in the lease's presenters, or by one
  that no longer accepts the lease's owner, is refused (`presenter`).
- Tokens live only in memory. A restart of `serve` invalidates them all.
- A request in flight, such as a streamed reply or a WebSocket, ends when
  its token is revoked or dropped, or within 5 seconds after its lease
  runs out.
- `serve` holds at most 1024 live tokens.

### Idempotent mint

A mint may carry `"operation_id"`: 32 lowercase hex digits the client
chooses, so that a mint whose answer was lost can be sent again.

- The id belongs to the client that mints. It is bound to the canonical
  request: the scope after the default scope is resolved, the env names
  sorted and the presenters sorted without repeats (a lease for the
  client itself is the same request with or without its own name).
- The same id with the same request answers the same lease again, with
  its live tokens, while the lease lives. Mints of one id sent at the
  same time mint once. The audit log records an allow with reason
  `replay`. A replay opens no lease, so it is answered also after the
  scope was retired (see [Revisions in use](#revisions-in-use)).
- The same id with another request is 409. After the lease was revoked
  or ran out the id is 404 (deny `gone`): a replay never answers a dead
  token. Mint under a new id.
- The record of an id is written only after the mint passed its last
  check and its audit lines, lives in memory beside the tokens and lasts
  `serve -max-session` (or `-max-self` when longer) after the mint. The
  records are capped at 1024; at the cap the records of ended leases go
  first, oldest first, and their ids become new again. A restart of
  `serve` forgets every record, as it does every token: the same id then
  mints a new lease and the old tokens are dead.
- `GET /v1/leases` lists for each lease `{"lease", "scope",
  "presenters", "expires", "operation_id", "created_at"}`;
  `operation_id` is absent for a lease minted without one, and
  `created_at` is the mint time.

### Revisions in use

A scope with a live lease is a revision in use. Its content does not
change while a lease of it lives.

- `PUT /v1/snapshot` keeps it when the desired set leaves it out and
  refuses other content under its name (see
  [Snapshots and generation](#snapshots-and-generation)).
- A scope kept that way is *retired*: its leases renew as before, up to
  `-max-session`, and no client opens a new lease on it (403, deny
  `retired`), so it drains. `credenza lease revoke -scope` sets the same
  mark on any scope before it revokes its leases (see "Leases"). The mark
  lasts until the next snapshot of its writer that includes the scope,
  until the owner sets it with `credenza scope set`, or until the scope is
  removed. It is saved in the store, and the audit diff shows it as
  `~ scope <name> retired=true`.
- `credenza scope set` with other content and `credenza scope rm`,
  with or without `-break-glass`, answer 409 and change nothing. This is
  a deliberate change: before, a replace or remove revoked the leases.
  To change such a scope, publish the change under a new name, wait for
  its leases to end, take the scope from the clients that mint it
  (`credenza client set`), which revokes their leases of it, or revoke
  them with `credenza lease revoke -scope <name>` (see "Leases").
- A renew checks that the scope's content hash is still the one the
  lease was minted from; a scope changed behind `serve` ends the lease
  (409, deny `revision`).
- A mint and a change that keeps or removes scopes by their leases are
  ordered: either the mint comes first and the change sees its lease, or
  the change comes first and the mint is refused. A lease is never
  answered on a revision the same change removes.

## Network

`serve` listens on two TCP addresses and one socket:

| Listener | Default | Who |
|---|---|---|
| proxy (`-proxy-listen`) | `:8888` | clients with `proxy` |
| API (`-api-listen`) | `:8443` | enrolled clients; `POST /v1/enroll` is open |
| admin socket | `<dir>/run/admin.sock` | the owner |

A client with only `proxy` never reaches the API.

### Proxy

- The proxy listener speaks TLS only, with a certificate from its own
  proxy CA (see "CA"). The proxy URL is `https://` and names the proxy by
  DNS name; a clear-text request sent to the port gets Go's plain-HTTP
  400 answer and is not counted.
- It answers `CONNECT` only, with `Proxy-Authorization: Basic` of the
  client's name and proxy secret. A missing or wrong one gets `407` with
  `Proxy-Authenticate: Basic realm="credenza"` and the connection stays
  open for the repeated `CONNECT` (git sends the header only after a 407).
- Only port 443. A host that a live token the client may present allows
  (or the refresh host of one of its renewable secrets) is intercepted
  with a leaf from the credenza CA; the token in the secret's header is
  replaced by the real secret when the scope allows the host, method and
  path, the path is clean and not denied, and the client may present the
  token. Otherwise the request is refused and never forwarded.
- **WebSocket.** An opening `GET` with `Upgrade: websocket` goes through
  every check of a `GET` and is allowed by the same `GET` rule; there is
  no separate WebSocket permission. Its allow line has reason
  `websocket`. Any other upgrade is refused (`upgrade`).
- **Direct pass-through.** A client with `-direct` may `CONNECT` to a host
  no token covers: credenza resolves the name, refuses every address that
  is not public (private, CGNAT, link-local, loopback, multicast,
  documentation and benchmarking ranges, IPv6 outside `2000::/3`, Teredo,
  6to4), dials a vetted address and splices the tunnel without reading
  it. The audit line is event `direct` with `target=<ip:port>`. Two
  consequences: a host leaves interception when the client's last live
  token for it expires, from then on its `CONNECT` goes direct and the
  placeholder token the agent still holds reaches the upstream, worthless;
  and the address check runs on the credenza host, where the well-known
  NAT64 prefix `64:ff9b::/96` is refused but a network-specific NAT64
  prefix of the credenza host's own network (inside `2000::/3`) and the
  credenza host's own public address pass as public. A network-specific
  NAT64 prefix maps to IPv4 addresses, private ones included, so on a
  credenza host whose network has one, a direct tunnel can reach private
  IPv4 hosts through it, around the rule above. Do not give `-direct` on
  such a network, or filter the prefix on the credenza host.
- Limits: 256 open connections in total; 64 not yet authenticated, 8 per
  source, each for at most 30 seconds; 32 per client unless `-max-conns`
  says otherwise; the 20th denied request on one tunnel closes it; a
  client's denials are written at one a second on average, in bursts of
  200, and the rest counted (`rate-limited`).

### API

- TLS 1.3 with a certificate `serve` makes from its identity key. The
  client pins the server's full public key, saved at enrollment, and does
  not check the name, so any name or address of the credenza host works.
  No session tickets.
- Every request except `POST /v1/enroll` is signed with the client's key.
  Headers: `Credenza-Key` (the client's fingerprint), `Credenza-Time`
  (Unix seconds), `Credenza-Nonce` (16 random bytes, base64url without
  padding) and `Credenza-Signature` (Ed25519, standard base64) over:

  ```
  "credenza-v1\n" + method + "\n" + path with query + "\n" + time + "\n"
    + nonce + "\n" + hex(SHA-256 of the body) + "\n" + server fingerprint
  ```

  A request outside ±120 seconds of the server clock is refused
  (`clock skew: server <time>, request <time>`, 401); a nonce is
  remembered 240 seconds and a repeat is refused (401). An unknown key and
  a bad signature both read `invalid signature`. A key still pending gets
  403 with `"pending": true`.
- Bodies up to 256 KiB. A client may hold 16 connections and 8 requests
  in progress; 64 unauthenticated connections in total, 8 per source,
  each closed after 10 seconds without a signed request.
- Routes:

| Route | Permission | What it does |
|---|---|---|
| `POST /v1/enroll` | none | register a key as pending |
| `GET /v1/self` | enrolled | the client's name, permissions, assignments (default scope, `mint`, `scope_prefix`, `scope_secrets`, `host_prefix`, `from`, `direct`, `max_conns`), `max_session`, `proxy_port`, `proxy_name` when `serve` has a `-proxy-name`, the unlock hint, and `proxy_secret` only for a client with `proxy` |
| `GET /v1/ca` | enrolled | the credenza CA, then the proxy CA (PEM) |
| `GET /v1/ca/metadata` | enrolled | the same two CAs, each under its own label, with `proxy_name` and their `generation` |
| `POST /v1/leases` | `mint` | mint a lease: `{"scope", "envs", "presenters", "operation_id"}` |
| `GET /v1/leases` | enrolled | the client's own live leases, with `operation_id` and `created_at` |
| `POST /v1/leases/{id}/renew` | `mint` | renew a lease for other presenters |
| `DELETE /v1/leases/{id}` | the lease's owner | revoke a lease |
| `GET /v1/secrets` | `scopes` | the public metadata of the assigned secrets: name, hosts, header, deny paths, type, profile, meta, routing |
| `GET /v1/snapshot` | `scopes` and `hosts` | one read of the scopes and host clients under its prefixes, with the generation and its writer id and epoch |
| `PUT /v1/snapshot` | `scopes` and `hosts` | the whole desired set of scopes and host clients, applied in one change if its precondition holds |
| `POST /v1/hosts/{name}/rekey` | `hosts` | a new proxy secret for one of its host clients, with the precondition of a snapshot write |

- The former `PUT /v1/scopes` and `PUT /v1/hosts` are gone (404): a
  partial write without a generation could delete what another writer, or
  an empty or restored writer, did not know about. Use `PUT /v1/snapshot`.

- `GET /v1/self` is a public projection: names of secrets, never a value,
  and the proxy secret only for a client that holds `proxy`. `proxy_name`
  is the DNS name the proxy is reached by; the API itself may be reached
  by an IP address. With one `-proxy-name` (or none: `localhost`) it is
  that name. With several, `serve -self-proxy-name <name>` chooses the
  one published, and it must be one of the `-proxy-name` values; several
  `-proxy-name` without `-self-proxy-name` is a usage error and `serve`
  does not start.
- **Session limit.** `max_session` is the `serve -max-session` in force
  (24 h by default), an integer of whole seconds, rounded down. It is how
  long after its mint a lease for other presenters can still be renewed
  (see "Leases"). It does not bound the first lifetime of a token, which
  is its grant's `ttl`, nor the lease a client mints for itself, which
  lasts `serve -max-self`. It is the same for every client. `max_conns`
  is the limit the owner set, 0 for the default of 32.
- **Enrollment follows the permissions.** A client approved without
  `proxy` is configured with no proxy secret, and one approved with it is
  refused if the server sends none. Absent, repeated or unknown
  permissions fail closed.
- **Public Go client.** The package
  `github.com/dantoac/credenza/v4/client/wire` is the client of this API
  for other programs: signed transport, server key pinning, the
  configuration file (`client.json`), enrollment, and a typed method for
  `self`, `ca`, `ca/metadata`, the lease routes, `secrets`, `snapshot`
  (read and write) and the host rekey. Its signatures use no type of an
  internal package, and `credenza` itself uses it. The `secrets` and
  `ca/metadata` methods validate the answer and fail closed, as described
  under "Public metadata"; so do the snapshot methods and the host rekey,
  as described under "Snapshots and generation". `self` refuses a
  `max_session` that is not an integer from 60 to 2592000 (1m to 720h,
  what `serve` accepts), and an answer without it for a client with
  `mint`. Enrollment does not need it, but refuses one outside those
  bounds.
- The mint answer is `{"lease", "expires", "tokens", "unset",
  "local_login"}`; each token is `{"env", "token", "type"}` plus
  `"profile"` and `"meta"` for a renewable secret. Never a value.
- When `serve` is stopped or still waiting for its passphrase nothing
  listens; a client then prints the unlock hint, `credenza serve` by
  default. `serve -unlock-hint <text>` sets any other text (for example a
  tmux command); the default carries no path and no flag value.

### Public metadata

Two routes give a client what it needs to check its scopes and to trust
the proxy, without any secret material.

- **Secret metadata.** Each element of `GET /v1/secrets` is built field
  by field from an allowlist, never by serializing the stored secret:

  ```json
  {"name": "example", "hosts": ["api.example.com"], "header": "Authorization",
   "deny_paths": ["/admin/"], "type": "refresh", "profile": "example-profile",
   "meta": {"account_id": "public-id"},
   "routing": {"agent_refresh": "stub",
               "token_url": "https://auth.example.com/oauth/token",
               "agent_refresh_path": "/oauth/token"}}
  ```

  `deny_paths` is always present (`[]` when there are none). `profile`
  and `meta` are present for a renewable secret only. `routing` is present
  only for a renewable secret whose profile exists, is valid and has
  `agent_refresh` (`stub` or `deny`) with its `agent_refresh_path`; a
  static secret and a renewable one whose profile does not intercept the
  agent's refresh have none. There is no member for a value, a refresh
  token, a profile's `client_id` or `extra` members, a client secret or a
  provider answer. `GET /v1/admin/secrets` lists every secret with the
  same members.
- **CA metadata.** `GET /v1/ca/metadata` answers:

  ```
  {"generation": "<64 hex>", "proxy_name": "proxy.example.test",
   "interception_ca": "<PEM>", "proxy_ca": "<PEM>"}
  ```

  `interception_ca` is the credenza CA, which signs the intercepted
  hosts; `proxy_ca` is the proxy CA, which signs the proxy listener;
  `proxy_name` is the same name `GET /v1/self` publishes (see
  `-self-proxy-name` under "API"). `generation` is the lowercase
  hex SHA-256 over `interception_ca`, `proxy_ca` and `proxy_name`, in
  that order, each preceded by its length in bytes as an unsigned 64-bit
  big-endian integer; a client compares it to see a change. It is not
  the snapshot generation. The server answers only metadata it can vouch
  for: each CA must be exactly one PEM `CERTIFICATE` block holding a CA
  certificate, the proxy CA must have the common name `credenza proxy CA`
  and the credenza CA must not, and the proxy name must be valid;
  anything else is 500 (`internal error`) and the detail goes to the
  server log. `GET /v1/ca` stays as it is.
- **Client checks.** `client/wire` refuses, with a `*BadAnswerError`, a
  secret element with a member it does not know (a value, a refresh
  token, anything else), a missing member, an invalid name, host, header,
  deny path, profile name or meta, a static secret with `profile`, `meta`
  or `routing`, routing that a profile could not hold, or a name sent
  twice. For CA metadata it refuses an unknown or missing member, a CA
  that is not exactly one PEM certificate block of a CA certificate (two
  blocks in all), CAs whose common names do not match their labels, an
  invalid proxy name, and a generation other than the one it computes
  (`wire.CAGeneration`). Its errors never quote a value.

### Snapshots and generation

A client with both `scopes` and `hosts` (a *writer*) keeps its scopes and
host clients in step with its own desired state through one read and one
compare-and-set write.

- **Generation.** The store counts, in `generation`, the changes to what
  a snapshot depends on: scopes and which of them are retired, client
  records (without proxy secrets), the public metadata of secrets (type,
  binding, profile name, meta and `routing`, see "Public metadata") and
  writer epochs. A change to a profile that changes the routing it gives
  a secret (`agent_refresh`, `agent_refresh_path`, or the `token_url` of a
  profile with both) moves it; any other change to a profile keeps it, as
  does a change to a secret's value or refresh token, to a proxy secret or
  to the CA. Generation 0 means the store never held a scope or a client;
  after the first commit it is at least 1.
- **Writer id and epoch.** The writer id is the fingerprint of the
  client's key. Its writer epoch starts at 1 at approval and rises by one
  at each `client rekey` (break-glass), which also replaces the key. A
  rekey that reauthorizes a writer (see "Restored or upgraded store")
  raises it at least to the current time in Unix milliseconds instead, so
  it does not repeat an epoch used before the restore. Compare epochs for
  equality; their steps mean nothing. Reading a new epoch gives no
  authority: a write must come from the key the epoch belongs to.
- `GET /v1/snapshot` answers, from one read of the store:

  ```
  {"generation": 7, "writer_id": "AAAA-BBBB-CCCC-DDDD", "writer_epoch": 3,
   "scopes": {"<name>": {...}}, "scope_hashes": {"<name>": "<64 hex>"},
   "hosts": [{"name", "from", "created_by"}],
   "foreign_hosts": [{"name", "created_by"}]}
  ```

  `scopes` are those under the scope prefix, in the format of
  [policy.md](policy.md); `scope_hashes` is the SHA-256 of each as
  stored. `hosts` are the host clients the writer created under its host
  prefix; `foreign_hosts` are the other clients under that prefix, which
  it cannot change. No member carries a proxy secret or a secret value.
- `PUT /v1/snapshot` takes `{"generation", "writer_id", "writer_epoch",
  "scopes", "hosts": [{"name", "from"}], "plan_hash"}`. Every member is
  required; empty `scopes` and `hosts` empty the sets. A host whose `from`
  is absent or `null` is 400; `[]` means any network. `plan_hash` is 64
  lowercase hex digits naming the writer's plan. In one change the server
  checks that `writer_id` is the key that signed the request and the
  stored one, that `writer_epoch` is the current one, and that
  `generation` is the current one, then applies scopes and hosts as the
  whole desired sets. The answer is `{"generation", "retained",
  "created": [{"name", "proxy_secret"}], "warning"}`.
- **Refusals.** Another writer id or epoch, or a `writer_id` that is not
  the key that signed the request, is 403 (fenced): the writer stops and
  the owner decides. A conflict is 409 with a stable `code` beside
  `error`, `{"error": "...", "code": "generation"}`:

  | `code` | Meaning | What the writer does |
  |---|---|---|
  | `generation` | the store moved on since the snapshot the write names | reads a new snapshot and plans again |
  | `leased` | the write gives a scope with a live lease other content | publishes the change under a new name; reading again does not help |
  | `foreign` | the write names a host client another principal created (one of `foreign_hosts`) | gives up that name; reading again does not help |

  The owner's refusals for a live lease carry `leased` too. Any other 409
  has no `code`. Nothing is changed in any of these cases and the audit
  log records a deny whose reason is `fenced` or the code.
- **Revisions in use.** A scope with a live lease is a revision in use.
  Left out of the desired set it is kept, listed in `retained` and retired
  (see [Revisions in use](#revisions-in-use)); given with other content it
  is 409. Publish a change under a new name; the old revision goes once
  its last lease ends and a later write leaves it out. A retained scope
  stays in the writer's mint list only if it was there: keeping a scope
  for another client's lease does not let the writer mint it. `scopes` in
  a later read still lists it, so a writer that wants it back sends a
  write that names it.
- **Audit.** A write is one `scope` event with the whole difference, which
  is cut at 4096 bytes, and one `client` event for each host client it
  created (reason `add`), removed (`rm`) or gave other networks (`from`),
  with the difference of that client.
- **Committed with warning.** When the change is saved but a step after
  that fails (the sync of the store's directory, the backup copy or an
  audit write), the answer is still 200, with `warning`: the proxy
  secrets in `created` are in force and are not shown again. A lost
  answer is resolved by reading a new snapshot, and by a rekey of each
  created host whose secret was not kept; resending the old write is
  refused by its generation.
- `POST /v1/hosts/{name}/rekey` takes `{"generation", "writer_id",
  "writer_epoch"}` with the same checks and answers `{"proxy_secret",
  "generation"}`; a proxy secret is not part of a snapshot, so the
  generation stays.
- **Restored or upgraded store.** Every backup copy marks each writer for
  reauthorization, and so does the migration of a version 3 store, which
  cannot tell an upgrade from an old copy put back. A marked store serves
  reads, mints, renewals and the proxy, but refuses every snapshot write
  and host rekey (403) until the owner runs `credenza client rekey` for
  that writer, which replaces its key and raises its epoch: the restored
  generation and epoch give no authority by themselves. So after the
  upgrade from a version 3 store each writer client needs, once, a new
  enrollment (`credenza enroll -force`) and `credenza client rekey`.
  `credenza restore <file>` marks every writer of the file it installs
  (see "Store, backup and unlock"). A copy of `store.enc` put back by
  other means carries no mark, but its restore counter no longer matches
  the counter file, so `serve` marks every writer just the same.
- **Client checks.** `client/wire` refuses with a `*BadAnswerError`:
  - a snapshot without one of its members, with a host without `from`, a
    scope without its hash or a hash without its scope, an invalid scope,
    host or network, or any proxy secret;
  - a write answer without `generation`, `retained` or `created`, with an
    older generation than the plan's, with a retained name that is not a
    scope name, or with a created host that is not in the plan, is named
    twice or has no proxy secret of 43 base64url characters;
  - a rekey answer without such a secret or at another generation.

  After a refused write or rekey answer the change may be in force: read a
  new snapshot, and rekey the hosts whose secret was not kept. A `warning`
  is cleaned for printing, never refused. A plan with a host whose
  networks are nil is refused before it is sent. The `code` of a 409 is
  `APIError.Code`. The results and each created host hide their proxy
  secrets from `fmt` and from `log/slog`; a slice of created hosts given
  to a JSON `slog` handler does not.

## Client: `credenza run`

`credenza run [-scope <scope>] -- <command> [args...]` on an enrolled
client with `mint` and `proxy`:

1. Fetches both CAs and verifies, with a TLS handshake, that the proxy at
   the host of the client's URL presents a certificate from the proxy CA
   for that name. The proxy needs a DNS name: a client enrolled with an
   IP address is refused.
2. Asks a lease of the scope (or the default scope) for itself.
3. Writes `ca.pem` (both CAs) and `bundle.pem` (the system roots, or an
   inherited `SSL_CERT_FILE`, followed by both CAs) in a temporary
   directory, and starts the command with `HTTPS_PROXY` and `https_proxy`
   set to `https://<name>:<proxy secret>@<host>:<port>`, `NO_PROXY`
   `localhost,127.0.0.1,::1`, `NODE_EXTRA_CA_CERTS` and
   `GIT_PROXY_SSL_CAINFO` set to `ca.pem`, `GIT_SSL_CAINFO`,
   `CODEX_CA_CERTIFICATE` and `SSL_CERT_FILE` set to `bundle.pem`, one
   variable per token, and the grants' `unset` variables removed. Nothing
   global changes and the CA is never installed in a system store.
4. When the command ends, revokes the lease, removes the directory and
   exits with the command's code (128 plus the signal when a signal ended
   it; 127 when the command is not found, 126 when it cannot run).

Signals: `SIGTERM` and `SIGHUP` are always passed on. `SIGINT` and
`SIGQUIT` are passed on only when `run` does not share the terminal's
foreground process group with the command, since the terminal already
sent them to the whole group. Consequence: `nohup credenza run ...` does
not shield the command from `SIGHUP`, because `run` passes it on.

If a grant names `local_login` paths and one exists in the user's home,
`run` notes that an agent started without `credenza run` would use that
login. There is no renewal loop: the lease lasts `-max-self` and a lease
left behind by a killed `run` lives until then.

Verified with these client versions on macOS 26.7 (2026-12-05):

- Claude Code 2.1.337 trusts the CAs through `NODE_EXTRA_CA_CERTS` and
  works through the `https://` proxy with credentials in its URL, sent
  up front. It refuses a proxy leaf carrying an IP address under a CA that
  constrains IP addresses, which is why the proxy uses DNS names only.
- codex-cli 0.174.0 trusts them through `CODEX_CA_CERTIFICATE` (or
  `SSL_CERT_FILE`), sends proxy credentials up front, and works with a
  WebSocket or with its HTTPS fallback through the intercepting proxy.
- gh 2.105.0 trusts them through `SSL_CERT_FILE` with the bundle (on
  macOS that variable replaces the system verifier since Go 1.27, so the
  bundle keeps the system roots).
- git 2.54.0 (Apple Git) needs `GIT_PROXY_SSL_CAINFO` for the proxy hop
  and `GIT_SSL_CAINFO` for the intercepted host, and sends proxy
  credentials only after a 407.
- All four check the proxy certificate's name against the host of the
  proxy URL.

## CA

- **credenza CA** (`credenza ca init`): ECDSA P-256, valid 10 years,
  server authentication only. With `-domains` it carries critical DNS
  name constraints and excludes every IPv4 and IPv6 address;
  `-unconstrained` is the fallback for a client that rejects name
  constraints. It signs a 7-day leaf for each intercepted host.
- **`credenza ca add-domain <domain>`** reissues the CA certificate while
  `serve` runs, with the same key, subject and validity and one more
  permitted domain. Sessions already open keep validating the hosts they
  already had; the new domain works for sessions started after. An
  unconstrained CA has nothing to add to (409).
- **Proxy CA**: a second CA, `credenza proxy CA`, made by `serve` and kept
  in the store, name-constrained to the `-proxy-name` values (DNS names
  only, default `localhost`) with every IP address excluded. It signs the
  proxy listener's leaf, which carries DNS names only. A change of
  `-proxy-name` makes a new proxy CA with a new key and writes a `ca`
  audit event. It is valid 10 years and is never renewed, like the
  credenza CA. No owner command prints it: clients get it from
  `GET /v1/ca`, or labeled from `GET /v1/ca/metadata`.
- `-proxy-name` accepts a single-label name (`localhost`, a bare host
  name) and so also a top-level domain such as `com`. A proxy CA for `com`
  could sign any host under it, and every client trusts it through
  `bundle.pem`. Use full host names.
- `credenza ca-cert` prints the credenza CA: from the running `serve`
  without a passphrase, else from the store with it.

## Renewable secrets

A secret is `static` (a value, as above) or `refresh`: the owner loads an
OAuth refresh token, and credenza renews the access token itself and
injects the current one. The agent cannot tell the difference.

### Model

- A `refresh` secret stores the refresh token, the name of a profile and
  public metadata (`meta`: up to 8 `key=value` pairs, keys
  `^[a-z][a-z0-9_]{0,31}$`, values 1 to 256 printable ASCII bytes, not
  secrets, such as an account id). It travels in `Authorization` only.
- The access token and its expiry live only in memory. After a restart
  the first use renews.
- When the token endpoint rotates the refresh token, credenza writes the
  new one to the store before it uses the access token that came with
  it. If that write fails, the access token is not used and the renewal
  counts as failed, so the only valid refresh token is never lost.
- **Rotation writes are light**: the same lock, encryption and atomic
  save, but no backup copy and no diff in the audit log, which records
  only that it rotated. Consequence: a restored backup leaves each
  renewable secret whose refresh token rotated after that backup at
  "needs a new login" ([runbook.md](runbook.md), R17).

### Profiles

A profile says how to renew. Profiles are data, not code: one
implementation of the OAuth 2.0 refresh (RFC 6749, section 6:
`grant_type=refresh_token`) serves all of them.

| Field | Values |
|---|---|
| `token_url` | `https` URL with a lowercase DNS host, no port, user, query or fragment |
| `client_id` | the application's public identifier, 1 to 128 printable ASCII bytes |
| `encoding` | `json` or `form`, the body of the refresh request |
| `extra` | up to 8 fixed body members; not `grant_type`, `client_id` or `refresh_token` |
| `scheme` | the scheme the access token is injected with, such as `Bearer` |
| `lifetime` | where the expiry comes from, first that gives one wins: `expires_in` of the answer, `jwt-exp` of the access token, or a duration up to 24h; none gives 10 minutes |
| `margin` | how long before the expiry to renew, up to 1h; empty is 5 minutes |
| `agent_refresh` | empty, `stub` or `deny`: what the proxy does when the agent renews on its own |
| `agent_refresh_path` | the agent's refresh path on the `token_url` host; required with `agent_refresh`, no trailing `/` |
| `meta` | the metadata keys a secret of this profile must carry |

- The built-in profile `chatgpt-codex` renews a Codex login made with
  ChatGPT: `token_url` `https://auth.openai.com/oauth/token`, Codex's
  public client id, `json`, `Bearer`, `lifetime` `jwt-exp` then
  `expires_in`, `margin` `5m`, `agent_refresh` `stub` on `/oauth/token`,
  `meta` `account_id`. Built-in names are reserved.
- The owner adds profiles with `credenza profile add <name> < profile.json`
  (`-replace` to change one; a replace revokes the leases of the secrets
  that use it and resets their renewal state). Only the owner creates or
  changes profiles.
- A profile never widens where a secret goes: the access token reaches
  only the hosts of the secret's binding. The `token_url` host is
  contacted by credenza itself and never forwarded to.
- `secret add` and `profile add` check that the CA covers every binding
  host and, for a profile with `agent_refresh`, the `token_url` host; if
  not, they fail with the exact `credenza ca add-domain` command.

### Renewer

- On a request, a missing access token, or one inside the margin, is
  renewed before the request goes on; concurrent requests wait for one
  renewal.
- In the background (a pass every 30 seconds) a secret is renewed before
  its expiry only while a live lease holds a token for it. With no live
  lease it is renewed once every 7 days, so the refresh token does not
  lapse from disuse.
- An upstream `401` on a request with the secret marks the access token
  stale, so the next request renews; the request itself is not repeated.
  At most one renewal per 401 every 30 seconds.
- A `400` or `401` from the token endpoint is permanent: the secret moves
  to **needs-login**. The proxy then answers `503` with
  `credenza: secret <name> needs a new login`, a mint that would issue it
  is refused with `409` and the same text, and `secret status` shows
  `needs-login`. `secret add -replace` with a new login clears it, with
  no restart.
- Anything else (network, `5xx`, `429`) is transient: retries wait from 5
  seconds up to 5 minutes, and the previous access token is used while it
  is valid. A request that finds no usable token gets `503`
  `credenza: secret <name> could not be renewed; try again`.
- `credenza secret status` lists each renewable secret: profile, state
  (`ok`, `idle`, `retrying`, `needs-login`), access token expiry, last
  renewal and last error, never a value. The last error is `transient`,
  `rotate-write` (the rotated refresh token could not be saved),
  `rotate-stale` (a renewal result was dropped and its refresh token is
  never sent again; the state stays `retrying` until the store holds
  another refresh token) or the code of a permanent refusal
  (`permanent` when the endpoint gave no known code).

### Agent side

- The agent receives its credenza token where its tool expects the access
  token. The proxy replaces it with the profile's scheme and the current
  access token, as for a static secret.
- **Adapters** in `credenza run`, one per tool, prepare what the tool
  reads to log in. The adapter is chosen by the secret's profile and the
  command's base name; with no adapter the token is exported as a
  variable. A lease with two secrets for one adapter is refused when
  `credenza run` prepares it; `scope set` accepts it.
- **`codex-chatgpt`** (profile `chatgpt-codex`, command `codex`): makes a
  temporary `CODEX_HOME` (0700) whose `auth.json` has `auth_mode`
  `chatgpt`, the credenza token as both access and refresh token, an
  unsigned `id_token` with only the account id (and plan type, when
  `meta` has `plan_type`), the account id, and `last_refresh` now. It
  removes `OPENAI_API_KEY` and `CODEX_API_KEY` from the environment. When
  the user's Codex home (`$CODEX_HOME`, else `~/.codex`) exists, it links
  its `config.toml`, `sessions/`, `archived_sessions/` and
  `history.jsonl` into the temporary home, first creating a missing
  `sessions/` or `archived_sessions/` (0700) or `history.jsonl` (0600),
  so conversations can be resumed; `auth.json` is never linked. When the
  user's Codex home does not exist, nothing is made or linked. The
  directory is removed when `run` ends.
- Limit: a `cli_auth_credentials_store` of `keyring` or `auto` in the
  user's Codex `config.toml`, which the adapter links, may make Codex
  ignore the adapter's `auth.json` or save the credenza token in the
  operating system's keyring. Use the file store with `credenza run`.
- **Public package `client/codex`.** The adapter's work is the Go package
  `github.com/dantoac/credenza/v4/client/codex`, for programs that start
  Codex behind a credenza proxy. `Prepare(Options)` makes `Dir/codex-home`
  (0700) with the `auth.json` above and returns a `Session` with `Home`,
  the variables to set (`CODEX_HOME`) and those to remove; `Cleanup`
  removes only `Session.Home`, never the directory that holds it.
  `Options` carries the placeholder token, account id, optional plan type,
  a clock, the inherited environment and a note callback; no error or
  note carries a value. Two state modes:
  - `SharedUserState` is what `credenza run` does, described above. Each
    linked entry is checked with `Lstat` and re-opened without following
    links; an entry that is a link resolving outside the user's Codex home,
    or not the expected kind, is refused, and one that cannot be resolved is
    skipped with a note.
  - `IsolatedSessionState` never reads the user's Codex home. It needs
    `ConfigPath`, a template `config.toml` read without following links,
    copied read-only (0400) into the home. A narrow TOML reader accepts the
    template only when its top-level `cli_auth_credentials_store` is set once
    to `"file"`; `keyring`, `auto`, any other value, a missing key and
    multi-line strings are refused, as is a template that changes while it is
    read. `sessions/`, `archived_sessions/` and `history.jsonl` are new and
    private to the session.
- **Agent refresh, intercepted.** For every client listed as a presenter
  in a live lease of a secret whose profile has `agent_refresh`, the
  `token_url` host is intercepted (even when no scope allows it, and
  before direct pass-through is considered), and nothing on it is ever
  forwarded. Interception reads the lease's presenter list, without the
  client's `-accept` list: a presenter that does not accept the owner
  still gets the host intercepted while the lease lives, which is
  intended and fails closed.
  - `POST` on the exact clean `agent_refresh_path`, with `stub`: the proxy
    reads at most 16 KiB of the body, takes `refresh_token` from it (JSON
    or form, as the profile's `encoding`), and answers `200` with
    `{"access_token": <the same token>}` when it is a live credenza token
    the client may present, of a secret of a `stub` profile with this
    host and path. Anything else is `401`. With `deny` it is `403`. Reason
    `agent-refresh`, allowed or denied.
  - Any other request on that host is `403` `refresh-host` when no scope
    allows the host. When a scope also allows the host, every variant of
    the refresh path (trailing slash, case, subtree) is still `403`
    `refresh-host`; other paths follow the scope.
  - This is the one exception to "one credential header per request": a
    request that ends in the proxy and is never forwarded exposes nothing
    by carrying the token in its body.

### Non-goals

- No initial login: the owner logs in with the service's own tool and
  loads the result.
- No refresh outside RFC 6749, section 6 (custom signatures, cookies,
  mTLS).
- No external commands or scripts to obtain a token.
- A refresh token is never shared with another installation: when the
  service rotates it, one of the two is locked out.

## Store, backup and unlock

- One encrypted file, `<dir>/store.enc`, magic `CRZS`, format version 1:
  secrets, profiles, scopes and the marks of the retired ones, clients,
  the writer epochs, the snapshot generation, the server's Ed25519
  identity key, the credenza CA and the proxy CA. AES-256-GCM with a key
  derived by PBKDF2-HMAC-SHA256 (600 000 iterations).
- The data inside is version 4. A version 3 store is migrated when it is
  opened, and saved as version 4 at the next change: it starts at
  generation 1 (0 when empty) and every client with a key at writer epoch
  1, marked for reauthorization: each writer client needs `credenza client
  rekey` before its next snapshot write (see "Snapshots and generation").
  A version 3 store whose clients have overlapping prefixes is refused
  before anything is written (a preflight); fix the prefixes with the
  previous credenza, then upgrade. A credenza that reads only version 3
  refuses a version 4 store.
- `credenza init` creates the empty store and the identity key.
  `credenza migrate` converts a credenza 2 store; it is the only way in
  from version 2 (see [runbook.md](runbook.md), R14).
- **Restore counter.** Every save of the store (an owner verb, a change
  or a rotation in `serve`, `init`, `migrate`, `restore`) raises a
  counter kept twice: inside the encrypted store and in the plain file
  `<dir>/store.enc.counter` (0600, one decimal number). The store is
  written first, then the counter file, each to a temporary file that is
  synced and renamed, then the directory is synced. A new value is one
  more than the larger of the two, and at least the current time in Unix
  milliseconds, so a value is not used twice even after the counter file
  is lost (as long as the clock is not set back). The value is not
  secret.
  - Every load of the store from disk compares the two (`serve` at
    start and before every change, and the offline verbs). When they
    differ, or the counter file is missing or unreadable as a number,
    every writer is marked for reauthorization, exactly as in a backup
    copy: the store serves reads, mints, renewals and the proxy, and
    refuses every snapshot write and host rekey until the owner runs
    `credenza client rekey` for that writer. Fails closed: nothing tells
    an old copy from a counter file lost or left behind by a crash
    between the two writes, so each of these costs a rekey per writer.
  - `serve` saves the marks at start with a counter that matches again,
    prints a warning and writes a `restore` deny event with reason
    `counter-<missing|differs|invalid> writers=<n>`. An offline verb
    that saves the store (`passwd`, `ca init`) prints the same warning
    and writes the same event before it saves the marks.
  - A fresh `credenza init` writes both, so a new store starts matched.
    A version 3 store has no counter file: its first load is
    `counter-missing`, which marks the writers that the migration marks
    anyway, so an upgrade costs nothing more. A version 4 store written
    before the counter existed loads the same way. `credenza migrate`
    from credenza 2 writes the counter file of the new store.
  - The counter detects a store put back without its counter file. A
    copy of the whole state directory, or a filesystem snapshot, brings
    back a matching counter file and is not detected: keep
    `store.enc.counter` out of such copies, or restore them with
    `credenza restore` (see [runbook.md](runbook.md), R13 and R17).
- `credenza restore [-dir <dir>] <file>` installs a copy of the store
  (from `backup/` or from anywhere else, data version 3 or 4) as
  `<dir>/store.enc`. It refuses while `serve` runs (under the store
  lock, before any prompt) and asks the passphrase once: it must open
  the current store, when there is one, and the file. It marks every
  writer of the file for reauthorization and changes nothing else (the
  generation, the epochs, scopes, clients, secrets and the refresh
  tokens are the file's), keeps the store it replaces as a copy under
  `backup/`, never removes a copy there, saves with a new restore
  counter and writes a `restore` allow event with reason
  `restore writers=<n> generation=<n>`. A refresh token that rotated
  after the copy was made is dead; see "Renewable secrets".
- After every change `serve` saves the store and writes a copy to
  `<dir>/backup/store-<UTC time>.enc` (0600), keeping the newest
  `-backup-keep` (30 by default). The copy holds the same data with every
  writer marked for reauthorization (see "Snapshots and generation").
  Rotation writes make no copy.
- The owner verbs need a running `serve` (they use the admin socket),
  except six that work on the store file itself: `init` (no store yet);
  `passwd`, `ca init`, `migrate` and `restore`, which refuse to run while
  `serve` does; and `ca-cert`, which prefers a running `serve` and its live CA,
  and otherwise reads the store with the passphrase.
- `serve` asks for the passphrase at every start (three attempts) and
  keeps it in memory to save changes. Core dumps are disabled
  (`RLIMIT_CORE=0`; `PR_SET_DUMPABLE=0` on Linux). After a reboot
  credenza stays down until it is unlocked (fails closed).
- Stopping: `serve` closes the listeners, gives API requests in progress
  up to 10 seconds, then waits for renewals in flight (each bounded by a
  30-second exchange) so a rotated refresh token reaches the store before
  the audit log closes. A stop can take about 40 seconds in the worst
  case.

## Audit log

`<dir>/audit.log`, JSON lines, mode 0600, append-only (`chattr +a` on
Linux). An allow is synced to disk before the request is forwarded; when
it cannot be written the request is refused with `503
credenza: audit log unavailable` (fails closed).

| Field | Content |
|---|---|
| `time` | UTC, RFC 3339 |
| `event` | `mint`, `renew`, `revoke`, `proxy`, `direct`, `secret`, `scope`, `client`, `ca`, `enroll`, `refresh`, `profile`, `restore` |
| `actor` | the client that asked, or `owner` |
| `lease`, `scope`, `secret` | ids and names, never a token or a value |
| `host`, `method`, `path` | the request; the path without its query, `<redacted>` when it holds a live token |
| `client`, `addr` | the proxy client and its address |
| `decision` | `allow` or `deny` |
| `reason` | a short code; see [policy.md](policy.md), "Reasons" |
| `diff` | the change lines of a store change |

`refresh` events record the trigger (`request`, `background`,
`maintenance`, `stale`), whether the refresh token rotated and the new
expiry on allow, and `needs-login <code>`, `transient` or `rotate-write`
on deny. An allow with `result=discarded` in place of the expiry is a
renewal that finished after its secret or profile was replaced: the
access token is dropped, and a rotated refresh token is still saved.
`profile` events record `add`, `replace revoked=<n>` or `rm`.
`restore` events record `credenza restore` (allow, actor `owner`,
`restore writers=<n> generation=<n>`) and a restore counter that did not
match when `serve` started (deny, no actor,
`counter-<missing|differs|invalid> writers=<n>`).

## Security model

- Trust boundary: the credenza host and its service user. Agents and the
  machines they run on are untrusted; they hold only tokens.
- A stolen token is worth only its scope (hosts, methods, paths), only
  through the proxy, only presented by a client its lease names, and only
  until its lease ends.
- A stolen proxy secret alone gives nothing: the token still travels
  inside the inner TLS.
- A stolen client key gives that client's permissions until the owner
  runs `client rm` or `client rekey`.
- A stolen CA key can impersonate only the constrained domains, only for
  server authentication, and never an IP address.
- A client with `scopes` can only combine secrets the owner assigned it,
  under its prefix, and never change where a secret goes.
- **Known limit on a laptop.** When the agent runs as the same user that
  holds the client configuration, the agent can read the client key and
  ask for any token within that client's scopes. The real secret stays
  protected and every use is audited; the only mitigation is to give that
  client narrow scopes. credenza also protects on that laptop only the
  credentials that are not stored there too. This is inherent to running
  an agent outside a container.
- Out of scope: what a valid token does inside its scope, such as a
  GraphQL mutation on an allowed `POST /graphql`. The real secret's own
  scope and the service's own protections cover that.

## Implementation

- Go, standard library only, `CGO_ENABLED=0`, one static binary.
- Targets: linux/arm (v7), linux/arm64, linux/amd64, darwin/arm64,
  darwin/amd64, freebsd/amd64. No Windows.

## Hosting

Any small Linux host that runs no LLM. The reference deployment is a
Raspberry Pi 2 Model B (32-bit Cortex-A7, `GOARCH=arm GOARM=7`) with
Raspberry Pi OS Lite, its store and audit log on a USB stick
([runbook.md](runbook.md)).

## Non-HTTP secrets

git always over HTTPS. Other protocols (SSH to servers, databases) are
future work.
