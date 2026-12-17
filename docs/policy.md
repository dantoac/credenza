# Scope and secret reference

The formats credenza 3 reads: a secret's binding, a scope, a renewable
secret and a refresh profile, how requests are matched against them, and
what each audit reason means. What they are for is in
[spec.md](spec.md); the commands are in the [README](../README.md).

Everything here lives in the encrypted store. There is no policy file:
the owner loads secrets, scopes and profiles with `credenza` commands on
the credenza host while `serve` runs, and a client with the `scopes`
permission sets scopes under its prefix through the API. Every change is
live at once and written to the audit log.

## Secret binding

The owner fixes where a secret may go when loading it:

```sh
credenza secret add -host api.example.com -deny-path /v1/admin example-api
```

| Flag | JSON member | Rule |
|---|---|---|
| `-host h1,h2` | `hosts` | required; lowercase DNS names with at least one dot, no port, no trailing dot, not an IP address, at most 253 bytes, no repeats |
| `-header` | `header` | `Authorization` (default), `X-Api-Key` or `X-Auth-Key` |
| `-deny-path p1,p2` | `deny_paths` | optional; paths as in "Path rules" |
| `-replace` | | overwrite an existing secret |

- `Authorization` keeps the scheme the agent sent (`Bearer`, `token`,
  `Basic` with the token as the password); `X-Api-Key` and `X-Auth-Key`
  carry the raw value. `X-Auth-Key` is for APIs that pair it with a
  non-secret `X-Auth-Email`, which passes untouched.
- The value is asked without echo at `secret value: `, or read from
  standard input when it is not a terminal (one final newline dropped, at
  most 64 KiB).
- `-replace` replaces the whole secret: give the value, the hosts, the
  header and the deny paths again. It revokes every lease holding a token
  for the secret.
- Every host must be inside the CA's name constraints. Otherwise:

  ```
  credenza: host api.example.com is not covered by the CA; run: credenza ca add-domain api.example.com
  ```

  The command names the host; adding its parent domain (`example.com`)
  covers its siblings too.

### Deny paths

A deny path covers itself, its trailing-slash form and its whole subtree,
segment by segment and without regard to case:

| Deny path | Denied | Not denied |
|---|---|---|
| `/v1/admin` | `/v1/admin`, `/v1/admin/`, `/v1/admin/keys`, `/V1/Admin/Keys` | `/v1/administrator`, `/v1/adm` |
| `/v1/admin/` | the same as `/v1/admin` | the same |

The comparison accepts any of the common case foldings an upstream may
apply, so a deny path cannot be reached around by case or by a trailing
slash. A request on a deny path is refused with reason `forbidden-path`,
whatever the scope allows.

## Scope

A scope is JSON with one member, `grants`. The owner loads it with
`credenza scope set <name> < scope.json`. Decoding is strict: an unknown
member, a member name that differs in case, a duplicate member or data
after the object is an error.

Name: one to four `/`-separated parts, each starting with a letter or
digit and holding letters, digits, `.`, `_` or `-`, at most 64 bytes a
part (`laptop-dev`, `pool/app`, `pool/example/app`).

### Grant

| Member | Type | Rule |
|---|---|---|
| `env` | string | `^[A-Z_][A-Z0-9_]{0,63}$`, unique in the scope; the variable the token is exported as |
| `secret` | string | a secret in the store, `^[a-z0-9][a-z0-9._-]{0,63}$` |
| `ttl` | string | Go duration, `0 < ttl <= 24h`; the token's lifetime in a lease for other presenters (a lease for its own client lasts `serve -max-self`) |
| `token_prefix` | string | optional, `^[A-Za-z0-9_-]{0,32}$`; empty means `crz_` |
| `allow` | list | at least one rule |
| `unset` | list | optional; variable names `credenza run` removes from the command's environment, such as a tool's own login variable |
| `local_login` | list | optional; paths under the home directory (`~/...`, no `.` or `..` part) where the tool keeps a local login; `credenza run` notes the ones that exist |

A token is the prefix followed by 43 base64url characters (32 random
bytes). Set `token_prefix` only when a tool checks the shape of its
token, and then use a placeholder of the same shape, never a real one.

### Rule

| Member | Type | Rule |
|---|---|---|
| `host` | string | a host of the grant's secret |
| `methods` | list | at least one of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` |
| `paths` | list | at least one path, as in "Path rules" |

### Narrowing

A scope only narrows a secret's binding, never widens it. `scope set`
refuses a scope when:

- a grant names a secret that does not exist, or one with no host;
- a rule host is not one of the secret's hosts;
- a rule path is a deny path of the secret or lies inside one.

A broad rule such as `/` is accepted: the proxy applies the deny paths
again on every request. Every rule host must also be inside the CA, or
mint fails. A scope with live leases cannot be replaced or removed (409,
reason `leased`); a secret a scope uses cannot be removed.

## Path rules

A path in a rule or a deny path starts with `/` and must not contain `?`,
`#`, `%`, `\`, `;`, a control character, `//`, or a `.` or `..` part.

**Allow paths** match narrowly:

- a path ending in `/` is a prefix: `/v1/` matches `/v1/messages`, but not
  `/v1` (list that one separately) and not `/v1-beta/messages`;
- any other path matches only the same path;
- the comparison is case-sensitive;
- the query string is never part of the match.

**Request paths** are checked before any match. A path that is not
absolute, holds an encoded `/` or `\` (`%2F`, `%5C`), an empty part, a
`.` or `..` part, or, once decoded, a `%`, `\`, `;` or control character
is refused with reason `path`, never normalized. The path checked is the
path forwarded.

A request is allowed when its token is live, the client may present it,
the token is in the secret's header and nowhere else, the path is clean
and not denied, and one rule of the grant has the exact host, the exact
method and a matching path.

A WebSocket opening is a `GET` with `Upgrade: websocket`: the same `GET`
rule allows it, with every check above, and its allow line has reason
`websocket`. There is no separate WebSocket permission.

## Examples

The owner, on the credenza host, binds a secret and writes a scope for a
laptop:

```sh
credenza secret add -host api.example.com -deny-path /v1/admin example-api
credenza scope set laptop-dev < laptop-dev.json
credenza client set -mint laptop-dev -default-scope laptop-dev laptop
```

`laptop-dev.json`:

```json
{
  "grants": [
    {
      "env": "EXAMPLE_API_TOKEN",
      "secret": "example-api",
      "ttl": "30m",
      "allow": [
        {"host": "api.example.com", "methods": ["GET", "HEAD"], "paths": ["/v1/"]},
        {"host": "api.example.com", "methods": ["POST"], "paths": ["/v1/messages", "/v1/messages/count"]}
      ],
      "unset": ["EXAMPLE_API_KEY"],
      "local_login": ["~/.config/example/credentials.json"]
    }
  ]
}
```

On the laptop, `credenza run -- example-tool` starts the tool with
`EXAMPLE_API_TOKEN=crz_...`, without `EXAMPLE_API_KEY`. `GET /v1/models`
and `POST /v1/messages` reach the API with the real secret; `GET
/v1/admin/keys` is refused (`forbidden-path`) although `/v1/` allows it;
`DELETE /v1/messages` is refused (`scope`).

A backend client with `scopes` keeps its own scopes under `pool/`. The
owner approves it once:

```sh
credenza client approve -perm mint,scopes,hosts -from 192.0.2.10/32 \
  -scope-prefix pool/ -scope-secrets example-api -host-prefix worker- \
  backend AAAA-BBBB-CCCC-DDDD
```

Before it writes, the backend checks what it may use. `GET /v1/secrets`
gives the public metadata of its assigned secrets, deny paths included
(`"deny_paths": ["/admin/"]`), and, for a renewable secret whose profile
intercepts the agent's refresh, its `routing`; never a value (see
"Public metadata" in [spec.md](spec.md)).

The backend reads what it manages in one signed request, `GET
/v1/snapshot`, and then sends the whole desired set of its scopes and host
clients in one signed request, `PUT /v1/snapshot`, naming the generation
and its writer id and epoch from that read:

```json
{
  "generation": 7,
  "writer_id": "AAAA-BBBB-CCCC-DDDD",
  "writer_epoch": 1,
  "scopes": {
    "pool/app": {
      "grants": [
        {"env": "EXAMPLE_API_TOKEN", "secret": "example-api", "ttl": "5m",
         "allow": [{"host": "api.example.com", "methods": ["GET"], "paths": ["/v1/"]}]}
      ]
    }
  },
  "hosts": [{"name": "worker-1", "from": ["192.0.2.20/32"]}],
  "plan_hash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

The server applies it in one change only if the generation is still the
current one (else 409: read again) and the writer id and epoch are the
backend's current ones (else 403, fenced: stop and ask the owner). The
answer is `{"generation": 8, "retained": [], "created": [{"name":
"worker-1", "proxy_secret": "..."}]}`. Scopes under `pool/` that the
request leaves out are deleted and their leases revoked, except a scope
with a live lease, which is kept, listed in `retained` and retired: its
leases still renew, a new mint of it is refused; `"scopes": {}` deletes
the rest. A request that changes the content of a scope with a live lease
is refused (409, `"code": "leased"`); a stale generation is 409 with
`"code": "generation"` and a host another client created is 409 with
`"code": "foreign"`. `pool/app` joins the backend's own mint list.
`worker-1` becomes a client with only `proxy` that accepts the backend's
tokens (every host needs `from`; `[]` means any network), and its proxy
secret is in `created` once; a host the request leaves out is removed.
A lost answer is resolved by reading a new snapshot and by `POST
/v1/hosts/worker-1/rekey` with the same precondition, never by resending
the old write. A lease for `worker-1` is `POST /v1/leases`
with `{"scope": "pool/app", "presenters": ["worker-1"]}`; each token lasts
the grant's `ttl` and the backend renews it with `POST
/v1/leases/<id>/renew`. The former `PUT /v1/scopes` and `PUT /v1/hosts`
are gone. See "Snapshots and generation" in [spec.md](spec.md).

## Renewable secrets

A renewable secret holds an OAuth refresh token instead of a value:

```sh
credenza secret add -type refresh -profile example-oauth \
  -meta account_id=EXAMPLE-ACCOUNT -host api.example.com example-login < refresh-token.txt
```

| Flag | JSON member | Rule |
|---|---|---|
| `-type` | `type` | `static` (default) or `refresh` |
| `-profile` | `profile` | required with `refresh`; a built-in or stored profile |
| `-meta key=value` | `meta` | repeatable, at most 8; key `^[a-z][a-z0-9_]{0,31}$`, value 1 to 256 printable ASCII bytes; public data, never a secret; every key the profile lists in `meta` is required |
| `-import codex-auth` | | read a Codex `auth.json` from standard input: its refresh token and its `account_id`; implies `-type refresh -profile chatgpt-codex` |

- A renewable secret travels in `Authorization` only; `-header` other
  than that is refused.
- The refresh token is asked at `refresh token: ` without echo, or read
  from standard input. `-import codex-auth` refuses a terminal and never
  writes the file anywhere.
- `-host` lists where the access token goes, as for a static secret. The
  profile's `token_url` host is not a destination.
- The mint answer describes each token's secret with `type` (`static` or
  `refresh`) and, for a renewable one, `profile` and `meta`, so the
  client can pick an adapter. Never a value.
- `secret list` shows `TYPE`, `PROFILE` and `META`; `secret status` shows
  each renewable secret's state.

## Refresh profiles

A profile is JSON, loaded with `credenza profile add <name> <
profile.json` (`-replace` to change a stored one). The name follows the
secret name rule; built-in names are reserved. Decoding is strict.

```json
{
  "token_url": "https://auth.example.com/oauth/token",
  "client_id": "example-cli",
  "encoding": "form",
  "extra": {"audience": "api.example.com"},
  "scheme": "Bearer",
  "lifetime": ["expires_in", "1h"],
  "margin": "5m",
  "agent_refresh": "stub",
  "agent_refresh_path": "/oauth/token",
  "meta": ["account_id"]
}
```

| Member | Rule |
|---|---|
| `token_url` | `https`, a lowercase DNS host with a dot, no port, no user, no query, no fragment |
| `client_id` | 1 to 128 printable ASCII bytes; the application's public identifier |
| `encoding` | `json` or `form`: how the refresh request body is sent |
| `extra` | optional, at most 8 printable ASCII members added to the body; not `grant_type`, `client_id` or `refresh_token` |
| `scheme` | `^[A-Za-z][A-Za-z0-9-]{0,31}$`; the access token is injected as `<scheme> <token>` |
| `lifetime` | at least one of `expires_in` (the answer's), `jwt-exp` (the access token's `exp`) or a duration above 0 and at most 24h; the first that gives an expiry wins; none gives 10 minutes |
| `margin` | optional duration above 0 and at most 1h; empty is 5 minutes |
| `agent_refresh` | optional: empty, `stub` or `deny` |
| `agent_refresh_path` | required with `agent_refresh` and empty without it; a path as in "Path rules", not ending in `/` |
| `meta` | optional list of metadata keys a secret of this profile must carry |

- The refresh request is `POST token_url` with `grant_type=refresh_token`,
  `client_id`, `refresh_token` and `extra`, as JSON or form. A `400` or
  `401` is permanent (the secret needs a new login); anything else is
  retried.
- With `agent_refresh`, `profile add` also needs the CA to cover the
  `token_url` host (here `credenza ca add-domain example.com` covers both
  `auth.example.com` and `api.example.com`).
- `profile show <name>` prints a profile; `profile list` marks each one
  `builtin` or `stored`. The values of a profile's `extra` members are
  shown as `<redacted>`: a confidential client may keep a credential
  there, and no answer carries a secret value. `profile rm` refuses a
  profile a secret uses.
- The built-in `chatgpt-codex`:

  ```json
  {
    "token_url": "https://auth.openai.com/oauth/token",
    "client_id": "<Codex's public client id; see credenza profile show chatgpt-codex>",
    "encoding": "json",
    "scheme": "Bearer",
    "lifetime": ["jwt-exp", "expires_in"],
    "margin": "5m",
    "agent_refresh": "stub",
    "agent_refresh_path": "/oauth/token",
    "meta": ["account_id"]
  }
  ```

## Reasons

Denied lines carry a `reason`; it is omitted when empty, as on an
allowed `proxy` line. The proxy answers a refused request with
`credenza: denied (<reason>)` and the status in the table, except the
407 `client` answer (`credenza: proxy authentication required`), the
`needs-login` and `refresh` 503 bodies, which name the secret, and
`tls`, which gets no answer.

**At `CONNECT`**

| Reason | Status | Meaning |
|---|---|---|
| `client` | 407 | no valid `Proxy-Authorization` (missing, wrong secret, client without `proxy`, address outside its `-from`). Counted, not written; see "Two meanings of `client`" |
| `not-connect` | 403 | a request other than `CONNECT` on the proxy. Counted, not written |
| `tls-handshake` | none | the TLS handshake with the proxy listener failed: the client does not trust the proxy CA or the proxy name does not match. Counted, not written. A client that sends clear text to the proxy port gets Go's plain-HTTP 400 instead, neither written nor counted |
| `conn-limit` | 429 or none | over the client's connection limit (written, 429), or over the global or unauthenticated limits at accept (counted, closed without answer) |
| `port` | 403 | the host is not a valid DNS name (an IP address, a single label), or the port is not 443 for a client without `-direct` |
| `host` | 403 | no live token the client may present allows the host, and the client has no `-direct`; for a client with `-direct`, a port other than 443 |
| `tls` | none | the inner TLS handshake failed or timed out: the client does not trust the credenza CA, or sent another name (SNI) |
| `direct-dns` | 502 | direct pass-through: the name did not resolve |
| `direct-addr` | 403 | direct pass-through: no resolved address is public |
| `direct-dial` | 502 | direct pass-through: no vetted address answered |

**Inside the tunnel**

| Reason | Status | Meaning |
|---|---|---|
| `client` | 403 | the client's record no longer admits the tunnel (removed, lost `proxy`, new proxy secret, address outside `-from`); the tunnel is closed |
| `host-mismatch` | 403 | the request's `Host` differs from the `CONNECT` host |
| `refresh-host` | 403 | a request on a host intercepted for agent refresh that is not the refresh itself; see [spec.md](spec.md), "Agent side" |
| `agent-refresh` | 200, 401 or 403 | the agent's own refresh, answered by the proxy (allow or deny) |
| `upgrade` | 403 | a protocol upgrade other than a WebSocket `GET` |
| `no-token` | 401 | no credential header at all |
| `token` | 403 | no live token in the credential headers, a header with two values, tokens in two headers, or a token revoked meanwhile |
| `presenter` | 403 | the client is not a presenter of the token's lease, or no longer accepts its owner |
| `header` | 403 | the token is in a header other than its secret's |
| `token-elsewhere` | 403 | the token also appears in another header, in the path or in the query; the path is written `<redacted>` |
| `bad-query` | 403 | the query does not decode, so it cannot be searched for the token |
| `path` | 403 | the request path is refused by "Path rules" |
| `forbidden-path` | 403 | the path is a deny path of the secret |
| `scope` | 403 | no rule of the grant allows this host, method and path |
| `secret` | 403 | the secret is missing or has no value |
| `needs-login` | 503 | the renewable secret needs a new login: `credenza: secret <name> needs a new login` |
| `refresh` | 503 | the renewable secret could not be renewed now: `credenza: secret <name> could not be renewed; try again` |
| `rate-limited` | as above | the client's denials went over one a second on average (bursts of 200): this line is the first of the episode, the rest are counted |

Allowed lines: `proxy` with no reason, or `websocket` for a WebSocket
opening; `direct` with `target=<ip:port>`.

The 20th denied request on one tunnel is answered with `Connection:
close`. A `no-token` line before each git operation is normal: git first
asks without credentials, gets 401 and repeats with them.

### Two meanings of `client`

- At `CONNECT`, `client` is a failed proxy login. It is answered 407 and
  only counted, in `serve`'s summary line, because an unauthenticated
  peer could otherwise fill the log:
  `credenza: proxy: <n> unaudited denials (client <a>, not-connect <b>, conn-limit <c>, rate-limited <d>, tls-handshake <e>) since <time>`,
  at most once a minute.
- Inside a tunnel, `client` is written to the audit log: an authenticated
  client whose record changed after the tunnel opened. Look for a
  `client` event of the owner just before it.

### Other events

| Event | Reasons |
|---|---|
| `mint` | allow: one line per grant, with the lease; allow `replay` when an `operation_id` hands out its live lease again; deny: `perm`, `scope`, `env`, `presenter`, `needs-login`, `retired` (403, the scope stays only for the leases it has), `operation` (409, the `operation_id` was used with another request), `gone` (404, the lease of the `operation_id` has ended) |
| `renew` | allow; deny: `gone` (no such lease), `max-session`, `perm`, `scope`, `presenter`, `revision` (409, the scope changed since the mint; the lease is revoked) |
| `revoke` | allow with no reason when a client revokes its own lease; owner `lease revoke`, one line per lease revoked, with the lease and its scope: `by-id client=<client>` (`lease revoke <id>`), `by-scope client=<client>` (`lease revoke -scope <name>`), where `<client>` owned the lease |
| `secret` | `add`, `replace revoked=<n>`, `rm revoked=<n>` |
| `scope` | owner `scope set` or `scope rm`: `revoked=<n>` on a replace or removal, prefixed with `break-glass` for a scope under a client's scope prefix; owner `lease revoke -scope`: `retire`, the scope marked retired before its leases are revoked; `PUT /v1/snapshot`: `retained=<n> revoked=<n>`; deny: `perm`, `prefix`, `secret`, `fenced` (403, a writer whose key, id or epoch is not the current one, or that waits for `client rekey`), `managed` (403, an owner change under a client's scope prefix without break-glass), `generation` (409), `leased` (409, the change would alter or remove a scope with live leases), `foreign` (409, the plan names a host another client created) |
| `client` | allow with no reason on `client approve`, `client rm` and a host rekey; `revoked=<n>` on `client set`; `break-glass epoch=<n>` on `client rekey`; one line per host a `PUT /v1/snapshot` changed, with its own diff: `add` (created), `rm` (removed), `from` (its `from` changed); deny: `perm`, `prefix`, `fenced`, `generation` (409) on `POST /v1/hosts/<name>/rekey` |
| `ca` | allow with `host`, the domain `ca add-domain` added; `proxy-ca new`, `proxy-ca reissue` when `serve` makes the proxy CA; deny: `invalid-domain`, `unconstrained` |
| `enroll` | `fp=<fingerprint>` with `addr`; deny: `source` (too many pending from one source), `full` (16 pending) |
| `refresh` | allow: `trigger=<request\|background\|maintenance\|stale> rotated=<yes\|no> expires=<time>`, or `trigger=<t> rotated=<yes\|no> result=discarded` for a renewal that finished after its secret or profile was replaced (access token dropped, a rotated refresh token still saved); deny: `needs-login <code>`, `transient`, `rotate-write` |
| `profile` | `add`, `replace revoked=<n>`, `rm` |
| `restore` | allow, actor `owner`: `restore writers=<n> generation=<n>` on `credenza restore`, with the number of writers it marked for reauthorization and the restored generation; deny, no actor: `counter-missing writers=<n>`, `counter-differs writers=<n>` or `counter-invalid writers=<n>` when `serve` starts, or an offline verb (`passwd`, `ca init`) saves, on a store whose restore counter file is absent, holds another value or is not a number; every writer is then marked for reauthorization. See [spec.md](spec.md), "Store, backup and unlock" |

A change of the store also carries `diff`, one line per change, never a
value. A scope a snapshot kept only for its leases, or one the owner
retired with `lease revoke -scope`, shows as
`~ scope <name> retired=true`.

Owner reads (`secret list`, `scope list`, `client list`, `lease list`)
write no audit line.

## Widening a rule from audit denials

```sh
sudo grep '"decision":"deny"' /srv/credenza/audit.log | tail -n 20
```

For a `scope` denial, add its method and path to the matching rule, as
narrowly as the request needs, and load the scope again with
`credenza scope set`. New leases get the new rules. While the scope has
live leases the change is refused (409 `leased`): wait for them to end,
or load the wider rules under a new scope name and give that name to
the clients that mint it. A scope under a client's scope prefix is that
client's to change; the owner needs `-break-glass`. A `host` denial
needs a new rule host, which must be a host of the secret: change the
secret first (`secret add -replace`, with the value again) and check the
CA covers it.

## Notes for Claude Code

Claude Code sends several requests at startup that a narrow scope for
`api.anthropic.com` (`/v1/messages`, `/v1/messages/count_tokens`, `HEAD
/api/hello`, `/api/oauth/`, `/api/event_logging/`) leaves denied with
`scope`. It starts and answers with them denied; allow one only if a test
shows a lost feature.

| Request | Why it stays denied |
|---|---|
| `GET /api/claude_code/settings` | No source documents the path. The name suggests the server-managed settings fetch (1), which can push hooks, environment variables and permission rules (2) into an unattended agent; it repeats hourly (1). Claude Code continues without it unless a managed source sets `forceRemoteSettingsRefresh` (3). |
| `GET /api/claude_code/policy_limits` | No source documents the path. |
| `GET /api/claude_cli/bootstrap` | No source documents the path. |
| `GET /api/model_selector/cc` | No source documents the path. |
| `POST /api/eval/sdk-...` | No source documents the path. The name suggests feature-flag evaluation (4). |

The WebFetch domain check also calls `api.anthropic.com` on an
undocumented path: set `skipWebFetchPreflight: true` in the agent's
settings, or allow the path from the audit denials. A client without
`-direct` also sees `host` denials for its optional telemetry host (5,
6). The purposes above are guesses from the names.

Sources:

1. https://code.claude.com/docs/en/server-managed-settings: "Claude Code
   fetches settings from Anthropic's servers at startup and polls for
   updates hourly during active sessions."
2. Same page: "All settings available in `settings.json` are supported
   except those restricted to OS-level policy delivery; see Current
   limitations for that short list. This includes hooks, environment
   variables, and managed-only settings like
   `allowManagedPermissionRulesOnly`."
3. Same page: "If the fetch fails, Claude Code continues without
   server-managed settings and warns in interactive sessions that no
   remote policy applies; endpoint-managed settings still apply. If a
   managed source sets `forceRemoteSettingsRefresh`, Claude Code exits
   instead"
4. https://code.claude.com/docs/en/data-usage: "Setting
   `DISABLE_TELEMETRY` or `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` also
   disables feature-flag evaluation, which can make Remote Control
   unavailable; `DISABLE_ERROR_REPORTING` doesn't."
5. https://code.claude.com/docs/en/network-config, the row for
   `http-intake.logs.us5.datadoghq.com`: "Operational telemetry events,
   sent only when the CLI uses the Anthropic API directly, never for
   Amazon Bedrock, Google Cloud's Agent Platform, or Microsoft Foundry.
   Optional: disable with `DISABLE_TELEMETRY` or `DO_NOT_TRACK`"
6. Same page: "The two Datadog intake hosts carry only optional
   operational telemetry, and setting
   `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` disables both."

## Limit: GraphQL

`POST /graphql` carries reads and writes alike, including merges. The
proxy matches method and path, never the body, so a token allowed to
`POST /graphql` can merge. Protect the default branch on the service
instead ([runbook.md](runbook.md), R16).
