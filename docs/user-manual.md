# credenza — User Manual

credenza keeps your real [secrets](#secret) in an encrypted [store](#store) and gives your agents [temporary tokens](#temporary-token) in their place. The agent's requests pass through credenza's [proxy](#proxy), which replaces each temporary token with the real secret on the way out. The agent never holds a real secret.

This manual is for two readers:

| Reader | What they do | Sections |
|---|---|---|
| [Owner](#owner) | installs credenza on the credenza host, stores the secrets, writes the scopes, admits clients | all of them |
| Laptop user | runs agents on an enrolled [client](#client) with `credenza run` | [Before you begin](#before-you-begin), [Enroll a client](#enroll-a-client), [Run an agent](#run-an-agent), [Troubleshoot](#troubleshoot) |

The owner and the laptop user are often the same person. The sections follow the order of a first installation. Blocks titled **Technical Details** are optional: every task in this manual can be completed without opening one.

Three other documents go deeper, and this manual links to them instead of repeating them:

- [spec.md](spec.md): what credenza guarantees.
- [policy.md](policy.md): the formats of scopes, secrets and profiles, and every audit reason.
- [runbook.md](runbook.md): a complete reference installation on a Raspberry Pi, step by step (R1 to R18).

## Before you begin

### What you need

- **A credenza host** that runs no agent. credenza runs on Linux, macOS and FreeBSD. There is no Windows version.
- **The `credenza` program** on the credenza host and on every client. Build it with `sh scripts/build.sh` (see the [README](../README.md), "Test and build"), copy the file for each system, and run `credenza version`: it prints the build version.
- **A [service user](#service-user)** on the credenza host: one account that runs every owner command in this manual.
- **A [state directory](#state-directory)** owned by the service user. The default is `/srv/credenza`. Create it before the first command: credenza never creates it.
- **A DNS name for the credenza host** that every client resolves, for example `credenza-host.example.com`. The proxy is reached by name, never by address.
- **The real secrets** you want agents to use, for example a GitHub access token. Give each one the narrowest permissions its provider allows: that is the first limit, and credenza's [scope](#scope) is the second.

credenza covers secrets that travel in a header of HTTPS requests (`Authorization`, `X-Api-Key` or `X-Auth-Key`): the GitHub API, git over HTTPS, LLM APIs and similar. It can also hold an OAuth login and renew it ([Renewable secrets](#renewable-secrets)). SSH logins to servers and database passwords are not supported.

### How the commands work

Every action in this manual is one `credenza` command. These rules apply to all of them and are not repeated later:

- **`-dir <dir>`** selects the state directory on the credenza host. Without it, the command uses `/srv/credenza`. The examples leave it out.
- **Flags go before the names.** Type `credenza secret add -replace -host api.github.com github-app`, not `credenza secret add github-app -replace`.
- **Most owner commands need credenza running.** `secret`, `scope`, `client`, `profile` and `ca add-domain` talk to the running credenza and take effect at once; they ask for no passphrase. `init`, `passwd`, `ca init` and `migrate` are the opposite: they work only while credenza is stopped.
- **Prompts hide what you type.** When credenza asks `passphrase: `, `secret value: ` or `refresh token: `, nothing appears on screen. Press `Ctrl-C` at a prompt to cancel: credenza prints `credenza: interrupted` and changes nothing.
- **Every result is one line** starting with `credenza: `, for example `credenza: secret github-app saved`. Errors use the same form.
- **Every command ends with an [exit code](#exit-code)**: `0` means it worked, `1` an error, `2` a command typed wrongly.
- **`credenza help`** prints the list of commands.

### Where to find each task

| You want to | Command | Section |
|---|---|---|
| Create the store and the CA | `credenza init`, `credenza ca init` | [Set up the credenza host](#set-up-the-credenza-host) |
| Start and stop credenza | `credenza serve` | [Start and stop credenza](#start-and-stop-credenza) |
| Add, list, rotate or remove secrets | `credenza secret add`, `list`, `rm` | [Secrets](#secrets) |
| Say what agents may do | `credenza scope set` | [Scopes](#scopes) |
| Admit a laptop or another machine | `credenza enroll`, `credenza client approve` | [Enroll a client](#enroll-a-client) |
| Change or remove a client | `credenza client set`, `rm`, `rekey` | [Change or remove a client](#change-or-remove-a-client) |
| Run an agent | `credenza run` | [Run an agent](#run-an-agent) |
| Load an OAuth login, such as Codex's | `credenza secret add -import codex-auth` | [Renewable secrets](#renewable-secrets) |
| See what happened | `audit.log` | [Read the audit log](#read-the-audit-log) |
| Understand an error | | [Troubleshoot](#troubleshoot) |

<details>
<summary>Technical Details</summary>

The state directory holds `store.enc` (the encrypted store), `backup/` (automatic copies of it), `audit.log` (the audit log) and `run/admin.sock` (the socket of a running credenza). In the reference installation it is mode 0700 and sits on a USB stick ([runbook.md](runbook.md), R5).

credenza is one static binary written in Go with the standard library only. Results and errors go to stderr. Only data goes to stdout: listings, the CA certificate and the version.

</details>

## Set up the credenza host

### Create the store

1. Log in to the credenza host as the service user.
2. Run `credenza init`.
3. At `new passphrase: `, type a passphrase of at least 12 characters, then repeat it at `repeat passphrase: `.

credenza prints `credenza: store created at /srv/credenza/store.enc`.

Keep the passphrase somewhere safe, away from the host. credenza has no command to recover it: without the passphrase, neither the store nor any backup of it can be opened.

### Create the CA

Agents send their requests to credenza instead of directly to GitHub or to the LLM provider. For their programs to accept that, they must trust a certificate that credenza owns: the [CA](#ca).

1. List the domains your secrets will be sent to, for example `github.com`. A domain covers its subdomains: `github.com` covers `api.github.com`.
2. Run `credenza ca init -domains github.com` (commas between domains, no spaces) and type the passphrase.

credenza prints `credenza: CA created; clients fetch it from credenza serve`. With `credenza run` you install nothing: it fetches the CA itself.

Options of `credenza ca init`:

| Flag | Effect |
|---|---|
| `-domains d1,d2` | Limits the CA to these domains. Recommended. |
| `-unconstrained` | Creates a CA with no domain limit. Use it only when a program rejects a limited CA: if this CA were stolen, it could impersonate any site to your agents. |
| `-name <cn>` | Sets the name shown for the certificate, `credenza CA` by default. |
| `-force` | Replaces an existing CA. |

To add a domain later, with credenza running and no restart: `credenza ca add-domain example.com`. It prints `credenza: CA domain example.com added; clients get the new CA with credenza ca-cert`. Agents already running keep working on their domains; the new one works for agents started after.

### Change the passphrase

With credenza stopped, run `credenza passwd`, type the current passphrase at `old passphrase: `, then the new one twice. credenza prints `credenza: passphrase changed`.

### Start and stop credenza

credenza asks for the passphrase at every start, so after a reboot of the host it stays locked until you start it again.

1. Log in as the service user, in a terminal that stays open after you log out (the reference installation uses tmux: [runbook.md](runbook.md), R11).
2. Run `credenza serve -proxy-name credenza-host.example.com`, with the DNS name your clients use.
3. At `passphrase: `, type the passphrase. You have three attempts.
4. Wait for the line starting `credenza: serving proxy on`. It ends with the server's key, for example `(key EEEE-FFFF-GGGG-HHHH)`, which clients see when they enroll.

Options of `credenza serve`:

| Flag | Default | Effect |
|---|---|---|
| `-proxy-listen <addr>` | `:8888` | Where agents' requests arrive. |
| `-api-listen <addr>` | `:8443` | Where clients enroll and ask for tokens. |
| `-proxy-name <name>` | `localhost` | The DNS name clients reach the proxy by; repeat the flag for more names. Use full host names, never an address. |
| `-max-self <dur>` | `12h` | How long the tokens of one `credenza run` last. |
| `-max-session <dur>` | `24h` | The longest a client can keep renewing tokens it asked for other machines. |
| `-backup-keep <n>` | `30` | How many automatic copies of the store to keep. |
| `-unlock-hint <text>` | `credenza serve` | What a client prints when it finds credenza locked or stopped, for example how to reach this terminal. |

To stop, press `Ctrl-C` once in its terminal. A stop can take up to about 40 seconds while credenza finishes the renewals in progress; a second `Ctrl-C` stops it at once.

A restart cancels every temporary token: agents started with `credenza run` lose access and are started again. A restart is required after `credenza passwd`, after `credenza ca init -force`, after changing `serve`'s flags and after replacing the `credenza` program ([runbook.md](runbook.md), R14). Secrets, scopes, clients, profiles and new CA domains never need one.

<details>
<summary>Technical Details</summary>

- `serve` listens on the proxy address, the API address and the admin socket `<dir>/run/admin.sock` (mode 0600). The owner commands use the socket; its file permissions are the authentication.
- The proxy speaks TLS only, with its own proxy CA limited to the `-proxy-name` names. Changing the names makes a new proxy CA; clients fetch it at their next `run`.
- After every change `serve` writes a copy of the store to `<dir>/backup/` ([runbook.md](runbook.md), R13).
- `serve` keeps the passphrase in memory to save changes, and disables core dumps.

</details>

## Secrets

Each secret has a name, a value, and a binding: the hosts it may be sent to, the header it travels in, and paths it is never sent to. A name uses lowercase letters, digits, `.`, `_` or `-`, starts with a letter or digit, and has at most 64 characters.

### Add a secret

1. Run `credenza secret add -host api.github.com,github.com github-app`.
2. At `secret value: `, paste the real credential and press Enter.

credenza prints `credenza: secret github-app saved`. The secret is in use at once.

| Flag | Effect |
|---|---|
| `-host h1,h2` | Required. The hosts the secret may be sent to. Each must be inside the CA's domains. |
| `-header <name>` | `Authorization` (default), `X-Api-Key` or `X-Auth-Key`: the header the agent's tool puts its credential in. |
| `-deny-path p1,p2` | Paths the secret is never sent to, such as an API's key-management path. Each covers the path itself, its trailing-slash form and its subtree, without regard to case. |
| `-replace` | Replace an existing secret. |

If a host is outside the CA, credenza prints the command that fixes it: `credenza: host <host> is not covered by the CA; run: credenza ca add-domain <host>`.

To load a value from a file instead of the keyboard, pipe it: `credenza secret add -host api.example.com example-api < value.txt` (one final line break is dropped).

### List the secrets

Run `credenza secret list`. It prints one line per secret: `NAME`, `TYPE`, `PROFILE`, `HOSTS`, `HEADER` and `META`. It never prints a value: no command shows a stored secret again.

### Rotate a secret

Rotating replaces the value, for example after its provider issued a new credential.

Run `credenza secret add -replace -host api.github.com,github.com github-app` and paste the new value. `-replace` replaces the whole secret, so give the hosts, header and deny paths again. Agents using it lose their current tokens and are started again.

### Remove a secret

First remove it from every scope that uses it ([Scopes](#scopes)); credenza refuses to remove a secret a scope uses. Then run `credenza secret rm github-app`. credenza prints `credenza: secret github-app removed`.

<details>
<summary>Technical Details</summary>

- A value must be valid UTF-8 with no control character and no leading or trailing space; from standard input it is at most 64 KiB.
- `Authorization` keeps the scheme the tool sent (`Bearer`, `token`, `Basic`); `X-Api-Key` and `X-Auth-Key` carry the raw value.
- A request carries the token in exactly the secret's header. A token in another header, in the path or in the query is refused.

</details>

## Scopes

A scope says what a client's agents may do: which secrets they get, under which variable names, and which hosts, methods and paths each temporary token may reach. A scope can only narrow a secret's binding, never widen it. The format and an annotated example are in [policy.md](policy.md).

### Write a scope

1. Write the scope as a JSON file, `laptop-dev.json`, starting from [policy.md](policy.md), "Examples".
2. Run `credenza scope set laptop-dev < laptop-dev.json`.

credenza prints `credenza: scope laptop-dev saved`, or one line that names the field to fix, for example `credenza: usage: scope "laptop-dev": policy: grants[0].allow[0].host: "api.example.org" is not a host of secret "example-api"`.

Loading a scope again replaces it. Agents started from the old version lose their tokens and are started again with the new one.

`credenza scope list` prints the scope names; `credenza scope show laptop-dev` prints one scope; `credenza scope rm laptop-dev` removes it.

### Give a scope to a client

A client may use only the scopes in its mint list: `credenza client set -mint laptop-dev,laptop-codex -default-scope laptop-dev laptop`. The default scope is the one `credenza run` uses when no `-scope` is given.

## Enroll a client

A client is a machine that uses credenza: a laptop that runs agents, or a backend that starts agents on other machines. It has a name, its own key, and the permissions the owner gives it.

### On the client

Run `credenza enroll https://credenza-host.example.com:8443`, with the credenza host's DNS name. It prints:

```
client key: AAAA-BBBB-CCCC-DDDD
server key: EEEE-FFFF-GGGG-HHHH
on the credenza host run: credenza client approve <name> AAAA-BBBB-CCCC-DDDD
waiting up to 14m30s for the approval; compare the server key with the one approve shows
```

and waits for the owner. Leave it running.

### On the credenza host

1. Run `credenza client pending`. It lists the waiting keys with the address they came from.
2. Run `credenza client approve -perm mint,proxy -mint laptop-dev -default-scope laptop-dev -direct laptop AAAA-BBBB-CCCC-DDDD`.
3. credenza prints `server key: ...` and `client key: ...`. Compare the server key with the one the client printed, and the client key with the one you are approving. If both match, type `yes`.

credenza prints `credenza: client laptop approved`, and the client prints `credenza: enrolled as laptop; configuration saved to <path>`.

Options of `client approve` and `client set`:

| Flag | Effect |
|---|---|
| `-perm p1,p2` | Permissions: `mint` (ask for tokens), `proxy` (use the proxy), `scopes` (manage its own scopes), `hosts` (create proxy-only clients). A laptop needs `mint,proxy`. |
| `-mint s1,s2` | The scopes it may ask tokens of. Each must exist. |
| `-default-scope s` | The scope used when none is named; must be in `-mint`. |
| `-direct` | Its agents may reach hosts no token covers (updates, documentation, telemetry) through credenza, without interception. Off by default. |
| `-from cidr,...` | The networks it may connect from, for example `192.0.2.0/24`. Empty means any. |
| `-max-conns n` | Its limit of simultaneous proxy connections; 0 means 32. |
| `-accept c1,c2` | Clients whose tokens it may present (for proxy-only machines driven by a backend). |
| `-scope-prefix p`, `-scope-secrets a,b` | With `scopes`: the prefix of its scope names and the secrets its scopes may use. |
| `-host-prefix p` | With `hosts`: the prefix of the proxy-only clients it may create. |
| `-yes` | `approve` (and `client rekey`) only: do not ask; use it only after comparing the keys another way. |

<details>
<summary>Technical Details</summary>

- The key is made on the client and never leaves it. The client also pins the server's full key, so a server presenting another key is refused (`server key changed`).
- The configuration is `client.json`, mode 0600 in a 0700 directory: `~/Library/Application Support/credenza/` on macOS, `~/.config/credenza/` on Linux, or the path in `$CREDENZA_CONFIG` or `-config`.
- The URL's host is also where `credenza run` reaches the proxy, so enroll with the DNS name listed in `serve -proxy-name`.
- A backend with `scopes` and `hosts` manages its own scopes and machines through the API; scopes it creates join its own mint list ([policy.md](policy.md), "Examples").

</details>

## Change or remove a client

- **Change it.** `credenza client set` with only the flags to change, for example `credenza client set -from 192.0.2.0/24 laptop`. Its open connections are closed so the new rules apply at once. A scope removed from its mint list ends the tokens it had from that scope.
- **Remove it.** `credenza client rm laptop`. Its tokens are revoked and its connections closed at once; other clients are not affected.
- **New key** (a reinstalled laptop, a lost key): on the client run `credenza enroll -force https://credenza-host.example.com:8443`, then on the credenza host `credenza client rekey laptop <new client key>`, comparing the keys as for `approve`. It keeps its name, permissions and tokens.
- **List them.** `credenza client list` prints `NAME`, `KEY`, `PERMS`, `MINT` and `FROM`.

## Run an agent

On an enrolled client with `mint` and `proxy`:

```sh
credenza run -- claude
credenza run -scope laptop-codex -- codex
```

`credenza run` asks credenza for the scope's tokens, starts the command with them, and cancels them when the command ends. Everything it sets applies to that command only: nothing changes on the machine, and no certificate is installed.

What the agent sees:

- One variable per grant of the scope, named as the scope says, holding a temporary token such as `crz_...`. It works only through credenza, only for the hosts, methods and paths the scope allows.
- `HTTPS_PROXY` pointing at credenza, and the variables that make common tools trust credenza's certificates: `NODE_EXTRA_CA_CERTS` (Claude Code and other Node.js tools), `SSL_CERT_FILE` (gh and other Go tools), `GIT_SSL_CAINFO` and `GIT_PROXY_SSL_CAINFO` (git), `CODEX_CA_CERTIFICATE` (Codex).
- A request outside the scope is answered `credenza: denied (<reason>)`; see [Inside an agent](#inside-an-agent).
- The tokens last at most 12 hours (`serve -max-self`) and are cancelled when the command ends. A long agent is started again after that.

**git and GitHub.** git does not read `GH_TOKEN`. For `credenza run -- git ...` against GitHub, make git ask gh for its credential, once per machine:

```sh
git config --global --add credential.https://github.com.helper ''
git config --global --add credential.https://github.com.helper '!gh auth git-credential'
```

The empty first value drops any helper configured before it for `github.com` (on macOS, the keychain helper of Apple's git), so a stored GitHub password never goes into the proxy. Under `credenza run`, gh then hands git the credenza token. Without it, git fails after credenza's `401` with `could not read Username for 'https://github.com'` or a username prompt, or sends your own stored credential, which credenza refuses (`token`). Details: [runbook.md](runbook.md), R12.

If a grant lists a local login file of the tool and that file exists, `run` prints `credenza: note: <path> holds a local login; an agent started without credenza run would use it`: an agent started without `credenza run` would use your own login instead of credenza.

`run` exits with the command's own exit code. `Ctrl-C` reaches the command as usual; `run` itself passes on `SIGTERM` and `SIGHUP`. Because it passes on `SIGHUP`, `nohup credenza run ...` does not protect the command from a closed terminal: use tmux or similar.

### Codex with a ChatGPT login

With a scope that holds a renewable secret of profile `chatgpt-codex` ([Renewable secrets](#renewable-secrets)), `credenza run -- codex` uses the `codex-chatgpt` adapter:

- Codex gets a temporary `CODEX_HOME` whose `auth.json` holds only the credenza token, never your login or credenza's.
- Your own Codex files are linked into it: `config.toml`, `sessions/`, `archived_sessions/` and `history.jsonl`, so your settings apply and you can resume conversations. Missing `sessions/`, `archived_sessions/` or `history.jsonl` are created in your Codex home first. Your `auth.json` is never linked. If you have no Codex home (`$CODEX_HOME`, else `~/.codex`), nothing is linked or created.
- The temporary home is removed when `run` ends.
- If your `config.toml` sets `cli_auth_credentials_store` to `keyring` or `auto`, Codex may ignore the temporary `auth.json` or save the credenza token in your system keyring. Set it to `file` to use Codex with `credenza run`.

### Check Claude Code's trust in the CA

If Claude Code under `credenza run` fails with `SSL certificate verification failed`, write its debug log to a file and read it:

```sh
credenza run -- claude --debug-file "$HOME/claude-debug.log" -p 'say ok'
grep -n 'CA certs\|certificate' "$HOME/claude-debug.log"
```

- A line `CA certs: Appended extra certificates from NODE_EXTRA_CA_CERTS (<path>)` means it loaded credenza's CAs (seen with Claude Code 2.1.336 on macOS). Without it, the variable did not reach the process: check that nothing in between resets the environment.
- `UNABLE_TO_VERIFY_LEAF_SIGNATURE` means the certificate is not trusted.
- `UNSUPPORTED_CONSTRAINT_TYPE` means a certificate on the way carries an IP address under a CA that limits addresses; credenza's own certificates never do, so look for another proxy in between.
- `--debug` alone writes to `~/.claude/debug/`, not to the terminal. Delete the debug file when done.

<details>
<summary>Technical Details</summary>

- Before asking for tokens, `run` fetches both CAs and checks, with a TLS handshake, that the proxy proves the name the client enrolled with; a proxy that cannot costs no tokens.
- `HTTPS_PROXY` is `https://<client name>:<proxy secret>@<host>:<port>`. The proxy secret identifies the client to the proxy; the token still travels inside the inner TLS.
- `run` writes `ca.pem` (both CAs) and `bundle.pem` (the system roots followed by both CAs) in a temporary directory and removes it when the command ends.
- `SIGINT` and `SIGQUIT` are passed on only when `run` does not share the terminal's foreground group with the command, because the terminal already sent them to both.
- Exit codes: the command's own; 128 plus the signal when a signal ended it; 127 `credenza: command not found`; 126 `credenza: command is not executable`.
- Tested on macOS 26.7 (2026-12-05): Claude Code 2.1.337, codex-cli 0.174.0, gh 2.105.0 and git 2.54.0 (Apple Git) work through the proxy with the variables `run` sets ([spec.md](spec.md), "Client: `credenza run`").

</details>

## Renewable secrets

Some tools log in with OAuth: they hold a short-lived access token and a refresh token that gets a new one. credenza can hold the refresh token and renew the access token itself; the agent gets a credenza token in its place and never sees either.

### Load a login

For Codex with a ChatGPT login, the steps are in [runbook.md](runbook.md), R18: log in once, in a temporary Codex home dedicated to credenza, and load it with

```sh
credenza secret add -host chatgpt.com -import codex-auth codex-chatgpt < "$CODEX_HOME/auth.json"
```

on the credenza host, then delete that temporary home. Never use that login anywhere else: when the service renews it, it may replace the refresh token, and the other user of the old one is locked out. Check first that the service's terms allow this use.

For another service, the owner writes a [profile](#profile) and loads the refresh token with `credenza secret add -type refresh -profile <profile> -host <host> <name>` (format in [policy.md](policy.md), "Refresh profiles"). Both the destination host and the profile's refresh host must be inside the CA's domains; credenza names the `ca add-domain` command if not.

### Check its state

Run `credenza secret status`. One line per renewable secret: `NAME`, `PROFILE`, `STATE`, `EXPIRES` (of the current access token), `LAST-REFRESH` and `LAST-ERROR`.

| State | Meaning | Action |
|---|---|---|
| `ok` | It has a valid access token. | None. |
| `idle` | No access token yet (nothing used it since the start). | None; the first use renews it. |
| `retrying` | The last renewal failed for a reason that may pass. `LAST-ERROR` says which: `transient` (network, server error), `rotate-write` (the new refresh token could not be saved) or `rotate-stale` (a renewal result was dropped; its refresh token is never sent again). | Wait; it retries by itself. If it lasts, check the credenza host's network and disk; for `rotate-stale`, load the login again with `-replace`. |
| `needs-login` | The service refused the refresh token for good. | Load a new login with `-replace` (below). |

### After `needs-login`

Agents using the secret get `503` with `credenza: secret <name> needs a new login`, and `credenza run` cannot get tokens for the scope. Log in again as when you first loaded it, and load the new login with `credenza secret add -replace -host chatgpt.com -import codex-auth codex-chatgpt < "$CODEX_HOME/auth.json"`. It works at once, without restarting credenza.

A restored backup of the store can bring this state too: see [runbook.md](runbook.md), R17.

## Read the audit log

The audit log is the record of everything credenza decided: every token issued and cancelled, every request an agent made through the proxy, every renewal, and every change to secrets, scopes, clients, profiles and the CA. It never contains a secret value or a token.

The log is `audit.log` in the state directory. Each line is one event. Only the service user can read it.

### See the latest events

1. Log in as the service user.
2. Run `tail -n 40 /srv/credenza/audit.log` for the last 40 events.
3. To see only refusals, run `grep '"decision":"deny"' /srv/credenza/audit.log | tail -n 20`.

### Read one line

| Field | Content |
|---|---|
| `time` | when it happened (UTC) |
| `event` | what happened; see the next table |
| `actor` | the client that asked, or `owner` |
| `decision` | `allow` or `deny` |
| `reason` | a short code that explains the decision |
| `lease`, `scope`, `secret` | the tokens, scope and secret concerned, by name |
| `host`, `method`, `path` | the request an agent made (the path without its query) |
| `client`, `addr` | the client that sent the request and its address |
| `diff` | for a change, what changed |

| Event | Written when |
|---|---|
| `mint`, `renew`, `revoke` | a client asks for, extends or cancels tokens |
| `proxy` | an agent makes a request through the proxy |
| `direct` | an agent of a client with `-direct` reaches a host without interception |
| `secret`, `scope`, `client`, `profile`, `ca` | the owner or a client changes them |
| `enroll` | a key asks to enroll |
| `refresh` | credenza renews a renewable secret |

Every reason is explained in [policy.md](policy.md), "Reasons".

### Act on what you read

- **A request you want to allow is denied with reason `scope`.** Add its method and path to the scope, as narrowly as the request needs, and load the scope again ([policy.md](policy.md), "Widening a rule from audit denials").
- **Denials at every start of Claude Code.** Several are expected and stay denied on purpose ([policy.md](policy.md), "Notes for Claude Code").
- **A `no-token` denial before each git operation.** Normal: git first asks without credentials, then retries with them.
- **A line with reason `client` and `"actor"` empty.** A client whose permissions changed while its connection was open; see [policy.md](policy.md), "Two meanings of `client`".

### Keep the log healthy

When credenza cannot write an allowed event, it refuses the request instead of serving it unrecorded. A full disk therefore stops all work. Check the free space before each start and rotate the log when less than 20% is free ([runbook.md](runbook.md), R15). To make the file append-only, see [runbook.md](runbook.md), R9.

## Troubleshoot

Find the line credenza printed in the tables below. Parts written `<like this>` vary.

### Owner commands

| Indicator | Meaning | Action |
|---|---|---|
| `credenza: credenza is not running on <dir>; start credenza serve` | The command needs the running credenza. | [Start credenza](#start-and-stop-credenza). |
| `credenza: credenza serve is running on <dir>; stop it to edit the store offline` | `passwd` or `ca init` needs credenza stopped. | Stop it, run the command, start it again. |
| `credenza: flags go before the arguments; usage: ...` | A flag was typed after a name. | Move the flag before the name. |
| `credenza: unknown flag or bad flag value; usage: ...` | A flag does not exist or its value is wrong. | Compare with the form shown after `usage:`. |
| `credenza: wrong passphrase or corrupted store` | The passphrase did not open the store. | Type it again. If it is certainly right, restore a backup ([runbook.md](runbook.md), R17). |
| `credenza: store <path> is locked by another credenza process` | Another command is changing the store right now. | Run the command again. |
| `credenza: host <host> is not covered by the CA; run: credenza ca add-domain <host>` | A secret or profile names a host outside the CA. | Run the command it names, then repeat. |
| `credenza: conflict: secret "<name>" exists; use replace to overwrite it` | A secret with this name exists. | Add `-replace`. |
| `credenza: conflict: secret "<name>" is used by scope "<scope>"` | `secret rm` of a secret in use. | Remove it from the scope first. |
| `credenza: usage: scope "<name>": policy: ...` | The scope breaks a rule; the rest of the line names it. | Fix the field ([policy.md](policy.md)). |
| `credenza: usage: mint: scope "<scope>" does not exist` | `client approve` or `client set` names a missing scope. | Create the scope first. |
| `credenza: not found: no pending enrollment with fingerprint "<fp>"` | The key is not waiting (it expired after 15 minutes, or was typed wrongly). | Run `credenza client pending`; ask the client to enroll again. |
| `credenza: not approved` | You answered something other than `yes`. | Nothing changed. |
| `credenza: store is from credenza 2; run credenza migrate` | The store was made by credenza 2. | [runbook.md](runbook.md), R14, "Migrate from credenza 2". |

### On a client

| Indicator | Meaning | Action |
|---|---|---|
| `credenza: credenza at <url> does not answer; it may be locked or stopped. On the credenza host: <hint>` | credenza is stopped or waits for its passphrase. | Do what the hint says, or ask the owner. |
| `credenza: clock skew: server <time>, request <time>` | This machine's clock is more than 2 minutes off the credenza host's. | Fix the clock (turn on network time), then retry. |
| `credenza: invalid signature` | credenza does not know this client's key: it was removed or given a new key. | Ask the owner; enroll again if needed. |
| `credenza: enrollment pending the owner's approval` | The key is enrolled but not approved yet. | Ask the owner to approve it. |
| `credenza: server key changed: credenza at <url> presents key <fp>, pinned at enrollment <fp>` | The server presents another key than the one saved at enrollment. | Stop. Ask the owner whether the credenza host was replaced without its store; enroll again only once you know why. |
| `credenza: not approved within 14m30s; run credenza enroll again` | Nobody approved the key in time. | Run `enroll` again while the owner is ready. |
| `credenza: a client configuration exists at <path>; use -force to replace it` | This machine is already enrolled. | Use `-force` only to replace it. |
| `credenza: client configuration <path> has no proxy access; enroll again or ask the owner for the proxy permission` | The client lacks `proxy`. | Ask the owner for `-perm mint,proxy`. |
| `credenza: the proxy needs a DNS name; enroll with a name, not <address>` | The client enrolled with an IP address. | `credenza enroll -force https://<name>:8443`, then the owner runs `client rekey`. |
| `credenza: the proxy certificate does not cover <name>; run serve with -proxy-name <name>` | The name you enrolled with is not one of the proxy's names. | The owner adds `-proxy-name <name>` and restarts credenza. |
| `credenza: the proxy at <host:port> did not complete a TLS handshake` | Something else answers on the proxy port, or the port is blocked or wrong. | Check the firewall and the port with the owner. |
| `credenza: forbidden: client "<name>" may not mint scope "<scope>"` | The scope is not in the client's mint list. | Ask the owner for it, or use `-scope` with an allowed one. |
| `credenza: usage: no scope given and the client has no default scope` | No `-scope` and no default scope. | Use `-scope <scope>`. |
| `credenza: secret <name> needs a new login` | A renewable secret of the scope needs a new login. | The owner loads a new login ([After `needs-login`](#after-needs-login)). |
| `credenza: scope has two secrets for the codex-chatgpt adapter; narrow it with -scope` | The scope has two Codex logins. | Use a scope with one. |
| `credenza: warning: could not revoke lease <id>; its tokens stay valid until they expire: ...` | The tokens could not be cancelled at the end. | None needed; they end at their expiry. To end them now, the owner can remove and re-approve the client, or restart credenza. |

### Inside an agent

These are the answers an agent's program receives from credenza instead of the provider's answer:

| Indicator | Meaning | Action |
|---|---|---|
| `407 Proxy Authentication Required` | The proxy did not accept the client's proxy credentials: the client was removed, lost `proxy`, got a new proxy secret, or connects from outside its `-from`. | Ask the owner; `credenza client list` shows the client. |
| `403` `credenza: denied (scope)` | The scope does not allow this host, method and path. | Give the owner the host, method and path. |
| `403` `credenza: denied (header)` | The token was sent in a header other than the secret's. | The secret's `-header` must match the tool; the owner checks it. |
| `403` `credenza: denied (token-elsewhere)` | The token also appeared in another header, in the path or in the query. | The tool copies its credential somewhere credenza refuses; the request is never sent. |
| `403` `credenza: denied (forbidden-path)` | The path is one the secret is never sent to. | Expected; the owner set it on purpose. |
| `403` `credenza: denied (presenter)` | This client may not use that token: it was issued to another client. | Use the tokens `credenza run` gave this client. |
| `403` `credenza: denied (host)` | No token covers the host, and the client has no `-direct`. | Ask the owner for a scope rule or `-direct`. |
| `403` `credenza: denied (refresh-host)` | The tool asked the refresh host of a renewable secret for something other than a refresh; credenza never forwards to that host. | None; the tool continues with its token. |
| `401` with reason `agent-refresh` in the log | The tool tried to renew its login with something other than its credenza token. | Start the agent again with `credenza run`. |
| `401` `credenza: denied (no-token)` | The request carried no credential. | Normal as git's first attempt. Otherwise check that the tool uses the token variable. |
| `503` `credenza: secret <name> needs a new login` | The renewable secret's login was refused for good. | The owner loads a new login. |
| `503` `credenza: secret <name> could not be renewed; try again` | Renewing failed for now (reason `refresh`). | Retry later; the owner checks `credenza secret status`. |
| `503` `credenza: audit log unavailable` | credenza cannot write its audit log and refuses all requests. | The owner frees space or repairs the log. |
| `502` `credenza: upstream error` | credenza could not reach the provider. | Retry; if it persists, the owner checks the host's network. |
| A certificate error, with no answer from credenza | The tool does not trust credenza's CAs, or was started without `credenza run`. | Start it with `credenza run`; for Claude Code see [Check Claude Code's trust in the CA](#check-claude-codes-trust-in-the-ca). |

## FAQ

**Can an agent ever see a real secret?**
No. credenza never returns a real secret to anyone, the owner included: it only places it in the outgoing request.

**I forgot the passphrase. Can it be recovered?**
No. The store and its backups open only with the passphrase. Create a new store and add the secrets again; every client enrolls again.

**Does credenza start by itself after a reboot?**
No. Someone must [start it](#start-and-stop-credenza) and type the passphrase. Until then clients print the unlock hint.

**What needs a restart, and what does not?**
Secrets, scopes, clients, profiles and new CA domains change live. A new passphrase, a replaced CA, new `serve` flags and a new program version need one.

**A temporary token leaked. What can be done with it?**
Only what its scope allows, only through the proxy, only by a client that its lease names, and only until it expires. Remove or re-key the client to end it at once.

**The agent runs as me on my laptop. Can it ask for more tokens?**
Yes, within the scopes of that laptop's client: it can read the client's key. The real secrets stay on the credenza host and every use is audited. Give a laptop narrow scopes.

**Can credenza stop an agent from merging its own pull request?**
No. credenza checks the host, method and path of a request, never its content, so a token allowed to use GitHub's GraphQL address can merge. Protect the branches on GitHub ([runbook.md](runbook.md), R16).

**The credenza host died. Do I enroll every client again?**
No. Restore the store on a new host with the same name ([runbook.md](runbook.md), R17).

**Does credenza run on Windows?**
No. It runs on Linux, macOS and FreeBSD.

**How do I report a security problem?**
See [SECURITY.md](../SECURITY.md).

## Glossary

### Agent

A program driven by an LLM that works on a task, for example a coding assistant. credenza treats agents and the machines they run on as untrusted.

### Audit log

The file where credenza records every decision. See [Read the audit log](#read-the-audit-log).

### CA

Certificate authority. credenza has two: the credenza CA, which signs the certificates of the hosts it intercepts, and the proxy CA, which signs the proxy's own certificate. `credenza run` makes the agent trust both.

### Client

A machine or program enrolled with its own key, such as a laptop. The owner gives it permissions and scopes.

### Exit code

The number a command returns when it ends. `0` means success.

### Fingerprint

A short form of a key, such as `AAAA-BBBB-CCCC-DDDD`, shown by `enroll` and `client approve` for comparison by eye.

### Grant

One entry of a scope: one secret, the variable name the agent receives, and the requests its token may make.

### Lease

The tokens of one request for a scope, issued together and cancelled together.

### Owner

The person who installs credenza, stores the secrets, writes the scopes and admits clients.

### Passphrase

The password that opens the store. credenza asks for it with `passphrase: `.

### Profile

How to renew a renewable secret: the refresh address, the application's public identifier and a few rules. `chatgpt-codex` is built in.

### Proxy

The part of credenza that agents' requests pass through, where each temporary token is replaced by the real secret.

### Renewable secret

A secret that holds an OAuth refresh token; credenza renews its access token itself.

### Scope

A named set of grants: what a client's agents may receive and do.

### Secret

A real credential, such as an access token for GitHub or for an LLM provider, kept in the store under a name, with the hosts it may be sent to.

### Service user

The account on the credenza host that owns the state directory and runs every owner command.

### State directory

The directory that holds the store, its backups and the audit log: `/srv/credenza`, or the one given with `-dir`.

### Store

The encrypted file `store.enc`, which holds the secrets, scopes, clients, profiles and CAs.

### Temporary token

The stand-in for a real secret that an agent receives. It works only through credenza, within its scope, and only while its lease lasts.
