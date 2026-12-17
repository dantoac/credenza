# Deploy runbook

The reference deployment of credenza 3: `serve` on a Raspberry Pi 2
Model B in a home network, used by a laptop that runs agents with
`credenza run`. The host names, users and addresses below (from the
documentation ranges 192.0.2.0/24 and 198.51.100.0/24) are examples;
adapt them to your network. For what credenza does, see
[spec.md](spec.md); for the formats, [policy.md](policy.md).

For the user to run by hand. Every step lists exact commands and a check.
First installation: R1 to R7, R9, R11, then R8, R10 and R12, and R16 after
R12 (R12 deletes its test branches, which R16 forbids). R16 is the only
guard against a merge through GraphQL and against a token deleting or
rewriting branches; do not skip it. R11 runs again after every reboot.
R13 to R15 are maintenance; R17 and R18 are run when needed.

`/srv/credenza` is mode 0700, owned by `credenza`, so the admin account
reads anything in it only through `sudo`.

Hosts:

| Host | Role | Address |
|---|---|---|
| Mac | builds the binary, keeps off-host backups, admin SSH | reserved in R2 |
| Pi 2 Model B rev 1.1 | runs `credenza serve` as `credenza-host` | reserved in R2 |
| laptop | runs agents with `credenza run`; enrolled in R10 (it may be the Mac) | in the LAN (192.0.2.0/24) or the VPN range (198.51.100.0/24) |

Set these once per shell, on every host where a step uses them:

```sh
PI=<address reserved for the Pi in R2>
ADMIN=<admin user created in R1>
MAC_IP=<address reserved for the Mac in R2>
```

The laptop reaches credenza by a DNS name, here
`credenza-host.example.com`: the proxy's certificate carries DNS names
only, so a client enrolled with an IP address cannot use the proxy. Make
the name resolve to the Pi on every network the laptop uses (the router's
DNS, the VPN's DNS, or `/etc/hosts`).

Conventions of the `credenza` command:

- `-dir` defaults to `/srv/credenza`; every owner command accepts it.
- Flags go before positional arguments: `credenza secret add -replace
  -host api.github.com github-app`, not `credenza secret add github-app
  -replace`.
- Errors are one line starting `credenza: ` on stderr. Exit 0 ok, 1
  error, 2 usage.
- The owner commands (`secret`, `scope`, `client`, `profile`,
  `ca add-domain`) talk to the running `serve` over
  `/srv/credenza/run/admin.sock` and take effect at once, with no
  passphrase. Without `serve` they print
  `credenza: credenza is not running on /srv/credenza; start credenza serve`.
- `init`, `passwd`, `ca init` and `migrate` work on the store file and
  refuse to run while `serve` runs.
- A `serve` restart drops every token: agents started with `credenza run`
  lose access and are started again.

## R1 Flash the SD card (Mac)

In Raspberry Pi Imager choose device "Raspberry Pi 2 Model B" and OS
"Raspberry Pi OS Lite (32-bit)" (Debian trixie, armhf). In the
customisation set:

- hostname `credenza-host` (any name works; the rest of this runbook uses `credenza-host`);
- the admin user (`$ADMIN`);
- SSH with public-key authentication only, with the Mac's key.

The SD card stays the boot device: the Pi 2 rev 1.1 cannot boot from USB.

Check: `ssh $ADMIN@credenza-host.local true` from the Mac (or the Pi's
address from the DHCP leases) exits 0 without a password prompt.

## R2 Network (DHCP server, DNS and router)

Reserve fixed leases for:

- the Pi (its MAC: `ssh $ADMIN@credenza-host.local ip link`);
- the Mac (its address: `ipconfig getifaddr en0`, or the interface that
  `route -n get default` names; R3's firewall admits SSH only from it).
  If the Mac uses a private Wi-Fi address that changes, the reservation
  stops matching and R3 locks it out: keep one address for this network.

Add a DNS name for the Pi's reserved address, `credenza-host.example.com`
in this runbook, on the LAN's DNS and on the VPN's DNS if the laptop
reaches the Pi through a VPN.

Firewall rules, which take effect only if the Pi is moved to its own
interface or VLAN, because a router cannot filter traffic between hosts on
the same subnet:

- allow TCP 8888 and 8443 to the Pi from the LAN and the VPN range;
- allow TCP 22 to the Pi from the Mac;
- block everything else to the Pi.

Until then, the Pi's own firewall (R3), the clients' proxy secrets and
keys, and the tokens are the gates.

Check: after a reboot of each host, `ip -4 addr` on it shows the reserved
address; `ping -c 1 credenza-host.example.com` from the laptop answers
from the Pi's address.

## R3 Base system (Pi, as admin)

```sh
ssh $ADMIN@$PI
sudo apt update && sudo apt full-upgrade -y && sudo apt install -y tmux nftables
printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' | sudo tee /etc/ssh/sshd_config.d/10-credenza.conf
sudo sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication) '
sudo install -d -m 0755 /etc/rpi/swap.conf.d
printf '[Main]\nMechanism=none\n' | sudo tee /etc/rpi/swap.conf.d/90-disable-swap.conf
sudo reboot
```

Check:

- Both `sshd -T` lines end in `no`. Both options default to yes, and the
  first value sshd reads wins, hence a file early in `sshd_config.d`.
- After the reboot, `ssh -o PubkeyAuthentication=no $ADMIN@$PI` from the
  Mac is refused.
- After the reboot, `swapon --show` prints nothing and `ls /var/swap`
  reports no such file.

Why swap is off: the image swaps through `rpi-swap` (no `dphys-swapfile`).
Its default mechanism `auto` means `zram+file`, which writes idle zram
pages to `/var/swap` on the SD card, so secrets in credenza's memory
could reach the card. `Mechanism=none` is the documented way to turn it
off; it removes `/var/swap` and needs a reboot. Do not purge `rpi-swap`:
`systemd-zram-generator` would then turn zram0 back on. Run
`swapon --show` again after every `apt full-upgrade`.

### R3 firewall (Mac, after the reboot above)

A host can open connections to the Pi faster than `credenza` can refuse
them, and the Pi has no swap: an out-of-memory kill leaves credenza
locked until someone types the passphrase again. The firewall drops
everything except SSH from the Mac, the proxy and API ports from one rule
per network range (the LAN and the VPN range, never one rule per
client), loopback, replies to the Pi's own connections, DHCP replies and
IPv6 neighbour discovery. In a shell on the Mac with `MAC_IP` set:

```sh
ssh $ADMIN@$PI "cat > nftables.conf" <<EOF
#!/usr/sbin/nft -f
flush ruleset

table inet filter {
	chain input {
		type filter hook input priority 0; policy drop;
		iif lo accept
		ct state invalid drop
		ct state established,related accept
		icmpv6 type { nd-neighbor-solicit, nd-router-advert, nd-neighbor-advert } accept
		udp sport 67 udp dport 68 accept
		ip saddr $MAC_IP tcp dport 22 accept
		ip saddr { 192.0.2.0/24, 198.51.100.0/24 } tcp dport { 8888, 8443 } accept
	}
}
EOF
ssh -t $ADMIN@$PI 'cat nftables.conf && sudo nft -c -f nftables.conf && sudo systemctl disable nftables.service && sudo install -o root -g root -m 0644 nftables.conf /etc/nftables.conf && rm nftables.conf && sudo nft -f /etc/nftables.conf'
ssh -o ControlMaster=no -o ControlPath=none $ADMIN@$PI true && ssh -t $ADMIN@$PI 'sudo systemctl enable nftables.service && sudo reboot'
```

- `cat` must show the Mac's address in place of `$MAC_IP`; the unquoted
  `EOF` makes the Mac's shell substitute it.
- `nft -c` checks the file without applying it. `systemctl disable` makes
  sure no boot loads the new file before it is tested. `nft -f` then
  loads it for the running system only; the session in progress survives
  as an established connection.
- The third `ssh` opens a new TCP connection: `ControlMaster=no` and
  `ControlPath=none` stop it from reusing a multiplexed one from
  `~/.ssh/config`, which would pass even with a wrong `MAC_IP`. If it
  fails, the rules lock the Mac out: power-cycle the Pi (the rules are not
  loaded at boot yet), fix `MAC_IP` and run the block again. Only after it
  succeeds does `systemctl enable` make the rules load at every boot.
- `8888` and `8443` must match R11's `-proxy-listen` and `-api-listen`.
  Adding a client never changes this file; adding a network does.

Check, after the reboot:

- From the Mac: `ssh -t $ADMIN@$PI sudo nft list ruleset` shows the table
  with `policy drop`.
- From a host in the LAN other than the Mac, port 22 is closed:
  `nc -z -w 5 $PI 22 && echo open || echo closed` prints `closed`. Once
  R11 runs, the same line with `8888` and with `8443` prints `open`.

## R4 Service user (Pi, as admin)

```sh
sudo adduser --disabled-password --comment "credenza" credenza
echo 'set-option -g remain-on-exit on' | sudo -u credenza tee /home/credenza/.tmux.conf
echo "$USER ALL=(credenza) NOPASSWD: /usr/local/bin/credenza" > credenza-owner.sudoers
sudo visudo -cf credenza-owner.sudoers && sudo install -o root -g root -m 0440 credenza-owner.sudoers /etc/sudoers.d/20-credenza-owner && rm credenza-owner.sudoers
```

- Not `--disabled-login` or `--system`: both set the shell to
  `/usr/sbin/nologin`, and `sudo -iu credenza` runs the login shell.
- `remain-on-exit` keeps credenza's tmux pane open after `serve` exits, so
  its last error line stays readable. tmux reads the file only when its
  server starts.
- The sudoers line lets the admin account run `/usr/local/bin/credenza`
  as `credenza` without a password, so an owner command can take its
  input from the Mac over SSH
  (`ssh $ADMIN@$PI 'sudo -n -u credenza /usr/local/bin/credenza scope set laptop-dev' < laptop-dev.json`).
  It is not a narrow rule: `credenza run -- <command>` executes any
  command, and the owner verbs include `client approve`, so the line
  equals running anything as `credenza`, every owner action included.
  Where the admin account's `sudo` already asks for no password it adds
  nothing; where it asks for one, this line removes that prompt for all
  owner actions. Leave it out if you want the prompt, and run the owner
  commands in an interactive `sudo -iu credenza` session instead.
- The file is checked with `visudo -cf` before it is installed: a broken
  file in `/etc/sudoers.d` can lock `sudo` out.

Check: `getent passwd credenza` ends in `/bin/bash`;
`sudo -u credenza cat /home/credenza/.tmux.conf` shows the line;
`sudo visudo -c` prints `parsed OK` for every file.

## R5 USB stick (Pi, as admin; destroys the stick's contents)

```sh
lsblk -f                                   # identify the stick, for example sda1
sudo mkfs.ext4 -L credenzadata /dev/sda1     # replace sda1 with what lsblk showed
sudo install -d -o root -g root -m 0755 /srv/credenza
echo 'LABEL=credenzadata /srv/credenza ext4 defaults,noatime,nosuid,nodev,noexec,nofail,x-systemd.device-timeout=10s 0 2' | sudo tee -a /etc/fstab
sudo systemctl daemon-reload
sudo mount /srv/credenza && mountpoint /srv/credenza
sudo chown credenza:credenza /srv/credenza && sudo chmod 0700 /srv/credenza
```

Check:

- `mountpoint /srv/credenza` prints `/srv/credenza is a mountpoint`.
- `findmnt -no OPTIONS /srv/credenza` lists `nosuid`, `nodev` and `noexec`:
  the stick holds data only (no setuid, no device nodes, no executables).
- `ls -ld /srv/credenza` shows `drwx------ credenza credenza`.

`nofail` lets the Pi boot without the stick. The SD-card directory under
the mount point stays root-owned, so without the stick `credenza` cannot
write there, and both `credenza init` and `credenza serve` stop before
creating anything.

## R6 Binary (Mac, then Pi)

On the Mac:

```sh
cd ~/code/credenza && sh scripts/build.sh && grep ' credenza-linux-armv7$' dist/SHA256SUMS
scp dist/credenza-linux-armv7 $ADMIN@$PI:credenza-linux-armv7
```

On the Pi, as admin, with the line `grep` printed above pasted into `SUM`:

```sh
SUM='<64 hex digits>  credenza-linux-armv7'      # paste the whole line
printf '%s\n' "$SUM" | sha256sum -c && sudo install -o root -g root -m 0755 credenza-linux-armv7 /usr/local/bin/credenza && rm credenza-linux-armv7 && credenza version
```

`build.sh` refuses a Go older than go1.27.3 (crypto/x509 security fixes)
and writes six binaries plus `dist/SHA256SUMS`. The laptop gets its own
binary the same way (`dist/credenza-darwin-arm64` for an Apple silicon
Mac), installed anywhere on its `PATH`.

The binary waits in the admin's home, not in the world-writable `/tmp`,
and `install` runs only when `sha256sum -c` prints
`credenza-linux-armv7: OK`; on `FAILED` nothing is installed: copy it again.

Check: `sha256sum -c` prints `credenza-linux-armv7: OK`; `credenza version`
prints the build version (`git describe --tags --always --dirty` at build
time: the tag, or the commit hash when there is no tag; `-dirty` means
uncommitted changes).

## R7 Store and CA (Pi)

```sh
sudo -iu credenza
credenza init
credenza ca init -domains github.com
exit
```

- `init` asks `new passphrase: ` and `repeat passphrase: ` (at least 12
  bytes), creates the store with the server's identity key and prints
  `credenza: store created at /srv/credenza/store.enc`. Without the stick
  it stops with `credenza: state directory /srv/credenza not found (is its
  filesystem mounted?)` or a permission error.
- `ca init` asks the passphrase and needs exactly one of `-domains` or
  `-unconstrained`. Every host a secret is bound to must fall inside the
  domains; more can be added later, live, with `credenza ca add-domain`
  (R8, R18). `-name <cn>` sets the certificate's common name, `credenza
  CA` by default (1 to 64 characters, no control characters, no leading
  or trailing space). It prints
  `credenza: CA created; clients fetch it from credenza serve`.
  With `credenza run` there is nothing to install: `run` fetches the CA
  from the API.

Keep the passphrase somewhere other than the Pi and the Mac's backups:
without it neither the store nor any backup opens.

Check: `ls -l /srv/credenza` (with `sudo`) shows `store.enc`, mode
`-rw-------`, owner `credenza`.

## R8 Secrets and scopes (Pi, with serve running)

Secrets and scopes live in the store and change while `serve` runs (R11).
On the Pi:

```sh
sudo -iu credenza
credenza secret add -host api.github.com,github.com github-app     # fine-grained PAT for example/app: Contents RW, Pull requests RW, no Workflows
credenza secret list
exit
```

- `secret add` asks `secret value: ` without echo. It refuses an empty
  value, a control character and leading or trailing spaces. `-header`
  is `Authorization` (default), `X-Api-Key` or `X-Auth-Key`;
  `-deny-path` lists paths the secret is never sent to (each covers the
  path itself, its trailing-slash form and its subtree, without regard to
  case). It prints `credenza: secret github-app saved`.
- A host outside the CA fails with
  `credenza: host <host> is not covered by the CA; run: credenza ca add-domain <host>`;
  run that command (it reissues the CA live, with the same key) and add
  the secret again.
- `secret add -replace` replaces the whole secret (value, hosts, header,
  deny paths) and revokes its leases: give everything again.
- `secret list` prints `NAME TYPE PROFILE HOSTS HEADER META`, never a
  value.

Then a scope for the laptop. Write it on the Mac as `laptop-dev.json`
(format and an annotated example in [policy.md](policy.md)), for example
for `example/app`:

```json
{
  "grants": [
    {
      "env": "GH_TOKEN",
      "secret": "github-app",
      "ttl": "30m",
      "allow": [
        {"host": "api.github.com", "methods": ["GET"], "paths": ["/repos/example/app/", "/repos/example/app"]},
        {"host": "api.github.com", "methods": ["POST"], "paths": ["/graphql"]},
        {"host": "github.com", "methods": ["GET", "POST"],
         "paths": ["/example/app.git/info/refs", "/example/app.git/git-upload-pack", "/example/app.git/git-receive-pack",
                   "/example/app/info/refs", "/example/app/git-upload-pack", "/example/app/git-receive-pack"]}
      ],
      "local_login": ["~/.config/gh/hosts.yml"]
    }
  ]
}
```

and load it from the Mac (R4's sudoers line):

```sh
ssh $ADMIN@$PI 'sudo -n -u credenza /usr/local/bin/credenza scope set laptop-dev' < laptop-dev.json
ssh $ADMIN@$PI 'sudo -n -u credenza /usr/local/bin/credenza scope show laptop-dev'
```

- `scope set` prints `credenza: scope laptop-dev saved`, or one line
  naming the field to fix. It refuses a rule host that is not a host of
  the secret, and a rule path inside one of the secret's deny paths.
- Loading other content for a scope with live leases is refused (409,
  `leased`). Revoke its leases first, then load it again; agents started
  from it are started again:

  ```sh
  ssh $ADMIN@$PI 'sudo -n -u credenza /usr/local/bin/credenza lease revoke -scope laptop-dev'
  ssh $ADMIN@$PI 'sudo -n -u credenza /usr/local/bin/credenza scope set laptop-dev' < laptop-dev.json
  ```

  `lease revoke -scope` first marks the scope retired (a `scope` audit
  line, reason `retire`), so no client mints it again, even one still
  allowed to and even during the command; then it revokes every live
  lease of it. It prints a `LEASE CLIENT` line per lease revoked and
  `credenza: scope laptop-dev retired: <n> lease(s) revoked`; with none
  left it prints `0 lease(s) revoked` and exits 0, so it is safe to
  repeat. A scope that does not exist prints no `retired` and is not
  marked. The `scope set` above clears the mark: the scope takes new
  leases again (the same content is enough to clear it). On a scope under
  a client's scope prefix the mark lasts only until that client's next
  snapshot that includes the scope, which also puts the scope back in
  that client's mint list. To retire it for good, ask that client to drop
  it from its desired set. To stop only another client, remove the scope
  from that client's mint list (`credenza client set -mint`). One lease,
  of any client, by its id
  (as `credenza lease list` or `GET /v1/leases` lists it):
  `credenza lease revoke ls_...`, which prints
  `credenza: lease <id> of <client> on <scope> revoked`, or
  `credenza: not found: no live lease "<id>"` (exit 1) when it is unknown
  or already ended. Each lease revoked writes its own `revoke` line in
  the audit log, actor `owner`, reason `by-scope client=<client>` or
  `by-id client=<client>`.
- Every live lease of every client, without tokens:

  ```sh
  ssh $ADMIN@$PI 'sudo -n -u credenza /usr/local/bin/credenza lease list'
  ssh $ADMIN@$PI 'sudo -n -u credenza /usr/local/bin/credenza lease list -json'
  ```

  The table has `LEASE CLIENT SCOPE OPERATION CREATED EXPIRES`, times in
  UTC, `-` for a lease minted without an `operation_id`; `-json` prints
  a JSON array of `{"lease", "client", "scope", "operation_id",
  "created_at", "expires"}`.
- Why these paths: REST gets `GET` only; `gh pr create` and `gh pr close`
  are `POST /graphql`; git smart HTTP needs `info/refs`,
  `git-upload-pack` and `git-receive-pack`, with and without `.git`. No
  `PUT`, `PATCH` or `DELETE`: `PUT .../pulls/{n}/merge` merges and
  `DELETE /repos/{owner}/{repo}` deletes the repository. GraphQL can
  merge anyway: R16.

Check: `credenza secret list` shows `github-app` with its two hosts;
`scope show laptop-dev` prints the scope; the audit log has a `secret`
line (`add`) and a `scope` line, both with `"actor":"owner"`.

## R9 Audit log append-only (Pi, as admin)

```sh
sudo -u credenza sh -c 'umask 077 && touch /srv/credenza/audit.log'
sudo ls -l /srv/credenza/audit.log
sudo chattr +a /srv/credenza/audit.log && sudo lsattr /srv/credenza/audit.log
```

Check: `ls -l` shows `-rw-------` and owner `credenza`; `lsattr` shows `a`.

- Mode 0600 is required: `serve` refuses an audit log with any group or
  other permission bit
  (`credenza: audit log /srv/credenza/audit.log has mode 0644, want no group or other access`).
- Set `a` before the first `serve`: the flag does not affect descriptors
  already open.
- With `a` set, nobody (root included) can truncate, rename or delete the
  file until root clears the flag, so it only grows; R15 is the only way to
  reclaim the space.
- `serve` reads the flag at start and, when it is missing, prints
  `credenza: warning: audit log /srv/credenza/audit.log is not append-only; run sudo chattr +a on it (runbook R9)`
  before its serving line. It still starts; stop it and run this step.

## R10 Enroll a client (laptop, then Pi)

On the laptop, with the binary of R6 installed:

```sh
credenza enroll https://credenza-host.example.com:8443
```

It prints, then waits:

```
client key: AAAA-BBBB-CCCC-DDDD
server key: EEEE-FFFF-GGGG-HHHH
on the credenza host run: credenza client approve <name> AAAA-BBBB-CCCC-DDDD
waiting up to 14m30s for the approval; compare the server key with the one approve shows
```

On the Pi, while it waits:

```sh
sudo -iu credenza
credenza client pending
credenza client approve -perm mint,proxy -mint laptop-dev -default-scope laptop-dev -direct laptop AAAA-BBBB-CCCC-DDDD
exit
```

- `client pending` lists `FINGERPRINT ADDR SINCE` for each waiting key.
- `client approve` prints `server key: ...` and `client key: ...` and
  asks `type yes to approve: `. Approve only when its server key is the
  one `enroll` printed on the laptop and the client key is the one you
  approve; anything but `yes` changes nothing.
- `-mint` needs the scope to exist (R8). `-direct` lets the laptop's
  agents reach hosts no token covers (updates, documentation) through
  credenza without interception; leave it out to refuse them. `-from
  192.0.2.0/24,198.51.100.0/24` would limit the laptop to those networks;
  a laptop usually has none.
- On the laptop `enroll` ends with
  `credenza: enrolled as laptop; configuration saved to <path>`: the
  client key, the server's pinned key, the proxy secret and the proxy
  port, in `client.json` (mode 0600, directory 0700) under the user's
  configuration directory (`~/Library/Application Support/credenza/` on
  macOS, `~/.config/credenza/` on Linux), or `$CREDENZA_CONFIG`.
- The URL's host is also the proxy's host for `credenza run`. It must be
  a DNS name listed in `serve -proxy-name` (R11); with an IP address
  `run` refuses: `the proxy needs a DNS name; enroll with a name, not <ip>`.
- To change a client later: `credenza client set` with only the flags to
  change. To take it away: `credenza client rm laptop` (its leases are
  revoked and its connections closed at once). A new laptop key:
  `enroll -force` on the laptop, then `credenza client rekey laptop
  <fingerprint>`.

Check: `credenza client list` on the Pi prints a `laptop` line with
`PERMS` `mint,proxy` and `MINT` `laptop-dev`.

## R11 Start after every reboot (Pi)

The `mountpoint` line applies only when the store is on a USB stick. With
the store on the SD card, skip it: it would always abort.

```sh
ssh $ADMIN@$PI
mountpoint -q /srv/credenza || { echo 'USB stick not mounted: do not start'; exit 1; }
df -h /srv/credenza && sudo du -h /srv/credenza/audit.log
sudo lsattr /srv/credenza/audit.log
sudo -iu credenza
tmux new-session -A -s credenza '/usr/local/bin/credenza serve -dir /srv/credenza -proxy-listen :8888 -api-listen :8443 -proxy-name credenza-host.example.com -unlock-hint "ssh to the credenza host, then: sudo -iu credenza tmux attach -t credenza"'
```

1. `df -h` must show at least 20% of the stick free; otherwise run R15
   first. A full stick makes every `allow` audit write fail, so the proxy
   answers 503 (`credenza: audit log unavailable`) to every request it would
   otherwise allow (fail closed). While it runs, `serve` checks once a
   minute and prints
   `credenza: warning: <n>% free on the filesystem of /srv/credenza/audit.log, below 20%; rotate the audit log (runbook R15)`
   when the space drops below 20%, then once an hour while it stays low.
2. `lsattr` must show `a`; otherwise run R9 first.
3. `-proxy-name` is the DNS name clients use (R10), repeatable; the
   default is `localhost`, which only a client on the Pi itself can use.
   With more than one, add `-self-proxy-name <name>`, one of them: it is
   the name `GET /v1/self` and the CA metadata publish to clients.
   Without it `serve` refuses to start.
   Use a full host name: the proxy CA is limited to these names and every
   client trusts it, so a top-level name such as `com` would let it sign
   any host under it. Changing the names makes a new proxy CA, which
   clients fetch by themselves at their next `run`.
4. `-unlock-hint` is the line a client prints when it finds credenza
   locked or stopped; without it clients print `credenza serve`.
   `-max-self` (default `12h`) is the lifetime of a `credenza run` lease;
   `-max-session` (default `24h`) bounds renewed leases for other
   presenters; both from `1m` to `720h`. `-backup-keep` (default `30`)
   is the number of automatic backups kept (R13).
5. Type the passphrase at `passphrase: ` (three attempts).
6. Wait for one line starting `credenza: serving proxy on`, with no
   `credenza: warning:` line before it, for example
   `credenza: serving proxy on [::]:8888, api on [::]:8443 (key EEEE-FFFF-GGGG-HHHH), admin on /srv/credenza/run/admin.sock`.
   The key is the server fingerprint `enroll` shows (R10).
7. Detach with `Ctrl-b d`. `-A` reattaches when the session already
   exists.

Until the passphrase is typed nothing listens: a client's `run` fails
with `credenza at https://credenza-host.example.com:8443 does not answer;
it may be locked or stopped. On the credenza host: <unlock hint>`.

The later lines of `serve` (unaudited denial counts, free-space warnings,
renewal and upstream errors) go to the same pane, without timestamps;
read them with tmux scrollback (`Ctrl-b [`). The count line reads
`credenza: proxy: <n> unaudited denials (client <a>, not-connect <b>, conn-limit <c>, rate-limited <d>, tls-handshake <e>) since <time>`,
at most once a minute:

- `client`: a `CONNECT` without a valid `Proxy-Authorization`, answered
  407. Each `git` operation makes one (git sends its credentials only
  after a 407). Inside an open tunnel `client` has another meaning and is
  written to the audit log ([policy.md](policy.md), "Two meanings of
  `client`");
- `not-connect`: a request other than `CONNECT`;
- `conn-limit`: a connection over the global limit (256) or over the
  limit of connections not yet authenticated (64, 8 per address), closed
  at accept;
- `rate-limited`: a client's denials over one a second on average
  (bursts of 200), answered as usual but not written, so a looping
  client adds at most about 60 MB a day. The first of an episode is
  written with reason `rate-limited`;
- `tls-handshake`: a failed TLS handshake with the proxy listener, such
  as a client that does not trust the proxy CA or uses a name not in
  `-proxy-name`.

A clear-text request to the proxy port gets Go's plain-HTTP 400 and is
not counted.

If `serve` exits, the pane stays open, marked dead, with the error line
visible (`remain-on-exit`, R4). Common lines:

| Line | Cause |
|---|---|
| `credenza: store not found at /srv/credenza/store.enc (is its filesystem mounted?)` | stick missing; nothing was created |
| `credenza: wrong passphrase or corrupted store` | three wrong passphrases |
| `credenza: store is from credenza 2; run credenza migrate` | R14, "Migrate from credenza 2" |
| `credenza: no CA in store; run credenza ca init` | R7 not done |
| `credenza: audit log ...` | `audit.log` mode or type wrong (R9) |
| `credenza: another credenza serve is running on /srv/credenza/run/admin.sock` | a `serve` already runs |
| `credenza: invalid -proxy-name (want a lowercase DNS name such as localhost, not an IP address); usage: ...` | `-proxy-name` holds an address or uppercase letters |
| `credenza: several -proxy-name values: choose the one GET /v1/self publishes with -self-proxy-name; usage: ...` | more than one `-proxy-name` and no `-self-proxy-name` |
| `credenza: -self-proxy-name must be one of the -proxy-name values; usage: ...` | `-self-proxy-name` names a name not given with `-proxy-name` |

Fix the cause, then press `Ctrl-b :` and type `respawn-pane` to start
`serve` again with the same command.

Stopping: the first `Ctrl-c` in the pane stops cleanly: the listeners
close, API requests in progress get up to 10 seconds, renewals of
refresh tokens in flight finish so a rotated token reaches the store, and
the audit log closes; exit 0. It can take about 40 seconds in the worst
case. A second `Ctrl-c` kills the process at once; the next `serve`
removes the stale socket. A restart drops every token: agents started
with `credenza run` get `token` denials and are started again.

If you run `serve` under a service manager instead of tmux (the
passphrase must still be typed on a terminal at start), its stop timeout
must allow the 40 seconds above (for systemd, `TimeoutStopSec=60s` or more),
or a renewal can be cut after it spent the refresh token and before its
rotation was saved.

Check after logging out and back in:
`sudo -iu credenza tmux has-session -t credenza && echo running`. logind keeps
user processes after logout by default; if the session still dies,
`sudo loginctl enable-linger credenza`.

## R12 Smoke test (laptop)

Run it before R16's rulesets: with them in place, the two branch
deletions below are refused and the branches stay until removed as R16
describes.

**Prerequisite: git takes its GitHub credential from gh.** `credenza
run` exports the token as `GH_TOKEN` and sets only proxy and CA
variables for git; git does not read `GH_TOKEN`. Once on the laptop:

```sh
git config --global --add credential.https://github.com.helper ''
git config --global --add credential.https://github.com.helper '!gh auth git-credential'
git config --global --get-all credential.https://github.com.helper
```

The last line must print an empty line, then `!gh auth git-credential`,
and nothing else. The empty value drops every helper configured before
it for `github.com`, such as the keychain helper that Apple's git sets in
its own configuration, so a stored GitHub password or token never goes
into the proxy; then gh answers. Under `credenza run`, gh gives git the
credenza token from `GH_TOKEN` (user `x-access-token`), which credenza
swaps for the real secret. `gh auth setup-git` writes equivalent lines,
with gh's full path. Outside `credenza run` gh gives its own login, if
it has one; under `credenza run` with a scope that has no `GH_TOKEN` it
would too, and credenza refuses it (`token`) without forwarding it.

Without the prerequisite, git gets the proxy's `401` (`no-token`), then
asks its other helpers (on macOS the keychain helper, which can send the
user's own stored GitHub credential to credenza, refused as `token`) or
the terminal: `Username for 'https://github.com':`, or with prompts off
`fatal: could not read Username for 'https://github.com': terminal
prompts disabled`. The audit log then shows only the `no-token` deny.

On the laptop, enrolled in R10:

```sh
credenza run -- gh api repos/example/app --jq .full_name
credenza run -- git ls-remote https://github.com/example/app.git HEAD
credenza run -- gh api -X DELETE repos/example/app/git/refs/heads/r12-check; echo "exit $?"
credenza run -- sh -c 'echo "$HTTPS_PROXY" | sed "s/:[^:@]*@/:<redacted>@/"'
```

Check:

- `gh api` prints `example/app`; `git ls-remote` prints one hash and
  `HEAD`. `run` fetched both CAs, checked the proxy's certificate for
  `credenza-host.example.com`, asked a lease of `laptop-dev`, and revoked
  it when the command ended.
- The `DELETE` fails with HTTP 403 and a non-zero exit: no rule allows
  it.
- The last line prints
  `https://laptop:<redacted>@credenza-host.example.com:8888`.
- On the Pi, `sudo tail -n 40 /srv/credenza/audit.log` shows, for each
  `run`, a `mint` line, `proxy` lines with `"client":"laptop"` and
  `"secret":"github-app"`, and a `revoke` line; the `DELETE` as a `deny`
  with reason `scope`. Secret names only, never values.

Then the deliverable path, a draft PR, in a scratch clone:

```sh
W=$(mktemp -d) && B=smoke-$(date +%Y%m%d%H%M%S)
credenza run -- git clone https://github.com/example/app.git $W/app && cd $W/app
git switch -c $B && git commit --allow-empty -m 'chore: credenza smoke test'
credenza run -- git push -u origin $B
credenza run -- gh pr create --draft --head $B --title 'credenza smoke test' --body 'credenza smoke test; close without merging'
credenza run -- gh pr close $B && credenza run -- git push origin --delete $B
git switch -c $B-wf && mkdir -p .github/workflows
printf 'name: smoke\non: workflow_dispatch\njobs: {}\n' > .github/workflows/credenza-smoke.yml
git add .github/workflows/credenza-smoke.yml && git commit -m 'ci: credenza workflow push check'
credenza run -- git push origin $B-wf; echo "exit $?"
cd - && rm -rf $W
```

- The clone, the push, `gh pr create --draft` (prints the PR URL), `gh pr
  close` and the branch delete all succeed. The branch is deleted with
  git, not with `gh pr close --delete-branch`, whose REST `DELETE` the
  scope denies.
- The push of `$B-wf` must fail with a non-zero exit and a message like
  ``refusing to allow a Personal Access Token to create or update workflow `.github/workflows/credenza-smoke.yml` ...``.
  This wording comes from community sources only; the GitHub docs tie
  editing workflow files to the separate Workflows permission but do not
  describe `git push`. If the push succeeds, the PAT can change CI:
  delete the branch at once, regenerate the PAT without the Workflows
  permission and load it with `credenza secret add -replace -host
  api.github.com,github.com github-app` on the Pi.
- `no-token` deny lines before git requests are normal: git first asks
  without credentials and gets 401. Each git operation also adds one to
  the `client` count of the pane (its first `CONNECT` has no proxy
  credentials and gets 407).

Removal check: start a long command, `credenza run -- sh -c 'sleep 60; gh
api repos/example/app --jq .full_name'`, and meanwhile on the Pi run
`credenza client set -perm mint -direct=false laptop` (as `credenza`;
`-direct` needs `proxy`). The `gh api` fails: the laptop lost `proxy`,
so its `CONNECT` is refused with 407. Give it back with `credenza client
set -perm mint,proxy -direct laptop`; the audit log shows two `client`
lines with `"actor":"owner"`, and the laptop keeps its proxy secret.

The `gh`, `git` and Claude Code clients trust the CAs through the
variables `run` sets ([spec.md](spec.md), "Client: `credenza run`"). If a
client rejects the name-constrained CA, run `credenza ca init -force
-unconstrained` with `serve` stopped and start it again. An
unconstrained CA lets a stolen CA key impersonate any site to every
client, so prefer fixing the client.

## R13 Backup of the encrypted store

`serve` copies the store after every change to
`/srv/credenza/backup/store-<UTC time>.enc` (mode 0600) and keeps the
newest 30 (`-backup-keep`). A rotation of a renewable secret's refresh
token is saved without a copy. Those copies are on the same stick: keep
another one off the host.

On the Mac, after a change of secrets, scopes, clients, profiles or the
CA, and at least once a week:

```sh
ssh -t $ADMIN@$PI 'sudo install -o '"$ADMIN"' -m 0600 /srv/credenza/store.enc ~/store.enc && sha256sum store.enc'
mkdir -p ~/backups/credenza && cd ~/backups/credenza && TS=$(date +%Y%m%d-%H%M%S)
scp $ADMIN@$PI:store.enc store-$TS.enc && ssh $ADMIN@$PI 'rm store.enc'
shasum -a 256 store-$TS.enc
```

Check: the two hashes match. The copy is `store.enc` itself, which holds
the newest refresh tokens; `install` reads the file `serve` replaces
atomically, so it gets one whole version. The store is encrypted with the
passphrase; without the passphrase the backup is useless, so keep the
passphrase somewhere else.

Copy `store.enc` only, never `store.enc.counter` next to it: that file
holds the restore counter, which tells a store put back by hand from the
live one. A copy of the whole `/srv/credenza` directory, or a filesystem
snapshot, brings an old counter back with the old store and defeats it.

To restore, see R17: always with `credenza restore`, never by copying a
file over `store.enc`. Either way every writer client needs `credenza
client rekey` afterwards (R14, "Upgrade to data version 4", step 4);
`credenza restore` also keeps the store it replaces and audits the
restore.

## R14 Upgrade the binary

1. On the Mac, build and copy as in R6, up to and including the `scp`.
2. On the Pi, as admin, attach with `sudo -iu credenza tmux attach -t credenza`,
   press `Ctrl-c` once and wait for the pane to be marked dead (up to
   about 40 seconds), then detach with `Ctrl-b d`.
3. Still as admin, with the new `SHA256SUMS` line in `SUM` as in R6:
   `printf '%s\n' "$SUM" | sha256sum -c && sudo install -o root -g root -m 0755 credenza-linux-armv7 /usr/local/bin/credenza && rm credenza-linux-armv7 && credenza version`.
4. Attach again with `sudo -iu credenza tmux attach -t credenza`, press
   `Ctrl-b :`, type `respawn-pane`, type the passphrase as in R11, and
   detach with `Ctrl-b d`. Only when the `serve` flags stay the same:
   `respawn-pane` reruns the pane's old command. To change a flag, kill
   the session instead (`sudo -iu credenza tmux kill-session -t
   credenza`) and start it as in R11 with the new command.

Check: `credenza version` prints the new version; the pane shows
`credenza: serving proxy on ...`. A restart invalidates every token:
upgrade when no agent runs, or start them again after.

### Upgrade to data version 4

A credenza with data version 4 migrates a version 3 store when it opens
it and saves it as version 4 at the next change. There is no way back:
a credenza that reads only version 3 refuses the new store.

1. Before the upgrade, make an off-host backup (R13). A version 3 store
   whose clients have overlapping scope or host prefixes is refused
   before anything is written; fix the prefixes with the old binary
   first.
2. Upgrade as in steps 1 to 4 above.
3. List the writer clients, the ones with `scopes` and `hosts` in
   `PERMS`: `sudo -iu credenza credenza client list`. The migration marks
   each of them for reauthorization. Until then a writer can read
   snapshots, mint and renew, but every `PUT /v1/snapshot` and host
   rekey it sends is refused with 403 and the audit reason `fenced`.
4. For each writer, once: enroll it again, with a new key, from the
   machine it runs on (`credenza enroll -force <url>` as in R10, or the
   same call of the client library), then on the Pi run `credenza client rekey <name>
   <fingerprint>` with the fingerprint it printed, comparing the keys as
   for `client approve`. The rekey replaces the key and raises the
   writer epoch.
5. The writer reads a new snapshot before its next write: plans made
   before the rekey carry the old epoch and stay fenced.

Check: the audit log has one `client` line per writer with reason
`break-glass epoch=<n>`, and the writer's next snapshot write succeeds.
Clients without `scopes` and `hosts` need nothing. The first start of the
new binary also writes a `restore` line with reason `counter-missing
writers=<n>` and prints a warning: a version 3 store has no restore
counter file yet (R13). `serve` creates it; the writers it names are the
ones the migration already marked, so no extra rekey is needed.
Restoring any copy with `credenza restore` (R17), whether one of
`serve`'s own `backup/store-*.enc` or an off-host copy of `store.enc`
(R13), marks the writers the same way and needs the same rekeys, so no
plan from before the restore keeps its authority. A copy put back by
hand is caught by the restore counter and needs them too.

### Migrate from credenza 2

The only way from a credenza 2 store to credenza 3 is `credenza
migrate`, offline. Tokens of the running credenza 2 are lost.

1. Stop the credenza 2 `serve` (step 2 above) and install the credenza 3
   binary (steps 1 and 3).
2. On the Pi:

   ```sh
   sudo -iu credenza
   credenza migrate
   ```

   It asks `passphrase: ` (the store's) and prints one line per scope,
   `scope <name>: <n> grant(s)`, then `server fingerprint:
   EEEE-FFFF-GGGG-HHHH` and `credenza: migrated to credenza 3; the
   credenza 2 files are kept as /srv/credenza/store.enc.v2 and
   /srv/credenza/policy.json.v2`.
3. What it did: each project of the credenza 2 policy is now a scope of
   the same name; each secret is bound to the hosts of the rules that use
   it, in `Authorization`; a secret no rule used has no host, and its
   `unused:` line gives the command that binds it (the value is asked
   again). Grants without `token_prefix` now mint `crz_` tokens; its
   `note:` line counts them. The store gets a server identity key; the CA
   is kept. There are no clients yet.
4. Remove the two forced-command lines of credenza 2 (the session key and
   the policy key) from `/home/credenza/.ssh/authorized_keys`: nothing
   uses them now.
5. Replace the firewall with R3's (ports 8888 and 8443, one rule per
   range), start `serve` as in R11 (the credenza 2 client list flag is
   gone), and enroll each client (R10) with its scopes in `-mint`.
6. Once everything works and an off-host backup of the new store exists
   (R13), delete `store.enc.v2` and `policy.json.v2`.

A crash during `migrate` leaves a complete store at every instant; run
`credenza migrate` again.

## R15 Audit log space and rotation (Pi, as admin, in one SSH session)

When `df -h /srv/credenza` shows less than 20% free or `serve` prints the
free-space warning (R11), and at least once a month. Rotation stops
credenza: agents lose access until it runs again.

```sh
df -h /srv/credenza && sudo du -h /srv/credenza/audit.log
sudo -iu credenza tmux send-keys -t credenza C-c        # stop serve; the pane stays dead
sudo -iu credenza tmux list-panes -t credenza -F '#{pane_dead}'
TS=$(date +%Y%m%d-%H%M%S)
sudo chattr -a /srv/credenza/audit.log
sudo mv /srv/credenza/audit.log /srv/credenza/audit-$TS.log
sudo install -o "$USER" -m 0600 /srv/credenza/audit-$TS.log ~/audit-$TS.log
sudo sha256sum /srv/credenza/audit-$TS.log ~/audit-$TS.log
echo $TS
```

`list-panes` must print `1` (the pane is dead) before `chattr -a`; if it
prints `0`, wait a few seconds (a stop can take about 40) and run it
again. Never clear `a` while `serve` runs: the log would stop being
append-only for an open descriptor.

On the Mac, with `TS` set to the value printed above:

```sh
scp $ADMIN@$PI:audit-$TS.log ~/backups/credenza/ && shasum -a 256 ~/backups/credenza/audit-$TS.log
```

When the three hashes match:

```sh
ssh -t $ADMIN@$PI "rm ~/audit-$TS.log && sudo rm /srv/credenza/audit-$TS.log"
```

Then run R9 again (new empty log, mode 0600, `chattr +a`) and restart as in
R11 (`respawn-pane`).

Check: `sudo lsattr /srv/credenza/audit.log` shows `a`; `df -h /srv/credenza` shows
the space back; the first `mint` after the restart appears in the new log.

## R16 Protect the branches and tags (GitHub, once per project)

credenza cannot stop a merge through GraphQL: every GraphQL request is
`POST /graphql`, including `mergePullRequest`,
`enablePullRequestAutoMerge`, `mergeBranch` and `createCommitOnBranch`,
and credenza does not read request bodies. A temporary token can
therefore merge the agent's own draft PR or write to `main` unless GitHub
refuses it.

In the repository settings of `example/app`, add a branch protection rule
(or a ruleset) for the default branch with:

- "Require a pull request before merging";
- "Required number of approvals before merging" at least 1;
- "Do not allow bypassing the above settings" (by default, admins bypass
  branch protection, and the PAT acts as its owner).

Consequence: pull request authors cannot approve their own pull requests,
and the PAT's owner is the author of every agent PR. If that owner is the
user, merging an agent PR needs a second account's approval. The cleaner
setup is a separate GitHub account (a machine user with write access to the
repo) that owns the PAT in the store, so the user reviews and merges agent
PRs normally.

A temporary token can also delete or force-push any branch or tag the
PAT can write: `git push origin --delete` and `git push --force` are plain
`POST .../git-receive-pack` requests, which the scope must allow for
pushes. In Settings, Rules, Rulesets of the same repository add:

1. "New branch ruleset": name `no-delete-no-force-push`; enforcement status
   Active (the form starts at Disabled); under "Target branches", "Add
   target", "Include all branches"; rules "Restrict deletions" and "Block
   force pushes". Leave "Restrict creations" off, so agents can still push
   new branches.
2. "New tag ruleset": the same name, status and two rules, with a target
   that includes every tag.

Bypass list: leave it empty while the PAT in the store belongs to the
user. A token "has the same capabilities to access resources and perform
actions on those resources that the owner of the token has", so a bypass
for the user would also be a bypass for every agent. With a machine
account owning the PAT, the user may add their own account.

Consequence: nobody outside the bypass list force-pushes, so an agent
cannot rebase its own PR branch and push it again; it pushes new commits
or a new branch instead. Nobody outside the bypass list deletes a branch
or tag, by `git push --delete`, by the web interface, or by GitHub's
automatic deletion of head branches after a merge ("Branch protection
rules and repository rules can also prevent branches being automatically
deleted").
With an empty bypass list, set the branch ruleset to Disabled, delete the
stale branches, and set it back to Active.

Check:

- The repository's branch settings page lists the rule for the default
  branch with all three settings on.
- The rulesets page lists both rulesets as Active, one targeting all
  branches and one all tags, each with "Restrict deletions" and "Block
  force pushes", and an empty bypass list (or only the user, with a
  machine account owning the PAT).
- In a clone on the laptop, with R12's git prerequisite:
  `credenza run -- git push origin HEAD:refs/heads/r16-check` succeeds,
  and then `credenza run -- git push origin --delete r16-check; echo "exit $?"`
  prints a non-zero exit. Remove `r16-check` as described above.

## R17 Recover a lost credenza host

The store holds everything credenza knows: secrets, profiles, scopes,
clients, the server's identity key, the CA and the proxy CA. Restoring
it brings all of them back; clients are not enrolled again, because their
keys and the server key they pinned are in it.

1. Prepare the replacement as in R1 to R6 and R9 (with a new stick, R5).
   Give it the same DNS name (`credenza-host.example.com`) on every
   network, or the name the clients enrolled with: their `client.json`
   holds that URL and `run` reaches the proxy by its host.
2. Copy the newest backup to it: the old stick's `store.enc` if the
   stick survived (or, if that file does not open, its newest
   `backup/store-*.enc`), else the newest off-host copy from the Mac
   (R13). Leave the old stick's `store.enc.counter` behind. On the Pi,
   as admin, with the file in `~/store.enc` and `serve` stopped:

   ```sh
   sudo install -o credenza -g credenza -m 0600 ~/store.enc /srv/credenza/restore.enc && rm ~/store.enc
   sudo -iu credenza credenza restore /srv/credenza/restore.enc
   sudo -iu credenza rm /srv/credenza/restore.enc
   ```

   `restore` refuses while `serve` runs. It asks `passphrase: `, which
   must open the file and the store it replaces, when there is one; a
   copy made under an older passphrase is refused. It prints
   `credenza: the replaced store is kept as
   /srv/credenza/backup/store-<UTC time>.enc` when there was a store, and
   `credenza: store restored from /srv/credenza/restore.enc; <n>
   writer(s) need credenza client rekey before they write again`. The
   same command restores a copy on the same host: stop `serve` (R14,
   step 2) and run it with the copy's path.
3. Start `serve` as in R11 and type the passphrase of that store.
4. Rekey each writer client, the ones with `scopes` and `hosts`, as in
   R14, "Upgrade to data version 4", steps 3 to 5. Until then they can
   read, mint and renew, but every snapshot write and host rekey is
   refused with 403.
5. The firewall of R3 must admit the same ranges, and the name must
   resolve to the replacement's address.

Check: the serving line shows the same `key` as before (clients compare
it with the key they pinned); `credenza client list` lists every client;
the audit log has a `restore` line with reason `restore writers=<n>
generation=<n>`; on the laptop `credenza run -- gh api repos/example/app
--jq .full_name` works. A `restore` line with reason `counter-differs`
or `counter-missing` at a start you did not expect means `store.enc` was
put back by other means, or its counter file was lost: every writer
needs the rekeys of step 4.

**Renewable secrets after a restore.** A rotation of a refresh token is
saved without a backup copy (R13). If the service rotated a refresh token
after the backup you restored, that copy holds a token the service no
longer accepts: the first renewal fails for good and the secret shows
`needs-login` in `credenza secret status`. Recover it with a new
dedicated login and `secret add -replace`, as in R18. Never run two
installations with the same refresh token at once (an old host brought
back, a test copy of the store): when the service rotates it, one of the
two is locked out, and may get the other locked out too.

## R18 Load a renewable secret

Some tools log in with OAuth and renew their access token with a refresh
token. credenza can hold that refresh token and renew the access token
itself; the agent gets a credenza token in its place
([spec.md](spec.md), "Renewable secrets"). The example is Codex logged
in with ChatGPT, profile `chatgpt-codex`. Before loading a login of a
service into credenza, check that the service's terms allow it; that is
the reader's responsibility.

The login must be dedicated to credenza: not the one the laptop uses.
When the service rotates the refresh token, a second user of the same
token is locked out.

1. On the Pi, cover the destination and the refresh host:

   ```sh
   sudo -iu credenza
   credenza ca add-domain chatgpt.com
   credenza ca add-domain openai.com
   exit
   ```

   Each prints `credenza: CA domain <domain> added; clients get the new
   CA with credenza ca-cert`; `credenza run` fetches it at its next start.
   `chatgpt.com` is where Codex sends the access token; `openai.com`
   covers `auth.openai.com`, the refresh host the proxy intercepts.
2. On the Mac (the `ssh` step needs R3's SSH rule, which admits only the
   Mac; a laptop that is another machine cannot run it), log in to Codex
   in a temporary home that nothing else uses, and load it without
   writing the file anywhere else:

   ```sh
   export CODEX_HOME=$(mktemp -d)
   printf 'cli_auth_credentials_store = "file"\n' > "$CODEX_HOME/config.toml"
   codex login
   ssh $ADMIN@$PI 'sudo -n -u credenza /usr/local/bin/credenza secret add -host chatgpt.com -import codex-auth codex-chatgpt' < "$CODEX_HOME/auth.json"
   rm -rf "$CODEX_HOME" && unset CODEX_HOME
   ```

   `file` is already Codex's default (codex-cli 0.174.0); the
   `config.toml` line keeps the login in `$CODEX_HOME/auth.json`, not in
   the system keyring, even if a default elsewhere says otherwise.
   `-import codex-auth` reads the `auth.json` from standard input, keeps
   its refresh token and its `account_id` (as public `meta`), and uses
   the profile `chatgpt-codex`. It prints `credenza: secret codex-chatgpt
   saved`. Never use that login on the laptop again.
3. Give it its own scope, so a `needs-login` never blocks the other
   tools: on the Mac write `laptop-codex.json`,

   ```json
   {
     "grants": [
       {"env": "CODEX_TOKEN", "secret": "codex-chatgpt", "ttl": "30m",
        "allow": [{"host": "chatgpt.com", "methods": ["GET", "POST"], "paths": ["/backend-api/"]}],
        "local_login": ["~/.codex/auth.json"]}
     ]
   }
   ```

   load it as in R8 (`scope set laptop-codex`), and on the Pi add it to
   the laptop's mint list: `credenza client set -mint
   laptop-dev,laptop-codex laptop`. The access token goes only to
   `chatgpt.com`; Codex also sends metrics to other hosts, which a laptop
   with `-direct` reaches without interception.
4. On the laptop: `credenza run -scope laptop-codex -- codex`. The `codex-chatgpt` adapter
   gives Codex a temporary `CODEX_HOME` whose `auth.json` holds only the
   credenza token, and links the user's `config.toml`, `sessions/`,
   `archived_sessions/` and `history.jsonl` so conversations can be
   resumed. If the user's Codex `config.toml` sets
   `cli_auth_credentials_store` to `keyring` or `auto`, Codex may ignore
   that `auth.json` or save the credenza token in the system keyring: set
   it to `file` for use with `credenza run`.

Check, on the Pi: `credenza secret status` prints a `codex-chatgpt` line
with `PROFILE` `chatgpt-codex` and, after the first Codex request, `STATE`
`ok`, an `EXPIRES` time and a `LAST-REFRESH` time. The audit log has
`refresh` lines (`trigger=request rotated=yes|no expires=...`, or
`trigger=<trigger> rotated=yes|no result=discarded` when a renewal
finished after its secret or profile was replaced), never a token.

**`needs-login`.** When the token endpoint refuses the refresh token for
good (it was revoked, expired, or used by another installation),
`secret status` shows `needs-login` and its `LAST-ERROR`, Codex gets
`503 credenza: secret codex-chatgpt needs a new login`, and `credenza
run` cannot mint the scope (`secret codex-chatgpt needs a new login`).
Repeat step 2 with `secret add -replace -host chatgpt.com -import
codex-auth codex-chatgpt`: it works at once, without restarting `serve`.
A `retrying` state is transient (network, server errors) and clears by
itself.

## Sources

Each row quotes the source behind a step.

| Step | Claim | Source |
|---|---|---|
| R1 | Lite 32-bit is Debian trixie with no desktop | https://downloads.raspberrypi.com/os_list_imagingutility_v4.json: "A port of Debian Trixie with no desktop environment" |
| R1 | the SD card stays the boot device | https://raw.githubusercontent.com/raspberrypi/documentation/master/documentation/asciidoc/computers/raspberry-pi/bootmodes.adoc: "The SD card must be present in the Raspberry Pi for it to boot." |
| R2 | no filtering inside one subnet | https://docs.opnsense.org/manual/how-tos/vlan_and_lagg.html: "Only routed traffic can be filtered by a central firewall." |
| R3 | `auto` swap writes to a file | https://github.com/raspberrypi/rpi-swap/blob/main/man/man5/swap.conf.5: "auto: Automatically selects the most appropriate mechanism. At present, this defaults to "zram+file"" |
| R3 | `none` removes the swap file | same page: "none: No swap is configured. Any existing swap file will be removed to free up disk space." |
| R4 | `--disabled-login` sets nologin | https://manpages.debian.org/trixie/adduser/adduser.8.en.html: "--disabled-login will additionally set the shell to /usr/sbin/nologin." |
| R4, R11 | `remain-on-exit` | https://man.openbsd.org/tmux.1: "A pane with this flag set is not destroyed when the program running in it exits." |
| R5 | `LABEL=` in fstab | https://man7.org/linux/man-pages/man5/fstab.5.html: "LABEL=<label> or UUID=<uuid> may be given instead of a device name." |
| R5 | `noexec` | https://man7.org/linux/man-pages/man8/mount.8.html: "Do not permit direct execution of any binaries on the mounted filesystem." |
| R3 | nftables input chain with policy drop | https://wiki.nftables.org/wiki-nftables/index.php/Simple_ruleset_for_a_workstation: "type filter hook input priority 0; policy drop;" and "iif lo accept" and "ct state established,related accept" |
| R3 | IPv6 needs neighbour discovery | same page: "# accept neighbour discovery otherwise IPv6 connectivity breaks" and "icmpv6 type { nd-neighbor-solicit, nd-router-advert, nd-neighbor-advert } accept" |
| R3 | anonymous sets of addresses and ports | https://www.netfilter.org/projects/nftables/manpage.html: "nft add rule filter input ip saddr { 10.0.0.0/8, 192.168.0.0/16 } tcp dport { 22, 443 } accept" |
| R3 | `nft -c` | same page: "Check commands validity without actually applying the changes." |
| R3 | `drop` policy | same page: "Supported policy values are accept (which is the default) or drop." |
| R3 | `/etc/nftables.conf` and the service | https://wiki.debian.org/nftables: "By default, rules are located in /etc/nftables.conf." and "# systemctl enable nftables.service" |
| R6 | `sha256sum -c` | https://manpages.debian.org/trixie/coreutils/sha256sum.1.en.html: "-c, --check read checksums from the FILEs and check them" |
| R6 | `shasum` needs `-a 256` | https://perldoc.perl.org/shasum: "-a, --algorithm 1 (default), 224, 256, ..." |
| R6 | go1.27.3 minimum | https://go.dev/doc/devel/release: "go1.27.3 (released 2026-10-19) includes security fixes to the crypto/x509 package." |
| R6 | `GOARM=7` | https://go.dev/doc/install/source: "GOARM=7: use VFPv3; usually Cortex-A cores" |
| R9 | `a` does not affect open descriptors | https://man7.org/linux/man-pages/man1/chattr.1.html: "Setting 'a' and 'i' attributes will not affect the ability to write to already existing file descriptors." |
| R9 | append-only files cannot be deleted | https://man7.org/linux/man-pages/man2/unlink.2.html: "EPERM The file to be unlinked is marked immutable or append-only." |
| R11 | `new-session -A` | https://man.openbsd.org/tmux.1: "The -A flag makes new-session behave like attach-session if session-name already exists;" |
| R11 | logind keeps processes | https://manpages.debian.org/trixie/systemd/logind.conf.5.en.html: KillUserProcesses "Defaults to "no"" |
| R12 | `gh pr create` is GraphQL | https://github.com/cli/cli/blob/9490d204a2ba95434153dedce99898ce9f281426/api/queries_pr.go#L493: "createPullRequest(input: $input) {" |
| R12 | `--delete-branch` uses REST `DELETE` | https://github.com/cli/cli/blob/9490d204a2ba95434153dedce99898ce9f281426/api/queries_pr.go#L877: "client.REST(repo.RepoHost(), "DELETE", path.String(), nil, nil)" |
| R12 | Workflows permission | https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps: "Grants the ability to add and update GitHub Actions workflow files." |
| R16 | GraphQL merges | https://docs.github.com/en/graphql/reference/pulls#mutation-mergepullrequest: "Merge a pull request." |
| R16 | admins bypass by default | https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches#do-not-allow-bypassing-the-above-settings: "By default, the restrictions of a branch protection rule do not apply to people with admin permissions to the repository" |
| R16 | rulesets cover branches and tags | https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets: "Rulesets help you to control how people can interact with branches and tags in a repository." |
| R16 | branch and tag rulesets | https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository: "To create a ruleset targeting branches, click New branch ruleset. Alternatively, to create a ruleset targeting tags, click New tag ruleset." |
| R16 | the form starts at Disabled | same page: "Optionally, to change the default enforcement status, click Disabled and select an enforcement status." and "Disabled: your ruleset will not be enforced." |
| R16 | "Include all branches" | https://docs.github.com/en/copilot/how-tos/copilot-on-github/set-up-copilot/configure-code-review: "click Add target and choose one of the options" and "Include default branch or Include all branches." |
| R16 | Restrict deletions | https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets: "If selected, only users with bypass permissions can delete branches or tags whose name matches the pattern you specify." |
| R16 | Block force pushes | same page: "You can prevent users from force pushing to the targeted branches or tags." |
| R16 | Restrict creations is opt-in | same page: "If selected, only users with bypass permissions can create branches or tags whose name matches the pattern you specify." |
| R16 | a PAT acts as its owner | https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens: "A token has the same capabilities to access resources and perform actions on those resources that the owner of the token has" |
| R16 | rules stop automatic branch deletion | https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-the-automatic-deletion-of-branches: "Branch protection rules and repository rules can also prevent branches being automatically deleted." |
