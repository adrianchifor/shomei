# <img src="assets/seal.png" alt="" width="32" height="32"> Shomei

Shomei (署名, Japanese for “signature”) is a Rust authentication proxy for HTTP and TCP backed by hardware-attested YubiKeys.

- **Reverse proxy** supports browser WebAuthn, one-use CLI assertions, and encrypted session cookies for HTTP. Configured TCP targets use short-lived mTLS certificates.
- **Forward proxy** uses YubiKey assertions or sessions for HTTP and HTTPS, and short-lived mTLS certificates for TCP and SSH.
- **Tailscale SSH** can require YubiKey approval before a direct connection from the caller’s device.

All enrolled keys authenticate as `shomei`. The default policy requires a supported YubiKey 5 Series key with firmware 5.7.4 or later, PIN, and touch. Set `allow_older_yubikey_5 = true` on the gateway to accept firmware 5.7.0 to 5.7.3 as well. Enterprise profile keys with firmware 5.7.0 to 5.7.3 are attested by another Yubico root and are not accepted.

TLS supports hybrid post-quantum key exchange (X25519MLKEM768), which the CLI offers first, and mTLS client certificates use ML-DSA-65. YubiKey signatures are ECDSA P-256, the strongest the hardware offers, so approvals are not post-quantum. [Post-quantum details](AGENTS.md#post-quantum-cryptography)

<p align="center">
  <img src="docs/yubikey-prompt.png" width="360" alt="Browser prompting for a security key touch on the Shomei sign-in page">
</p>

Audited by Mythos. [Audit reports](audits/) · [Pentest](PENTEST.md)

## Quickstart

Start a local deploy app behind Shomei and approve a deploy with your YubiKey. Run the commands in an empty directory with Docker Compose installed. The archive's Compose file chooses the image that runs, so the GitHub CLI checks that this repository's release workflow built it before `tar` unpacks it. Without `gh` signed in, run the `tar` command alone, and the archive goes unchecked. The bundled TLS certificate and its CA use ML-DSA-65, and the key is public and for loopback demos only. The `curl` calls below need a curl built against OpenSSL 3.5 or later, which `curl --version` shows. The curl bundled with macOS is not one. Use `init --u2f` for a YubiKey 4. Once Compose is up, you can also click Deploy in a browser that accepts ML-DSA certificates and trusts `fixtures/localhost/ca.pem`. That CA can sign for any site, so trust it in a throwaway browser profile only. [Open the deploy demo](https://localhost:8443/)

```sh
curl -fsSL https://raw.githubusercontent.com/adrianchifor/shomei/main/install.sh | sh
curl -fsSLO https://github.com/adrianchifor/shomei/releases/latest/download/shomei-deploy-example.tar.gz
gh attestation verify shomei-deploy-example.tar.gz --repo adrianchifor/shomei \
  --signer-workflow adrianchifor/shomei/.github/workflows/release.yml &&
  tar -xzf shomei-deploy-example.tar.gz

shomei="$HOME/.local/bin/shomei"
ca=fixtures/localhost/ca.pem
deploy=https://localhost:8443/api/deploy
mkdir -m 0755 -p local/config
"$shomei" init
"$shomei" get-id > local/config/identities
chmod 0644 local/config/identities
docker compose -f compose.deploy.yaml up --wait

curl -si --cacert "$ca" -X POST "$deploy" # 401 Unauthorized
approval="$("$shomei" sign --ca-file "$ca")" &&
  printf 'Authorization: Shomei %s\n' "$approval" | curl -fsS --cacert "$ca" -H @- -X POST "$deploy"
# Enter your PIN if prompted and touch your YubiKey. Expect HTTP 200 with the new deploy revision.
```

`-H @-` reads the header from standard input, because other users of the machine can read a command's arguments. The examples below send every token this way.

## SSH demo

Run this demo in a repository checkout. Stop the deploy demo with `docker compose -f compose.deploy.yaml down`, then copy its `local/config/identities` into the checkout at the same path. Use the public key that matches your OpenSSH identity.

```sh
sh fixtures/ssh/setup.sh "$HOME/.ssh/id_ed25519.pub"
docker compose -f compose.ssh.yaml up --wait
"$HOME/.local/bin/shomei" ssh --proxy tls://localhost:9443 --ca-file fixtures/localhost/ca.pem \
  --ssh-arg=-o --ssh-arg="UserKnownHostsFile=$PWD/local/ssh/known_hosts" \
  --ssh-arg=-o --ssh-arg=StrictHostKeyChecking=yes ubuntu@deploy -- id -un
```

`ubuntu` is the OpenSSH login user. `deploy` matches `tcp.ssh_host` in the gateway config, and `tcp.upstream` sets the actual SSH destination. In this demo that destination is `127.0.0.1:2222` inside the gateway network namespace. [SSH demo configuration](fixtures/ssh/shomei.toml)

Approve with your YubiKey. The command prints `ubuntu`. Omit `-- id -un` for an interactive shell.

Stop the demo with `docker compose -f compose.ssh.yaml down`.

## Run your own gateway

Save the example configuration as `local/config/shomei.toml`, set your origin and upstreams, and create a writable `local/state`. Save the Compose file alongside `local/` and run `docker compose up -d` to start `ghcr.io/adrianchifor/shomei:latest`. The image runs the gateway binary, `shomei-server`, and also includes the `shomei` CLI. To run the gateway without Docker, install `shomei-server` with `install-server.sh` and start it with `shomei-server path/to/shomei.toml`. For a gateway that runs as a service, copy the binary to a root-owned directory such as `/usr/local/bin`, as [AGENTS.md](AGENTS.md#set-up-the-gateway) shows, so that your account cannot replace it. The installers take their destination from `SHOMEI_INSTALL_DIR` and default to `~/.local/bin`, which suits the CLI. Keep upstream listeners private. Use absolute paths in the configuration, because relative paths resolve against the gateway's working directory. [Compose file](compose.yaml) · [Example configuration](shomei.example.toml) · [Gateway installer](install-server.sh)

A gateway run without Docker raises its soft limit on open files to the hard limit at startup. The default `[limits]` can use 12544 open files, or 41216 with forwarding, and the gateway prints a warning at startup when its limit is lower. Raise a service manager's hard limit to match, such as `LimitNOFILE=12544` in a systemd unit, or lower `[limits]`.

| Setting | Purpose |
| --- | --- |
| `origin` | Public HTTPS origin, including a nondefault port. Enroll keys for this origin. |
| `https_bind` | HTTPS listener address. Defaults to `0.0.0.0:8443`. |
| `tls_cert`, `tls_key` | Gateway TLS certificate and private key. |
| `identities_file` | Allowlist of enrolled keys. Reloaded when it changes. |
| `state_dir` | Writable directory for signature counters. One gateway per directory. |
| `session_ttl_seconds` | Lifetime of HTTP sessions, reverse and forward. Defaults to 600 seconds. |
| `http_upstream` | HTTP or HTTPS origin to forward to. |
| `hostnames` | Additional reverse hostnames or IPs for the default upstream. |
| `[[http_upstreams]]` | Reverse sites with a public `hostname` and a private `upstream`. |
| `protected_paths` | Require approval for selected reverse-proxy paths and leave others public. |
| `user_header`, `[user_headers]`, `user_headers_file` | Tell the upstream who approved a request. [Details](#tell-the-upstream-who-approved) |
| `protected_session_ttl_seconds` | Default session lifetime for protected paths. Defaults to `0` for one approval per request. |
| `[user_ttls."USER"]`, `user_ttls_file` | Session, certificate, and Tailscale SSH lifetimes for one user. [Details](#set-lifetimes-per-user) |
| `tcp.upstream` | Fixed TCP host and port. Set `tcp.ssh_host` to the alias used by `shomei ssh`. |
| `[tcp_upstreams]` | Named reverse TCP targets keyed by client-facing host and port. |
| `tcp.bind`, `tcp.public_port` | Shared mTLS listener and advertised port. Default to port 9443. |
| `tcp.cert_ttl_seconds` | mTLS certificate lifetime. Defaults to 300 seconds. Active relays close at expiry. |
| `forwarding` | Enable forwarding to unlisted destinations. Defaults to `false`. |
| `http_forwarding` | Allow HTTP/HTTPS when forwarding is enabled. Defaults to `true`. |
| `[scopes.NAME]` | Destination and port rules for forward HTTP, HTTPS, and TCP. |
| `[tailscale_ssh]` | Approval for direct Tailscale SSH. [Setup](AGENTS.md#approve-direct-tailscale-ssh) |
| `allow_yubikey_4` | Accept YubiKey 4 keys on a `localhost` origin. Defaults to `false`. |
| `allow_older_yubikey_5` | Accept YubiKey 5 keys with firmware 5.7.0 to 5.7.3. Defaults to `false`. |
| `[ui]` | Title, logo, and background color of the sign-in page and approval prompt. |
| `[limits]` | Connection, request, and challenge limits. |

### Manage the allowlist

Put one `shomei get-id` token per line in the `identities` allowlist. Use `#` on its own line or after a token to label a key, for example `shomei-id-v1:… # alice`. Shomei decodes the compressed records in memory and verifies their hardware attestation. [Create the file](AGENTS.md#enroll-a-key)

To name the person who holds a key, write the entry as `user::token`, for example `alice@example.com::shomei-id-v1:…`. A user name is up to 64 letters, digits and `. _ @ + -`. Several keys can share one user.

Replace the file atomically and the gateway reloads it. An entry that fails verification is skipped and logged, and deleting the file revokes every key. Removing or replacing a key revokes existing HTTP sessions and TCP relay access. Restarting the gateway invalidates its session cookies.

### Protect selected endpoints

Set `protected_paths` alongside `http_upstream` to make the rest of the site public. Listed paths, descendants, and format suffixes such as `/api/deploy.json` require approval. Matching is case-insensitive. Ambiguous paths also require approval. Add any other paths that the application routes to the same handler.

```toml
http_upstream = "http://app:8080"
protected_paths = ["/api/deploy"]
```

CLI clients can run `shomei sign` and send the result in `Authorization: Shomei <assertion>`. Add `-X METHOD` with the full URL, as in `shomei sign -X POST https://app.example.com/api/deploy?env=prod`, to approve only that method, path, and query. A bound assertion issues no session.

Set `protected_session_ttl_seconds` on the gateway or HTTP upstream. Override it on a path with `session_ttl_seconds`. The most specific rule wins. The default of `0` requires a fresh approval each time. A positive TTL allows reuse for the same host, method, and protected rule, up to 432000 seconds (5 days). The browser overlay keeps its approval in the tab. With curl, save the session cookie with `-c cookies.txt` on the signed request and send it with `-b cookies.txt` on subsequent requests. Run the signed request under `umask 077`, as in `(umask 077 && curl …)`, because curl otherwise creates the file readable by other users.

```toml
protected_session_ttl_seconds = 300
protected_paths = [
  "/api/jobs",
  { path = "/api/jobs/production", session_ttl_seconds = 0 },
]
```

Omit `protected_paths` to require authentication across the site. Unauthenticated HTML GETs open the login page, and unauthenticated API requests receive `401`. A valid session authorizes subsequent site requests.

### Tell the upstream who approved

Every key signs in to the gateway as `shomei`. To let the application behind it know which person approved a request, name each key's holder in the allowlist with `user::token` and set `user_header` for the site. The gateway then sends that header with the user's name on every request the person approved, whether by a session, a protected path approval, or a one-use assertion. `[user_headers]` adds more headers for the users it lists, such as their roles.

Firefox takes at most 20 keys in one sign-in. On a gateway with more, its sign-in page asks for the person's user name the first time and offers only their keys, then remembers the key that signed in. An approval prompt inside an application has no such field, so there the person signs in on the gateway's page once first. A key with no user in the allowlist cannot sign in from Firefox there, so name every key's holder once the allowlist grows past 20 keys. A sign-in that names a user is refused when that user has no key, so anyone who can reach the gateway can learn whether a name is enrolled.

```toml
http_upstream = "http://app:8080"
user_header = "X-Forwarded-User"

[user_headers."alice@example.com"]
X-Forwarded-Roles = "admin,deploy"
```

To change a user's headers without a restart, which would end every session, keep them in a file and name it in `user_headers_file` in place of `[user_headers]`. The file holds one table per user.

```toml
["alice@example.com"]
X-Forwarded-Roles = "admin,deploy"
```

The gateway reloads the file when it changes, and the new headers apply to sessions that are already open. A file that fails to parse is logged and the last valid one stays in effect. Deleting the file removes every user's extra headers. The file must exist when the gateway starts.

The gateway removes these headers from every incoming request before it sets them, so a client cannot claim to be someone. It removes their spellings with underscores in place of dashes too, such as `X_Forwarded_User`, which some application stacks read as the same header. A request nobody approved reaches the upstream without them. So does every request to a public path beside `protected_paths`, even one that carries an approval, and a request approved with a key whose entry names no one. Omit `protected_paths` when the application needs the user on every request. Changing the user of a key ends its sessions. The application must accept these headers from the gateway only, so keep its listener private.

A header name that leaves `[user_headers]` or the file is still removed until the gateway restarts, and after that clients can set it. Before you remove the last use of a header that the application trusts, stop the application trusting it, or keep an entry that sets it.

### Set lifetimes per user

Every user gets the gateway's lifetimes unless `[user_ttls]` gives them their own. Name the user as the allowlist does, in `user::token`, and set any of the three lifetimes. Each one replaces the gateway setting it is named after, for approvals by that user's keys.

```toml
session_ttl_seconds = 600

[tcp]
cert_ttl_seconds = 300

[user_ttls."alice@example.com"]
session_ttl_seconds = 28800
tcp_cert_ttl_seconds = 3600
```

| Setting | Replaces | Applies to |
| --- | --- | --- |
| `session_ttl_seconds` | `session_ttl_seconds` | Browser and curl sessions on reverse sites, forward HTTP sessions, and the tunnel a one-use forward assertion opens. |
| `tcp_cert_ttl_seconds` | `tcp.cert_ttl_seconds` | mTLS certificates for `shomei ssh`, `shomei connect`, and `shomei mtls`. |
| `tailscale_ssh_ttl_seconds` | `tailscale_ssh.ttl_seconds` | How long the user's device stays approved for direct Tailscale SSH. |

Each is 1 to 432000 seconds (5 days), and can be shorter or longer than the gateway's. A setting for something the gateway does not issue, such as `tailscale_ssh_ttl_seconds` without `[tailscale_ssh]`, is a configuration error. Protected paths keep their own reuse times for every user. User names match exactly, case included, and a key whose allowlist entry names no one gets the gateway's lifetimes.

To change lifetimes without a restart, which would end every session, keep them in a file and name it in `user_ttls_file` in place of `[user_ttls]`. The file holds one table per user.

```toml
["alice@example.com"]
session_ttl_seconds = 28800
tcp_cert_ttl_seconds = 3600
```

The gateway reloads the file when it changes. A file that fails to parse or holds an invalid lifetime is logged and the last valid one stays in effect. Deleting the file returns every user to the gateway's lifetimes. The file must exist when the gateway starts.

A lifetime is fixed when the approval is given, so a change applies to the next approval and leaves open sessions, certificates, and Tailscale approvals as they were. To end a user's access early, change or remove their keys in the allowlist, which ends their sessions and certificates, and remove the device's attribute in Tailscale.

### Add a browser approval overlay

Use `approvedFetch` in the app's Run or Deploy button handler. The app supplies the URL, method, headers, and payload.

```js
import { approvedFetch } from "/_shomei/approval.js";

await approvedFetch("/api/jobs/example/run", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ environment: "staging" }),
});
```

Serve the app through Shomei and protect the action path. On the WebAuthn origin, the overlay opens the key prompt directly. On another configured app host, it opens a small gateway window for the prompt. [Deploy demo script](fixtures/deploy/deploy.js)

### Share a gateway across services

Point each public hostname at Shomei and use a TLS certificate that covers those names and IPs. Shomei picks the reverse upstream by hostname and port. Names without an explicit port use the port in `origin`. An upstream without a `hostname` can use the names in top-level `hostnames`. A single HTTP upstream with `forwarding = false` can omit hostname rules entirely.

```toml
forwarding = false

[[http_upstreams]]
hostname = "deploy.example.com"
upstream = "http://deploy:8080"
protected_paths = ["/api/deploy"]

[[http_upstreams]]
hostname = "dashboard.example.com"
upstream = "http://dashboard:3000"

[tcp_upstreams]
"ssh.example.com:22" = "sshd:2222"
"db.example.com:5432" = "postgres:5432"
```

Enroll once at `origin`. Browser sign-in for other app hosts opens that origin and returns with a session for the app. A page served from `origin` can therefore ask for a sign-in to any app host, and the key prompt looks the same. When apps do not fully trust each other, give `origin` a hostname of its own with no upstream. Shomei refuses service worker scripts on `origin`, because a worker there would control the sign-in page for every app. An app that needs one must be served from its own hostname. Do not run other web services under the gateway's hostnames, even on other ports, because browsers do not separate cookies by port and such a service could set or overwrite the gateway's approval cookies. For a named reverse API, use `shomei sign https://deploy.example.com/api/deploy` and send the assertion in `Authorization`. A named TCP route uses `shomei connect host:port` or `shomei ssh user@host` and issues a certificate bound to that route.

## Approve from another device

A command line sometimes runs where its YubiKey is not: on a server, or in a remote shell while the key is at a phone. `shomei sign --remote` asks for the approval there and takes it from the key somewhere else.

```sh
shomei sign --remote -X POST https://deploy.example.com/api/deploy
# Open this link where your YubiKey is, within 5 minutes:
#   https://gateway.example.com:8443/_shomei/approve/0Kx8t7Oj…
# Approve only if the page shows the code A3BK-EDSH.
```

Open the link on a device that has the key and can reach the gateway. The page shows the site, what is being approved, the address that asked and the code. Compare the code with the command line's, then approve with the key. `sign --remote` then prints a token to send as `Authorization: Shomei <token>`, exactly as it prints an assertion without `--remote`. On a shared machine, pass it to curl on standard input as the [quickstart](#quickstart) does.

The token stands for the signature. It takes the same destination and `-X` as `sign`, works once, covers a whole site or one request, and leaves the same session or reusable approval behind, so `protected_paths` and their session times apply unchanged.

Only the holder of the command line's key can approve. The machine needs the public identity of one of your keys, from `shomei init`, and proves that it holds it when it asks: the identity file and the allowlist token carry a random value from enrollment, which the gateway never hands out and which no credential ID or signature reveals. The identity file is therefore what lets a machine ask on your behalf. It is not a secret, but keep it to machines you use. The approval can come from that key or from any other key the allowlist lists under the same user, so the key at your desk and the NFC key at your phone can be different ones: enroll both and give their entries the same `user::`. The gateway refuses every other key, so a link you are sent cannot sign someone else in as you. Anyone who holds your identity can still send you a link, so approve only a link you started, and check the code. The link works once and for five minutes, and only the command line that asked can use the approval. Asking again from the same machine cancels its earlier link. A link asked for from another machine stays.

## Forward to a fleet

Set `forwarding = true` and define `[scopes.fleet]` with permitted CIDRs and ports. Add `dns_suffixes` to require matching DNS names in those ranges. Shomei resolves destinations on the gateway and connects only to matching addresses. Every enrolled YubiKey can approve any configured scope. [Example configuration](shomei.example.toml)

Shomei selects the scope automatically when there's only one. Specify `--scope NAME` when there are multiple. To rely on your gateway's outbound network policy, configure a scope with `allow_all = true` and omit `cidrs`, `ports`, and `dns_suffixes`. It permits any reachable destination and port for TCP and HTTP. HTTPS tunnels still check `https_ports`, which defaults to `[443]`.

Shomei refuses to forward to the address and port of any `http_upstream` or `[[http_upstreams]]` entry, so a forward approval cannot skip that site's sign-in, protected paths, or identity headers. The check compares resolved addresses, so it does not cover an upstream that is also reachable at another address or port, such as a published container port. A destination of `0.0.0.0` or `::` is refused as well, since it reaches the gateway's own host. Keep applications that trust identity headers or per-request approvals out of every forward scope.

The main HTTPS listener handles reverse and forward HTTP/HTTPS traffic on port 8443 by default. Shomei identifies reverse destinations by hostname and port and forwards other destinations when enabled. Set `http_forwarding = false` for TCP-only forwarding. Shomei uses the URL passed to `sign` to select reverse or forward approval. A forward assertion approves one HTTP request or HTTPS tunnel. Add `--session` to reuse the approval until `session_ttl_seconds` expires.

```sh
gateway=https://shomei.example.com:8443
target=https://status.internal.example.com/
approval="$(shomei sign --proxy "$gateway" "$target")" &&
  printf 'Proxy-Authorization: Shomei %s\n' "$approval" |
  curl --proxy "$gateway" --proxy-header @- "$target"

target=http://reports.internal.example.com/today
session="$(shomei sign --proxy "$gateway" --session "$target")" &&
  printf 'Proxy-Authorization: Shomei-Session %s\n' "$session" |
  curl --proxy "$gateway" --proxy-header @- "$target"
```

HTTPS stays encrypted through the tunnel. The proxy authorizes the destination when the tunnel opens. A deploy behind the reverse proxy can still ask for a fresh browser WebAuthn approval for each write. [curl proxy options](https://curl.se/docs/manpage.html#--proxy-header)

TCP and SSH share the mTLS listener on port 9443. Approve a reusable mTLS certificate for the scope.

```sh
shomei mtls --proxy "$gateway" --out ./fleet-cert
shomei ssh --proxy "$gateway" --credentials ./fleet-cert ubuntu@host.internal.example.com
shomei connect --credentials ./fleet-cert --listen 127.0.0.1:15432 db.internal.example.com:5432
# While connect is running, point your TCP client at 127.0.0.1:15432.
```

Omit `--credentials` to approve an in-memory certificate for `connect` or `ssh`. Certificates last `tcp.cert_ttl_seconds`, 300 by default. Sessions and certificates expire on allowlist revocation or gateway restart. Active tunnels close when access expires.

## Tailscale SSH

Shomei verifies a YubiKey, sets a temporary posture attribute on the calling device, and starts OpenSSH to the requested host. Tailscale's policy controls which hosts the device can reach during that window and applies its SSH re-authentication rules. A key approves only the devices of its own user: the `user::` of its allowlist entry must be the device owner's tailnet login, compared without ASCII case, so do not enroll two users whose names differ only in case. This mode requires Tailscale Premium or Enterprise. [Setup and policy example](AGENTS.md#approve-direct-tailscale-ssh)

```sh
shomei ssh --tailscale --proxy https://shomei.example.ts.net:8443 ubuntu@deploy.example.ts.net
```

Add `--remote` to take the approval from a key on another device, as in [Approve from another device](#approve-from-another-device). The attribute goes on the device that ran the command, not on the one that approved.

## Rust SDK

The repository is a Cargo workspace. The `shomei` CLI is a thin front end for `shomei-client`, so a Rust service can add that crate from crates.io with `cargo add shomei-client` to approve access and open tunnels itself. Releases publish `shomei-client` and `shomei-core` under the release version. [SDK guide](AGENTS.md#use-the-rust-sdk)

| Crate | Purpose |
| --- | --- |
| [`shomei-server`](crates/shomei-server) | The gateway binary, `shomei-server`. |
| [`shomei-cli`](crates/shomei-cli) | The `shomei` command. |
| [`shomei-client`](crates/shomei-client) | Client SDK: enrollment, approvals, mTLS credentials, tunnels, and SSH. |
| [`shomei-core`](crates/shomei-core) | Identity records and the YubiKey attestation policy that the gateway and clients share. |
