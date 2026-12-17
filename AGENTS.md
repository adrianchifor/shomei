# Shomei integration guide for agents

Use Shomei for HTTP authentication, forward HTTP/TCP access, an SSH relay, or direct Tailscale SSH approval. Keep reverse upstreams private. All enrolled YubiKeys authenticate as `shomei`. Ask the operator to complete PIN and touch prompts on the machine with the key.

## Set up the gateway

Shomei ships as two binaries. `shomei-server` is the gateway. `shomei` is the CLI for the machine with the YubiKey. Releases publish both for Linux amd64, Linux arm64, and macOS arm64. [Binary releases](https://github.com/adrianchifor/shomei/releases)

1. Run the gateway from `ghcr.io/adrianchifor/shomei:latest` on Linux amd64 or arm64. Set `SHOMEI_IMAGE` to pin a release tag or digest. The image starts `shomei-server` and also carries the `shomei` CLI. [GitHub Packages](https://github.com/adrianchifor/shomei/pkgs/container/shomei)

   Each release attests the image's build provenance. With the GitHub CLI signed in, check that this repository's release workflow built the image you are about to run.

   ```sh
   gh attestation verify oci://ghcr.io/adrianchifor/shomei:latest --repo adrianchifor/shomei \
     --signer-workflow adrianchifor/shomei/.github/workflows/release.yml
   ```

   For a native gateway that runs as a service, put `shomei-server` in a root-owned directory such as `/usr/local/bin`. Anything running as your account can replace a binary in a directory that account can write. The installers take the directory from `SHOMEI_INSTALL_DIR` and default to `~/.local/bin`, which suits the CLI. Run the installer as yourself, so that it verifies the download with your GitHub CLI sign-in, and copy the binary into place as root.

   ```sh
   dir=$(mktemp -d)
   curl -fsSL https://raw.githubusercontent.com/adrianchifor/shomei/main/install-server.sh |
     SHOMEI_INSTALL_DIR="$dir" sh &&
     sudo install -m 0755 "$dir/shomei-server" /usr/local/bin/shomei-server
   ```
2. Install the CLI on the machine with the YubiKey.

   ```sh
   curl -fsSL https://raw.githubusercontent.com/adrianchifor/shomei/main/install.sh | sh
   ```

   Each installer checks the download against the release's `SHA256SUMS`. When the GitHub CLI (`gh`) is installed and signed in, it also verifies that this repository's release workflow built the binary, and installs nothing if that fails. The CLI lands at `~/.local/bin/shomei`. Use that path if `shomei` is outside `PATH`. On Linux the CLI requires `libudev.so.1`, and the gateway does not. Release binaries are built on Ubuntu 26.04. On a distribution with an older glibc, build both from source with `cargo build --release`.
3. Pick the HTTPS origin clients will use, including any nondefault port. It must use a DNS name. Install a certificate and private key for that hostname. Use the same value for the config’s `origin` and the client’s `SHOMEI_PROXY`. For local TLS and sample stacks, follow the [quickstart](README.md#quickstart).
4. Copy `shomei.example.toml` to `local/config/shomei.toml` and configure a reverse upstream, forward scope, or direct Tailscale SSH approval. [Example configuration](shomei.example.toml)
   - For forward-only, keep the HTTPS authorization listener and remove the reverse upstream settings.
   - Use absolute paths, because relative paths resolve against the gateway's working directory.
   - On Linux, `host.docker.internal` is the Docker bridge address, so bind a host upstream to that address and not to `0.0.0.0`.
5. On the gateway host, place the TLS files and the public allowlist from enrollment under `local/config`, and create `local/state`. Set `SHOMEI_UID` and `SHOMEI_GID` to a user that can read the config and write state. Run `docker compose up -d` after the files are in place. The supplied Compose file publishes listeners on loopback. For a native deployment, set the file paths and run `shomei-server path/to/shomei.toml`. A native gateway raises its soft limit on open files to the hard limit at startup, and prints a warning when that is below what `[limits]` can use: 12544 open files by default, or 41216 with forwarding. Under systemd, raise a lower hard limit with `LimitNOFILE=`.

### Enroll a key

Run this on the operator’s machine. The default policy uses a supported YubiKey 5 Series key with firmware 5.7.4 or later, PIN, and touch. Firmware 5.7.0 to 5.7.3 enrolls too, but a gateway accepts such a key only with `allow_older_yubikey_5 = true`: Yubico attests those keys with its older root, which Shomei then trusts for the firmware 5.7 models alone. `shomei init` says so when it meets one, and the gateway logs the reason when it skips one. Firmware before 5.7 is never accepted. Enterprise profile keys with firmware 5.7.0 to 5.7.3 are attested by another Yubico root and are not accepted. `ykman info` shows a key's firmware.

```sh
export SHOMEI_PROXY=https://gateway.example.com:8443
shomei init
```

Use `--set-pin` for a YubiKey 5 with no FIDO2 PIN. For a localhost YubiKey 4 demo, use `--u2f` and set `allow_yubikey_4 = true` in the gateway config. For the bundled demo certificates, which use ML-DSA-65, pass `--ca-file fixtures/localhost/ca.pem` to `sign`, `mtls`, `connect`, and `ssh`. For other localhost setups the CLI can use the public CA at `~/.shomei/localhost-ca.pem`.

The default public identity is `~/.shomei/identity.json`. `init` defaults to `https://localhost:8443` when the proxy is unspecified. `get-id` reads the local identity and `sign` can use its recorded origin from any working directory. Use `--identity-file` to select a separate identity. `ssh` always uses the default one.

Use `shomei clear` to delete a local identity after operator confirmation. Revoke gateway access by removing its entry from the allowlist.

The gateway accepts one `shomei-id-v1:` token per line from `shomei get-id`. Use an inline `#` comment for the operator’s username. To create a new Compose allowlist, run:

```sh
umask 077
mkdir -p local/config
if [ ! -e local/config/identities ]; then
  shomei get-id > local/config/identities.next \
    && mv local/config/identities.next local/config/identities
fi
```

Write an entry as `user::token`, such as `alice@example.com::shomei-id-v1:…`, to name the person who holds the key. A user name is up to 64 letters, digits and `. _ @ + -`.

Replace the file atomically to add or remove tokens. The gateway reloads it automatically. Removing or replacing a key revokes existing grants.

## Share a gateway across services

Use `origin` for WebAuthn enrollment and approval. Point app names at the gateway and cover them in its TLS certificate. Set `hostnames` for aliases of the default `http_upstream`, or configure `[[http_upstreams]]` with `hostname`, `upstream`, and optional `protected_paths`. Reverse routing matches hostname and port. Names without ports inherit the port of `origin`. With one reverse upstream and `forwarding = false`, hostname rules are optional.

For a named reverse API, pass its HTTPS URL to `shomei sign` and send the assertion in `Authorization`. Browser clients use the enrollment origin and return to the app with an app-specific session. Any page served from `origin` can start a sign-in for any app host, so use a dedicated `origin` hostname with no upstream when the apps do not fully trust each other. Certificates, forward sessions and assertions for a named URL are issued to the CLI only, never to a browser. [Shared gateway overview](README.md#share-a-gateway-across-services)

## Integrate a website

Set `http_upstream` to the application’s HTTP or HTTPS origin, without a path. Set these keys at the top level of the TOML file, before any tables. Route the application and `/_shomei` through the same Shomei HTTPS origin.

```toml
http_upstream = "http://web:8080"
session_ttl_seconds = 600
```

Unauthenticated HTML `GET` requests redirect to the login page and return to the original path after approval. A website can also link to login directly. Use the site's absolute URL when linking from a different origin. A sign-in to a site on another hostname starts on that hostname, which gives the browser a short-lived cookie so that only this browser can complete it.

```html
<a href="/_shomei/login?next=%2Fdashboard">Continue with YubiKey</a>
```

Open the authentication page as a top-level navigation. Shomei sets `frame-ancestors 'none'` and rejects mismatched origins on authentication routes.

### Require approval for a website action

Add `protected_paths` at the top level or in the named HTTP upstream to leave the rest of the site public. Listed paths, descendants, and format suffixes such as `/api/deploy.json` require approval. Matching is case-insensitive, and ambiguous paths always require fresh approval. Include any application route aliases that reach the protected handler.

```toml
protected_paths = ["/api/deploy"]
```

The app owns the button, request method, and payload. Import `approvedFetch` from `/_shomei/approval.js` and call it with the same URL and options you would give `fetch`. It loads the overlay HTML and CSS from the app origin and sends the request after approval. On an app hostname separate from `origin`, the overlay uses a gateway popup for WebAuthn. [Deploy demo script](fixtures/deploy/deploy.js)

Set `protected_session_ttl_seconds` on the gateway or HTTP upstream. Override it with `{ path = "/api/deploy", session_ttl_seconds = 0 }` in `protected_paths`. The default is `0` for a fresh approval each time. Positive TTLs, up to 432000 seconds (5 days), reuse approval for the same host, method, and rule. The overlay reuses approval in the tab. For curl, save the cookie with `-c local/session.txt` on the signed request and send it with `-b local/session.txt` afterward. Run the signed request under `umask 077`, because curl otherwise creates the file readable by other users. Both expire on allowlist revocation or gateway restart. [Protected path configuration](README.md#protect-selected-endpoints)

### Pass the approver to the application

Set `user_header` at the top level or in the named HTTP upstream to send the approver's user name to the application, and `[user_headers."USER"]` to add headers such as roles for that user. The user comes from the key's `user::token` allowlist entry. The gateway strips these headers from every incoming request and sets them only on requests a person approved, so an application that trusts a reverse proxy's identity headers can trust them. It strips spellings with underscores in place of dashes too, such as `X_Forwarded_User`. Keep the application reachable through the gateway only.

```toml
user_header = "X-Forwarded-User"

[user_headers."alice@example.com"]
X-Forwarded-Roles = "admin,deploy"
```

Use `user_headers_file = "/etc/shomei/user-headers.toml"` in place of `[user_headers]` to change these headers without a restart. The file holds one table per user, such as `["alice@example.com"]` with `X-Forwarded-Roles = "admin,deploy"` under it. Replace it atomically and the gateway reloads it, for open sessions too. An invalid file keeps the last valid one, and deleting it removes every user's extra headers. A header name that leaves the table or the file is still stripped until the gateway restarts, and after that clients can set it. Before you remove the last use of a header that the application trusts, stop the application trusting it, or keep an entry that sets it.

With `protected_paths`, only requests to protected paths carry the headers. Omit `protected_paths` to identify the user on every request. A key with no user in the allowlist is approved as before and sends no header. [Details](README.md#tell-the-upstream-who-approved)

### Set lifetimes per user

Add `[user_ttls."USER"]` to give one user lifetimes in place of the gateway's, with `USER` as the allowlist names them in `user::token`. `session_ttl_seconds` replaces the top-level `session_ttl_seconds` for reverse and forward HTTP sessions, `tcp_cert_ttl_seconds` replaces `tcp.cert_ttl_seconds` for `shomei ssh`, `connect` and `mtls` certificates, and `tailscale_ssh_ttl_seconds` replaces `tailscale_ssh.ttl_seconds`. Each is optional, 1 to 432000 seconds. Other users, and keys with no user, keep the gateway's lifetimes, and protected paths keep their own reuse times. Use `user_ttls_file = "/etc/shomei/user-ttls.toml"` in place of `[user_ttls]` to change lifetimes without a restart. The file holds one table per user, such as `["alice@example.com"]` with `session_ttl_seconds = 28800` under it. Replace it atomically and the gateway reloads it. A new lifetime applies to the next approval, and open sessions and certificates keep the one they were given. [Details](README.md#set-lifetimes-per-user)

```toml
[user_ttls."alice@example.com"]
session_ttl_seconds = 28800
tcp_cert_ttl_seconds = 3600
```

To match the pages to a product, set any of `title`, `logo`, and `background` under `[ui]`. `title` replaces "Shomei auth proxy" as the sign-in page's heading and tab title. `logo` is a PNG file of up to 1 MiB that replaces the seal on the sign-in page, the approval prompt, and the page icon. `background` is a color such as `#f4f1ea`; the text switches between light and dark to stay readable on it. The key prompt's own wording and the link to the source stay as they are.

For a custom WebAuthn client, `POST {}` as JSON to `/_shomei/api/auth/start`. A client that knows which enrolled key it holds can send `{"credential": "<credential ID, base64url>"}`: the challenge then lists that key and the others of its user, not every enrolled key. Pass the returned `publicKey` options to `navigator.credentials.get` after decoding the challenge and credential IDs. Serialize the result as WebAuthn JSON. Submit `{challenge_id, credential}` to `/_shomei/api/auth/finish` to create a session, or send that JSON as base64url without padding in `Authorization: Shomei <assertion>` on the intended upstream request. Each challenge can be used once. [WebAuthn helper](assets/webauthn.js)

Agents can obtain a one-use assertion with `shomei sign`. It approves any path on that host unless you pass `-X METHOD` and the full URL, which binds it to that one request and issues no session. The CLI prints what the touch approves. The following example calls a read endpoint and saves the returned cookie for later requests to the same gateway.

```sh
assertion="$(shomei sign)" && printf 'Authorization: Shomei %s\n' "$assertion" |
  (umask 077 && curl --fail-with-body -H @- -c local/session.txt "$SHOMEI_PROXY/status")
```

`-H @-` reads the header from standard input, because other users of the machine can read a command's arguments. Send every token this way. Pass `--cacert "$SHOMEI_CA_FILE"` to curl for a private CA. Session cookies belong to the issuing gateway process and expire on restart.

## Forward HTTP, HTTPS, and TCP

Set `forwarding = true` and configure `cidrs` and `ports` in each `[scopes.NAME]`. Optional `dns_suffixes` require a matching DNS name and resolved IP. All enrolled keys can approve all scopes. With one scope, omit `--scope`. With several, select `--scope NAME` when approving.

Set `allow_all = true` in place of CIDRs, DNS suffixes, and ports to allow all reachable destinations. TCP can use any port. The main HTTPS listener routes configured app hosts to their reverse upstreams and forwards other destinations. Set `http_forwarding = false` to disable HTTP forwarding. Plain HTTP checks `http_ports` when configured and defaults to port 80 for restricted scopes. HTTPS CONNECT checks `https_ports` (default 443). In a restricted scope, `ports` must list the port as well. Keep those ports limited to HTTPS services because the tunnel can carry any TCP protocol. Shomei refuses to forward to the address and port of a reverse HTTP upstream. It compares resolved addresses, so an upstream that is also reachable at another address or port is not covered. Keep applications that trust identity headers or per-request approvals out of every forward scope. [Example configuration](shomei.example.toml)

```sh
target=https://status.internal.example.com/
approval="$(shomei sign --proxy "$SHOMEI_PROXY" "$target")" &&
  printf 'Proxy-Authorization: Shomei %s\n' "$approval" |
  curl --proxy "$SHOMEI_PROXY" --proxy-header @- "$target"
```

Pass `--session` to issue a reusable forward session, and send it the same way as `Proxy-Authorization: Shomei-Session <token>`. Reverse browser WebAuthn uses cookies. For a private proxy CA, pass `--proxy-cacert "$SHOMEI_CA_FILE"` to curl.

Expose `tcp.public_port` (9443 by default) as raw TCP on the authorization hostname. Shomei verifies mTLS certificates on this listener.

```sh
shomei mtls --proxy "$SHOMEI_PROXY" --out ./fleet-cert
shomei connect --credentials ./fleet-cert --listen 127.0.0.1:15432 db.internal.example.com:5432
```

For SSH, run `shomei ssh --proxy "$SHOMEI_PROXY" --credentials ./fleet-cert ubuntu@host.internal.example.com`. Existing SSH host-key checks and user authentication apply. Options that Shomei sets, such as `ProxyCommand` and `HostKeyAlias`, take precedence over `--ssh-arg`. Omit `--credentials` to approve a new in-memory certificate with `connect` or `ssh`. `connect` listens on loopback, where any local process can use the port. Treat the exported directory as private. Active tunnels close on expiry or allowlist revocation.

## Proxy SSH

For named reverse targets, configure `[tcp_upstreams]` with client-facing `"host:port"` keys and private `"upstream:port"` values. They share the mTLS listener on `tcp.bind` (port 9443 by default) with scoped TCP and fixed relays. Run `shomei ssh user@host` for SSH or `shomei connect host:port` for any TCP client. A named route gets a certificate bound to that route.

Set a fixed private upstream and a client-facing SSH alias in `[tcp]`. Set `public_port` to the port clients can reach.

```toml
[tcp]
bind = "0.0.0.0:9443"
upstream = "sshd:22"
ssh_host = "deploy"
public_port = 9443
cert_ttl_seconds = 300
```

Expose port 9443 as raw TCP so Shomei can terminate mTLS. Keep the HTTPS authorization and mTLS listeners on the same hostname. Configure normal SSH user authentication on the upstream. Put its verified host key in the client’s known-hosts file under the `ssh_host` alias.

```sh
shomei ssh --proxy "$SHOMEI_PROXY" \
  --ssh-arg=-o --ssh-arg="UserKnownHostsFile=$HOME/.ssh/shomei_known_hosts" \
  --ssh-arg=-o --ssh-arg=StrictHostKeyChecking=yes ubuntu@deploy -- id -un
```

`shomei ssh` gets a short-lived client certificate after approval and starts OpenSSH through the relay. Omit the remote command for an interactive shell. To use `--proxy tls://gateway.example.com:9443` instead, pass `--auth-url "$SHOMEI_PROXY"` if the HTTPS port differs from 8443. The mTLS relay closes active connections at certificate expiry.

## Approve direct Tailscale SSH

Use a Premium or Enterprise tailnet. Run `shomei-server /etc/shomei/shomei.toml` on the gateway node with access to its `tailscaled` Unix socket. Bind `https_bind` to the node’s Tailscale IP, allow ingress to that port only via Tailscale, and use a TLS certificate for the gateway’s MagicDNS name. Run the service with permission to read the LocalAPI socket and the OAuth secret file. [Tailscale just-in-time access](https://tailscale.com/docs/features/tailscale-accessbot-jit)

Create a Tailscale OAuth client with the `devices:posture_attributes` write scope. Put the client secret in a file readable only by the service user. Set the following alongside the normal origin, TLS, state, and allowlist settings. For an approval-only gateway, omit `http_upstream` and `[tcp]`. Enroll keys for this gateway’s HTTPS origin.

```toml
[tailscale_ssh]
posture_attribute = "custom:shomei_ssh"
oauth_client_id = "your-oauth-client-id"
oauth_client_secret_file = "/etc/shomei/tailscale-oauth-secret"
socket = "/var/run/tailscale/tailscaled.sock"
ttl_seconds = 300
```

Enable Tailscale SSH on the target devices. Allow users to reach the approval endpoint and require the approval attribute on grants for TCP port 22. Include your existing device checks in the same posture definition as the approval assertion. Entries in `srcPosture` are alternatives. Keep the SSH `check` rule for login and re-authentication. [Tailscale posture rules](https://tailscale.com/docs/features/device-posture/postures-in-access-rules) · [Tailscale SSH policy](https://tailscale.com/docs/reference/syntax/policy-file#tailscale-ssh)

Choose the caller group and destination tags in tailnet policy. Replace `group:ops`, `tag:shomei`, and `tag:ssh` with your selectors. Match the custom attribute to `posture_attribute` and replace the auto-update check with your existing posture assertions.

```json
{
  "postures": {
    "posture:shomeiApproved": ["node:tsAutoUpdate == true", "custom:shomei_ssh == true"]
  },
  "grants": [
    { "src": ["group:ops"], "dst": ["tag:shomei"], "ip": ["tcp:8443"] },
    { "src": ["group:ops"], "dst": ["tag:ssh"], "ip": ["tcp:22"], "srcPosture": ["posture:shomeiApproved"] }
  ],
  "ssh": [
    { "action": "check", "src": ["group:ops"], "dst": ["tag:ssh"], "users": ["ubuntu"], "checkPeriod": "always" }
  ]
}
```

From the caller's Tailscale device, pass the destination as the SSH host. Shomei accepts MagicDNS names and tailnet IPs. `tailscale_ssh.target` limits which host a client may request. It does not limit where the approved device can connect. Tailnet policy does, so to approve one host only, require the posture attribute on that host's grant alone. Verify the SSH host key through your usual trusted channel.

```sh
shomei ssh --tailscale --proxy https://shomei.example.ts.net:8443 ubuntu@deploy.example.ts.net
```

People approve their own devices. Name each key's holder in the allowlist with `user::token`, where `user` is the login the person has on the tailnet, usually their email. The gateway asks `tailscaled` who owns the calling device and refuses a key whose entry names another user or no one. The comparison ignores ASCII case, as tailnet logins do. User names are case-sensitive everywhere else, so do not enroll two users whose names differ only in case: either could approve the other's devices.

With `--remote` the command prints a link and a code, and the approval comes from a key on another device that can reach the gateway, such as an NFC key at a phone. The gateway approves the device that ran the command, and only that device can collect the approval. The rules of a remote approval apply: the machine proves it holds the key's public identity, only the same user's keys approve, asking again from the same machine cancels its earlier link, and a link lasts five minutes.

An SDK caller that only wants the device approved, to connect with its own SSH client later, calls `approve_tailscale_ssh(None)`, or `remote_tailscale_approval` and `tailscale_ssh_with` for an approval from another device. The host is optional unless `tailscale_ssh.target` is set. Both approval calls return when the approval ends, in Unix seconds, so a caller that keeps it can skip the key until then.

After a successful YubiKey approval, Shomei sets the calling device's attribute for `ttl_seconds` (default 300, range 1 to 432000, which is 5 days) and starts OpenSSH directly to the requested destination. The approval applies to all matching tailnet grants during that window. Removing a YubiKey from the Shomei allowlist blocks new approvals. To revoke an approval early, remove the device's attribute in Tailscale. [Tailscale attribute expiry](https://tailscale.com/docs/features/tailscale-accessbot-jit#set-custom-posture-attributes-by-using-the-api)

## Use the Rust SDK

The `shomei` CLI is a front end for the `shomei-client` crate. Link the crate into a Rust service to enroll a key, approve access, and open tunnels without spawning the CLI. Every snippet below comes from one example that builds with the workspace. [Service example](crates/shomei-client/examples/service.rs) · [SDK source](crates/shomei-client/src/lib.rs)

Check these before you embed it.

- **A person approves every request.** Each approval needs a touch, and a YubiKey 5 also needs its PIN. Plan for one approval per session or certificate, and reuse that until it expires.
- **The key is local.** Attach exactly one supported YubiKey over USB to the machine that runs the service. On Linux the process needs `libudev.so.1` and permission to open the USB device.
- **Use Tokio's multi-threaded runtime.** Calls to the key block the thread, and the SDK panics on a current-thread runtime.
- **Match versions.** Use the `shomei-client` release with the same version as the gateway.

### Add the crate

Each release publishes `shomei-client` to crates.io under the release version. On Linux, building needs `libudev-dev` and `clang`. The SDK returns `anyhow` errors and re-exports `Result`, `Url`, `Authority`, `RootCertStore`, and `Zeroizing`. [shomei-client on crates.io](https://crates.io/crates/shomei-client)

```sh
cargo add shomei-client anyhow
cargo add tokio --features macros,rt-multi-thread,net,io-util,time
```

If Cargo reports that `rsa` has no `sha2` feature, your lockfile holds `rsa` 0.10.0, which a WebAuthn dependency does not accept yet. Run `cargo update -p rsa --precise 0.10.0-rc.19`. `cargo audit` reports that pre-release under RUSTSEC-2023-0071, a timing side channel in operations with an RSA private key. Shomei and its WebAuthn dependency use RSA only to verify signatures in attestation chains, never with a private key.

### Connect to a gateway

Implement `Prompt` to reach the person holding the key. The SDK never reads the terminal. It calls `approving` before each approval with the gateway origin and what the touch authorizes, `pin` for the FIDO2 PIN, and `touch` when the key starts waiting. Show the `approving` text to the operator, because it is their only description of what they are about to sign. Return `None` from `pin` to cancel. `new_pin` is called only when enrollment sets a first PIN.

```rust
use std::{path::Path, sync::Arc};
use shomei_client::{Client, KeyModel, Prompt, Result, Url, Zeroizing, trust_roots};

#[derive(Debug)]
struct Operator;

impl Prompt for Operator {
    fn approving(&self, origin: &str, purpose: &str) {
        eprintln!("{origin} asks to approve {purpose}");
    }

    fn pin(&self) -> Option<Zeroizing<String>> {
        // Each failed call with a wrong PIN spends one of the key's attempts.
        std::env::var("YUBIKEY_PIN").ok().map(Zeroizing::new)
    }

    fn new_pin(&self) -> Result<Zeroizing<String>> {
        anyhow::bail!("this service does not set PINs")
    }

    fn touch(&self, model: KeyModel) {
        eprintln!("Touch the {model:?} now");
    }
}

fn client(origin: Url, ca_file: Option<&Path>) -> Result<Client> {
    let roots = trust_roots(&origin, ca_file)?;
    Client::new(origin, roots, Arc::new(Operator))
}
```

A gateway lists every enrolled key in a challenge unless it is told who asks, and a YubiKey takes eight in one request. Call `client.with_identity(&identity)` with the identity this machine enrolled (`identity::load`): the gateway then lists that key and the others of the same user, however many keys it holds. Without it, signing fails once the gateway holds more than eight, with an error that says so.

Build the origin with `https_origin("https://gateway.example.com:8443")`. It must equal the gateway's `origin` setting, port included. `trust_roots` uses the PEM file you pass, or the public web roots when you pass none. Keep one `Client` per gateway. It is cheap to clone and can be shared across tasks.

### Enroll a key

Enroll once per YubiKey, then add the returned token to the gateway's allowlist. The identity file is public data, so it needs no secret storage. Set `set_pin: true` in `Enroll` for a key with no FIDO2 PIN. A service that only approves access can skip this and use a key enrolled with `shomei init`.

```rust
use shomei_client::{encode_identity, identity::{self, Enroll}};

async fn enroll(origin: &Url, identity_file: &Path) -> Result<String> {
    let prompt: Arc<dyn Prompt> = Arc::new(Operator);
    let enrolled = identity::enroll(origin, Enroll::default(), &prompt).await?;
    identity::save(identity_file, &enrolled)?;
    encode_identity(&enrolled)
}
```

`identity::save` never replaces an existing file. `identity::load` reads one back and verifies its attestation, and `identity::resolve_origin` returns the gateway origin recorded in it.

### Approve HTTP requests

`sign_http` returns a one-use assertion. Choose how much it covers with `HttpAccess`, and send its `token()` in the header shown. Each call is one touch, and a token works once.

| Access | Covers | Header |
| --- | --- | --- |
| `HttpAccess::Gateway` | Any path on the gateway's own upstream | `Authorization: Shomei <token>` |
| `HttpAccess::Destination { url, scope }` | Any path at a named reverse host, or the forward scope `url` falls in | `Authorization` for reverse, `Proxy-Authorization` for forward |
| `HttpAccess::Request { method, url }` | That method with the exact path and query of `url`. No session is issued | `Authorization: Shomei <token>` |
| `Client::forward_session(url, scope)` | Forward requests until `session_ttl_seconds` expires | `Proxy-Authorization: Shomei-Session <token>` |

```rust
use shomei_client::HttpAccess;

let site = client.sign_http(HttpAccess::Gateway).await?.token()?;

let deploy: Url = "https://deploy.example.com/api/deploy?env=prod".parse()?;
let request = HttpAccess::Request { method: "POST", url: &deploy };
let once = client.sign_http(request).await?.token()?;

let internal: Url = "http://reports.internal.example.com/today".parse()?;
let session = client.forward_session(&internal, None).await?;
```

To avoid a touch per request on a reverse site, send the assertion once, keep the session cookie from the response, and send that cookie until the gateway returns `401`. Use `HttpAccess::Request` for writes that must be approved one at a time. Pass a scope name when the gateway has more than one forward scope.

### Approve from a machine without the key

`Client::remote_approval` asks the gateway for a link, and needs no key on the machine. It takes the same `HttpAccess` as `sign_http`, and the public identity of the key that will approve, from `identity::load`. Show the person `url` and `check`. They open the link where the key is, compare the code and approve. `Client::remote_assertion` waits for that and returns a token to send where `Assertion::token` goes. It fails when the link expires, five minutes after it was made.

The SDK proves to the gateway that the machine holds that identity, so the identity file is what lets a machine ask on the person's behalf. It is not a secret, but the gateway never hands it out, and a credential ID alone opens no link. Asking again from the same machine cancels its earlier link. The SDK refuses a link that is not the gateway's own approval page, and a code the gateway would not make. Tell the person to approve only a link they started, and to check the code.

```rust
let identity = identity::load(&identity::default_path()?)?;
let approval = client.remote_approval(HttpAccess::Gateway, &identity).await?;
eprintln!("Open {} and check the code {}", approval.url, approval.check);
let token = client.remote_assertion(&approval).await?;
// Send as `Authorization: Shomei <token>`, once.
```

The gateway accepts the approval from that key, or from another key that the allowlist lists under the same user, and from no one else's. A `Prompt` is still required to build the `Client`, and is not called. Reverse HTTP only: a forward scope or a TCP certificate needs the key on the machine. [How it works](README.md#approve-from-another-device)

### Open TCP tunnels

`Client::tunnel` approves a short-lived mTLS certificate and returns a `Tunnel`. `Tunnel::open` returns a byte stream to a `HOST:PORT` destination in the forward scope or to a named TCP route. One approval serves every stream until `Tunnel::deadline`, which follows `tcp.cert_ttl_seconds` on the gateway. Open streams close then, so approve a new tunnel before the deadline for long-lived work.

```rust
use shomei_client::destination;

let target = destination("db.internal.example.com:5432")?;
let tunnel = client.tunnel(None, &target).await?;
let mut stream = tunnel.open(target).await?;
```

To approve in one process and connect from another, export the certificate. `Credentials::write` creates a private directory, and `Credentials::read` refuses a key that other users can read. Anyone with the directory has the access until it expires. `Tunnel::serve` bridges a local listener to one destination for clients that cannot use the stream directly. Bind that listener to loopback, because anything that can reach it gets the tunnel's access.

```rust
use shomei_client::Credentials;

shomei_client::check_output_dir(dir)?;
client.tcp_credentials(None, None).await?.write(dir)?;

// Later, with no YubiKey.
let tunnel = Credentials::read(dir)?.tunnel(client.roots().clone())?;
let listener = tokio::net::TcpListener::bind("127.0.0.1:15432").await?;
let target = destination("db.internal.example.com:5432")?;
tokio::select! {
    result = tunnel.serve(listener, target, |error| eprintln!("{error:#}")) => result?,
    _ = tokio::time::sleep_until(tunnel.deadline()) => {}
}
```

Use `Credentials::from_parts` with `certificate_pem` and `key_pem` to keep the certificate in your own secret store instead of a directory.

### Run SSH

`OpenSsh` runs the system `ssh` over a stream you give it. Get the stream from a tunnel for a forward destination or named route, or from `Client::ssh_relay` for the gateway's fixed relay. The SDK validates the `USER@HOST` destination and sets `ProxyCommand` and `HostKeyAlias`, which take precedence over your `args`. Host-key checking and SSH user authentication stay with OpenSSH, so pass your `UserKnownHostsFile` options in `args`.

```rust
use shomei_client::ssh::{self, OpenSsh};

let openssh = OpenSsh {
    destination: "ubuntu@host.internal.example.com".into(),
    args: vec!["-o".into(), "StrictHostKeyChecking=yes".into()],
    command: vec!["id".into(), "-un".into()],
};
let target = ssh::tunnel_target(openssh.host()?)?;
let stream = client.tunnel(None, &target).await?.open(target).await?;
let status = openssh.run_over(stream, &std::env::current_exe()?).await?;
```

OpenSSH reaches the stream by running `<helper> ssh-stdio <socket>`. Pass an installed `shomei` binary as the helper, or pass your own executable and handle that command at the top of `main`.

```rust
let mut args = std::env::args_os().skip(1);
if args.next().is_some_and(|arg| arg == "ssh-stdio") {
    return ssh::stdio(Path::new(&args.next().expect("socket path")));
}
```

For direct Tailscale SSH, call `Client::approve_tailscale_ssh(host)` and then `OpenSsh::run_tailscale`. No helper is involved.

### Handle failures

- A gateway refusal reads `gateway returned 403 Forbidden: No YubiKey is enrolled`, with the status and the gateway's message. `401` means the challenge expired or the key failed verification, for example after its removal from the allowlist. `429` means too many pending challenges from this address.
- A wrong PIN fails the call, and neither the SDK nor the CLI asks again. Do not retry with the same PIN: each wrong one spends an attempt, three in a row block the key until it is replugged, and eight block it until a reset that erases its FIDO2 credentials.
- Gateway calls time out after 15 seconds and a tunnel connection after 12. A touch that never comes fails the call, and the challenge expires after two minutes.
- A removed allowlist entry or a gateway restart invalidates sessions and certificates at once. Treat `401` or a closed tunnel as a signal to ask for a new approval, and do not retry in a loop that would prompt the operator repeatedly.
- The SDK checks that the gateway's WebAuthn relying party matches the origin you configured and fails otherwise. Do not work around that error.

### Map CLI commands to the SDK

| CLI | SDK |
| --- | --- |
| `init`, `get-id` | `identity::enroll`, `identity::save`, `identity::load`, `encode_identity` |
| `sign` | `Client::sign_http` with `HttpAccess::Gateway`, `Destination`, or `Request` |
| `sign --session` | `Client::forward_session` |
| `sign --remote` | `Client::remote_approval`, then `Client::remote_assertion` |
| `mtls` | `Client::tcp_credentials`, then `Credentials::write` |
| `connect` | `Client::tunnel` or `Credentials::tunnel`, then `Tunnel::open` or `Tunnel::serve` |
| `ssh` | `Client::tunnel` or `Client::ssh_relay`, then `ssh::OpenSsh::run_over` |
| `ssh --tailscale` | `Client::approve_tailscale_ssh`, then `ssh::OpenSsh::run_tailscale` |

## Post-quantum cryptography

- **Key exchange.** Every TLS listener supports X25519MLKEM768 and uses it when the client prefers it. The CLI and SDK offer it first, so their traffic recorded today stays private against a future quantum computer. Clients without it fall back to X25519 or P-256 and still connect. There is no setting to refuse the fallback. Current Chrome and Firefox use the hybrid group, and curl does when built against OpenSSL 3.5 or later.
- **mTLS client certificates.** The client CA, client keys, and CSRs use ML-DSA-65. The gateway rejects a CSR in any other algorithm, so run the same release of the CLI and the gateway. A TLS client other than `shomei` needs ML-DSA support to use an exported certificate, such as OpenSSL 3.5 or later.
- **Not post-quantum.** YubiKey approvals are ECDSA P-256 signatures, which the hardware requires. The gateway's server certificate uses whatever algorithm its CA issued, so a classical certificate can be forged by a quantum computer at the time of the attack. Recorded traffic does not help. To close that gap, install an ML-DSA certificate, as the bundled localhost demo does with ML-DSA-65 for both the CA and the server. Every client then needs ML-DSA support: the `shomei` CLI has it, and curl does when built against OpenSSL 3.5 or later.
- **SSH.** OpenSSH negotiates its own key exchange inside the relay, independent of Shomei.

## Verify the integration

- For HTTP, check that an unauthenticated API request returns `401` and a browser `GET` redirects to login. Approve one request and verify it reaches the intended upstream.
- For SSH, check that the upstream port is private and a plain SSH client fails against the mTLS port. Run `shomei ssh` with the enrolled key and confirm that the upstream returns the expected user.
