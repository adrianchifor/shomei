# Shomei integration guide for agents

Use Shomei for HTTP authentication, forward HTTP/TCP access, an SSH relay, or direct Tailscale SSH approval. Keep reverse upstreams private. All enrolled YubiKeys authenticate as `shomei`. Ask the operator to complete PIN and touch prompts on the machine with the key.

## Set up the gateway

1. Run the gateway from `ghcr.io/adrianchifor/shomei:latest` on Linux amd64 or arm64. Set `SHOMEI_IMAGE` to pin a release tag or digest. [GitHub Packages](https://github.com/adrianchifor/shomei/pkgs/container/shomei)
2. Install the CLI on the machine with the YubiKey. [Binary releases](https://github.com/adrianchifor/shomei/releases)

   ```sh
   curl -fsSL https://raw.githubusercontent.com/adrianchifor/shomei/main/install.sh | sh
   ```

   The installer checks the download against the release's `SHA256SUMS`. When the GitHub CLI (`gh`) is installed and signed in, it also verifies that this repository's release workflow built the binary, and installs nothing if that fails. It places the CLI at `~/.local/bin/shomei`. Use that path if `shomei` is outside `PATH`. On Linux the CLI requires `libudev.so.1`. Release binaries are built on Ubuntu 24.04. On a distribution with an older glibc, build from source with `cargo build --release`.
3. Pick the HTTPS origin clients will use, including any nondefault port. It must use a DNS name. Install a certificate and private key for that hostname. Use the same value for the config’s `origin` and the client’s `SHOMEI_PROXY`. For local TLS and sample stacks, follow the [quickstart](README.md#quickstart).
4. Copy `shomei.example.toml` to `local/config/shomei.toml` and configure a reverse upstream, forward scope, or direct Tailscale SSH approval. [Example configuration](shomei.example.toml)
   - For forward-only, keep the HTTPS authorization listener and remove the reverse upstream settings.
   - Use absolute paths, because relative paths resolve against the gateway's working directory.
   - On Linux, `host.docker.internal` is the Docker bridge address, so bind a host upstream to that address and not to `0.0.0.0`.
5. On the gateway host, place the TLS files and the public allowlist from enrollment under `local/config`, and create `local/state`. Set `SHOMEI_UID` and `SHOMEI_GID` to a user that can read the config and write state. Run `docker compose up -d` after the files are in place. The supplied Compose file publishes listeners on loopback. For a native deployment, set the file paths and run `shomei serve path/to/shomei.toml`.

### Enroll a key

Run this on the operator’s machine. The default policy uses a supported YubiKey 5 Series key with firmware 5.7.4 or later, PIN, and touch.

```sh
export SHOMEI_PROXY=https://gateway.example.com:8443
shomei init
```

Use `--set-pin` for a YubiKey 5 with no FIDO2 PIN. For a localhost YubiKey 4 demo, use `--u2f` and set `allow_yubikey_4 = true` in the gateway config. For the bundled demo certificates, pass `--ca-file fixtures/localhost/ca.pem` to `sign`, `mtls`, `connect`, and `ssh`. For other localhost setups the CLI can use the public CA at `~/.shomei/localhost-ca.pem`.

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

Unauthenticated HTML `GET` requests redirect to the login page and return to the original path after approval. A website can also link to login directly. Use an absolute gateway URL when linking from a different origin.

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

Set `protected_session_ttl_seconds` on the gateway or HTTP upstream. Override it with `{ path = "/api/deploy", session_ttl_seconds = 0 }` in `protected_paths`. The default is `0` for a fresh approval each time. Positive TTLs, up to 3600 seconds, reuse approval for the same host, method, and rule. The overlay reuses approval in the tab. For curl, save the cookie with `-c local/session.txt` on the signed request and send it with `-b local/session.txt` afterward. Both expire on allowlist revocation or gateway restart. [Protected path configuration](README.md#protect-selected-endpoints)

For a custom WebAuthn client, `POST {}` as JSON to `/_shomei/api/auth/start`. Pass the returned `publicKey` options to `navigator.credentials.get` after decoding the challenge and credential IDs. Serialize the result as WebAuthn JSON. Submit `{challenge_id, credential}` to `/_shomei/api/auth/finish` to create a session, or send that JSON as base64url without padding in `Authorization: Shomei <assertion>` on the intended upstream request. Each challenge can be used once. [WebAuthn helper](assets/webauthn.js)

Agents can obtain a one-use assertion with `shomei sign`. It approves any path on that host unless you pass `-X METHOD` and the full URL, which binds it to that one request and issues no session. The CLI prints what the touch approves. The following example calls a read endpoint and saves the returned cookie for later requests to the same gateway.

```sh
assertion="$(shomei sign)" && curl --fail-with-body \
  -H "Authorization: Shomei $assertion" -c local/session.txt "$SHOMEI_PROXY/status"
```

Pass `--cacert "$SHOMEI_CA_FILE"` to curl for a private CA. Session cookies belong to the issuing gateway process and expire on restart.

## Forward HTTP, HTTPS, and TCP

Set `forwarding = true` and configure `cidrs` and `ports` in each `[scopes.NAME]`. Optional `dns_suffixes` require a matching DNS name and resolved IP. All enrolled keys can approve all scopes. With one scope, omit `--scope`. With several, select `--scope NAME` when approving.

Set `allow_all = true` in place of CIDRs, DNS suffixes, and ports to allow all reachable destinations. TCP can use any port. The main HTTPS listener routes configured app hosts to their reverse upstreams and forwards other destinations. Set `http_forwarding = false` to disable HTTP forwarding. Plain HTTP checks `http_ports` when configured and defaults to port 80 for restricted scopes. HTTPS CONNECT checks `https_ports` (default 443). In a restricted scope, `ports` must list the port as well. Keep those ports limited to HTTPS services because the tunnel can carry any TCP protocol. Keep deployment backends that require per-request approval outside unrestricted egress. [Example configuration](shomei.example.toml)

```sh
target=https://status.internal.example.com/
approval="$(shomei sign --proxy "$SHOMEI_PROXY" "$target")" &&
  curl --proxy "$SHOMEI_PROXY" \
    --proxy-header "Proxy-Authorization: Shomei $approval" \
    "$target"
```

Pass `--session` to issue a reusable forward session, and send it as `Proxy-Authorization: Shomei-Session <token>`. Reverse browser WebAuthn uses cookies. For a private proxy CA, pass `--proxy-cacert "$SHOMEI_CA_FILE"` to curl.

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

Use a Premium or Enterprise tailnet. Run `shomei serve /etc/shomei/shomei.toml` on the gateway node with access to its `tailscaled` Unix socket. Bind `https_bind` to the node’s Tailscale IP, allow ingress to that port only via Tailscale, and use a TLS certificate for the gateway’s MagicDNS name. Run the service with permission to read the LocalAPI socket and the OAuth secret file. [Tailscale just-in-time access](https://tailscale.com/docs/features/tailscale-accessbot-jit)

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

After a successful YubiKey approval, Shomei sets the calling device's attribute for `ttl_seconds` (default 300, range 1 to 3600) and starts OpenSSH directly to the requested destination. The approval applies to all matching tailnet grants during that window. Removing a YubiKey from the Shomei allowlist blocks new approvals. To revoke an approval early, remove the device's attribute in Tailscale. [Tailscale attribute expiry](https://tailscale.com/docs/features/tailscale-accessbot-jit#set-custom-posture-attributes-by-using-the-api)

## Post-quantum cryptography

- **Key exchange.** Every TLS listener and the CLI offer X25519MLKEM768 first, so traffic recorded today stays private against a future quantum computer. Clients without it fall back to X25519 or P-256 and still connect. There is no setting to refuse the fallback. Current Chrome and Firefox use the hybrid group, and curl does when built against OpenSSL 3.5 or later.
- **mTLS client certificates.** The client CA, client keys, and CSRs use ML-DSA-65. The gateway rejects a CSR in any other algorithm, so run the same release of the CLI and the gateway. A TLS client other than `shomei` needs ML-DSA support to use an exported certificate, such as OpenSSL 3.5 or later.
- **Not post-quantum.** YubiKey approvals are ECDSA P-256 signatures, which the hardware requires. The gateway's server certificate uses whatever algorithm its CA issued. Forging either takes a quantum computer at the time of the attack. Recorded traffic does not help.
- **SSH.** OpenSSH negotiates its own key exchange inside the relay, independent of Shomei.

## Verify the integration

- For HTTP, check that an unauthenticated API request returns `401` and a browser `GET` redirects to login. Approve one request and verify it reaches the intended upstream.
- For SSH, check that the upstream port is private and a plain SSH client fails against the mTLS port. Run `shomei ssh` with the enrolled key and confirm that the upstream returns the expected user.
