# shomei-client

Client SDK for a [Shomei](https://github.com/adrianchifor/shomei) gateway, an authentication proxy for HTTP and TCP backed by hardware-attested YubiKeys.

The `shomei` CLI is a front end for this crate. Link it to enroll a YubiKey, approve HTTP access, obtain short-lived mTLS certificates, and open TCP and SSH tunnels from your own Rust service. The YubiKey must be attached to the machine that runs it.

```rust
use std::sync::Arc;
use shomei_client::{Client, HttpAccess, Prompt};

async fn approve(prompt: Arc<dyn Prompt>) -> anyhow::Result<String> {
    let origin = shomei_client::https_origin("https://gateway.example.com:8443")?;
    let roots = shomei_client::trust_roots(&origin, None)?;
    let client = Client::new(origin, roots, prompt)?;
    // Send as `Authorization: Shomei <token>`.
    client.sign_http(HttpAccess::Gateway).await?.token()
}
```

A gateway lists every enrolled key in a challenge unless it is told who asks, and a YubiKey takes eight in one request. Name the key this machine enrolled with `client.with_identity(&identity)`, where `identity` comes from `shomei_client::identity::load`: the gateway then lists that key and the others of the same user, so any of that person's keys can answer, however many keys the gateway holds. Without it, signing fails once the gateway holds more than eight.

Implement `Prompt` to ask for the PIN and announce the touch. Calls to the key block, so use Tokio's multi-threaded runtime. On Linux, building needs `libudev-dev` and `clang`.

Use the same release of this crate and the gateway. [Integration guide](https://github.com/adrianchifor/shomei/blob/main/AGENTS.md#use-the-rust-sdk)
