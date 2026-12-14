# Getting Started

## Requirements

- Rust **1.99** or newer (edition 2024)
- Laravel for Rust **0.3** (enabled by default via the `laravel` feature; disable with `default-features = false` for standalone use)

## Installation

The Laravel route example below assumes an existing Laravel for Rust 0.3 application with `laravel-rust`, `serde` (`derive`), and `serde_json` in `Cargo.toml`. Add `laravel-rust-webauthn` alongside them:

```bash
cargo add laravel-rust-webauthn
```

For framework-free usage without `laravel-rust`:

```bash
cargo add laravel-rust-webauthn --no-default-features
```

## Configure `WebAuthnService` and Laravel Routes

Configure your canonical lowercase DNS `rp_id` and `https://` origin, register `WebAuthnService` in Laravel's container, and extract bounded WebAuthn JSON responses with `WebAuthnJson`.

In production, authenticate registration endpoints, bind `challenge_id` to the initiating browser session, and persist passkeys and updated counters in your database before issuing a login session:

```rust,no_run
use laravel::{
    Application,
    container::Inject,
    http::{Response, middleware::SpoofMethods},
};
use laravel_rust_webauthn::{
    ChallengeId, RegisterPublicKeyCredential, Url, Uuid, WebAuthnConfig, WebAuthnService,
    laravel::{WebAuthnJson, challenge_json_response, error_response, register_webauthn_service},
};
use serde::Deserialize;

#[derive(Deserialize)]
struct FinishRegistrationRequest {
    challenge_id: ChallengeId,
    credential: RegisterPublicKeyCredential,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = WebAuthnConfig::builder("example.com", Url::parse("https://example.com")?)
        .with_rp_name("Example")
        .build()?;
    let service = WebAuthnService::new(config)?;

    let _app = Application::configure()
        .with_services(move |services| register_webauthn_service(services, service))
        .with_middleware(|middleware, _| {
            middleware.global.remove::<SpoofMethods>();
        })
        .with_routing(|routing, _| {
            routing.routes(|router| {
                router.post("/webauthn/register/start", start_registration);
                router.post("/webauthn/register/finish", finish_registration);
            });
        })
        .try_create()?;

    Ok(())
}

async fn start_registration(service: Inject<WebAuthnService>) -> Response {
    // Replace with the authenticated account's stable WebAuthn user handle UUID.
    let user_id = Uuid::new_v4();
    match service.begin_registration(user_id, "alice", "Alice", None) {
        Ok(start) => challenge_json_response(&start),
        Err(error) => error_response(&error),
    }
}

async fn finish_registration(
    service: Inject<WebAuthnService>,
    WebAuthnJson(payload): WebAuthnJson<FinishRegistrationRequest>,
) -> Response {
    match service.finish_registration(&payload.challenge_id, &payload.credential) {
        Ok(registered) => {
            // Persist `registered.passkey` under `registered.user_id` before returning.
            let _ = registered.passkey;
            challenge_json_response(&serde_json::json!({ "registered": true }))
        }
        Err(error) => error_response(&error),
    }
}
```

## Local Development on `localhost`

For local development over plain HTTP, opt in explicitly with `.allow_insecure_localhost()` (WebAuthn requires the DNS hostname `localhost`, not `127.0.0.1`):

```rust
use laravel_rust_webauthn::{Url, WebAuthnConfig};

let config = WebAuthnConfig::builder("localhost", Url::parse("http://localhost:3000")?)
    .allow_insecure_localhost()
    .build()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Next Steps

- Explore discoverable authentication, custom stores, and stateless flows in the [Cookbook](cookbook.md).
- Review session binding, counter updates, and `SpoofMethods` in [Security](security.md).
