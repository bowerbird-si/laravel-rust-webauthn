# laravel-rust-webauthn

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-rust-webauthn/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-rust-webauthn/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![crates.io](https://img.shields.io/crates/v/laravel-rust-webauthn?style=flat&logo=rust&label=crates.io)](https://crates.io/crates/laravel-rust-webauthn) [![docs.rs](https://img.shields.io/docsrs/laravel-rust-webauthn?style=flat&logo=docsdotrs&label=docs.rs)](https://docs.rs/laravel-rust-webauthn) [![MSRV 1.99](https://img.shields.io/badge/MSRV-1.99-blue?style=flat&logo=rust)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

W3C WebAuthn and FIDO2 passkey registration and authentication backed by `webauthn-rs` 0.6 for Laravel for Rust.

Passkey registration validates the challenge, origin, RP ID SHA-256 hash, UP/UV flags, credential type, same-origin policy (`crossOrigin` / `topOrigin`), and attested COSE public key structure (`attestation: none` by default, so hardware authenticator provenance is not asserted). Authentication verifies the COSE public key signature over `authData || SHA-256(clientDataJSON)` alongside challenge, origin, RP ID hash, UP/UV flags, same-origin policy, and signature counter/backup state. Stateful `begin_*`/`finish_*` methods atomically consume single-use challenges via `ChallengeStore`, whereas `*_stateless` callers own persistence, single-use removal, and expiry. There is no unverified `clientDataJSON`-only fallback.

## Quick start

> **Production note:** The route sketch below omits user authentication, browser-session binding of `challenge_id`, and database persistence. Before deploying, authenticate registration endpoints, bind `challenge_id` to the initiating browser session, and persist passkeys and updated counters in a database transaction; see [Security](https://github.com/bowerbird-si/laravel-rust-webauthn/blob/main/docs/security.md).

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-webauthn = "0.3"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
```

```rust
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
struct FinishRegistration {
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
    let user_id = Uuid::new_v4();
    match service.begin_registration(user_id, "alice", "Alice", None) {
        Ok(start) => challenge_json_response(&start),
        Err(error) => error_response(&error),
    }
}

async fn finish_registration(
    service: Inject<WebAuthnService>,
    WebAuthnJson(payload): WebAuthnJson<FinishRegistration>,
) -> Response {
    match service.finish_registration(&payload.challenge_id, &payload.credential) {
        Ok(_registered) => challenge_json_response(&serde_json::json!({ "registered": true })),
        Err(error) => error_response(&error),
    }
}
```

See [`crates/laravel-rust-webauthn/examples/laravel_route.rs`](https://github.com/bowerbird-si/laravel-rust-webauthn/blob/main/crates/laravel-rust-webauthn/examples/laravel_route.rs) and the standalone end-to-end passkey walkthrough in [`crates/laravel-rust-webauthn/examples/quickstart.rs`](https://github.com/bowerbird-si/laravel-rust-webauthn/blob/main/crates/laravel-rust-webauthn/examples/quickstart.rs); CI builds and runs both examples.

For framework-free usage without `laravel-rust`:

```toml
[dependencies]
laravel-rust-webauthn = { version = "0.3", default-features = false }
```

## Documentation

- [Getting Started](https://github.com/bowerbird-si/laravel-rust-webauthn/blob/main/docs/getting-started.md) — installation, relying-party setup, and Laravel 0.5 routes
- [Cookbook](https://github.com/bowerbird-si/laravel-rust-webauthn/blob/main/docs/cookbook.md) — discoverable passkeys, stateless ceremonies, custom body caps, and standalone usage
- [Security](https://github.com/bowerbird-si/laravel-rust-webauthn/blob/main/docs/security.md) — session binding, counter updates, multi-process stores, and `SpoofMethods`
- [Threat Model](https://github.com/bowerbird-si/laravel-rust-webauthn/blob/main/design/threat-model.md) — assets, controls, and fuzzing targets
- [Troubleshooting](https://github.com/bowerbird-si/laravel-rust-webauthn/blob/main/docs/troubleshooting.md) — common configuration, replay, and HTTP status issues

## Compatibility

<!-- kit:compatibility -->
| Crate | Framework | Lowest supported | Latest tested | MSRV |
| --- | --- | --- | --- | --- |
| `laravel-rust-webauthn` | `laravel-rust` 0.5 | 0.5.0 | 0.5.0 | 1.99 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
18 tests · 3 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-go-webauthn`](https://github.com/bowerbird-si/laravel-go-webauthn): the Go version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](https://github.com/bowerbird-si/laravel-rust-webauthn/blob/main/CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Built for Laravel for Rust on top of `webauthn-rs`.

## Status and licence

Maintenance status: active. MIT licensed, see [LICENSE](LICENSE).

Community package, not affiliated with Laravel.
