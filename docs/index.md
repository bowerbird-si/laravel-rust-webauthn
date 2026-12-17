# `laravel-rust-webauthn`

W3C WebAuthn and FIDO2 passkey registration and authentication backed by `webauthn-rs` for Laravel for Rust.

Community package, not affiliated with Laravel.

> **Community package.** Not affiliated with or endorsed by Laravel.

## What It Provides

- **Passkey registration & cryptographic assertion verification (`WebAuthnService`)**: delegates WebAuthn ceremonies to `webauthn-rs` 0.6 — registration validates challenge, origin, RP ID hash, UP/UV flags, and attested COSE public key structure (`attestation: none` by default; authenticator provenance is not verified), while authentication verifies the COSE public key signature and tracks signature counters and backup state. Both flows enforce `type == "public-key"` and same-origin (`crossOrigin` / `topOrigin`) checks with zero unverified fallback.
- **Atomic single-use challenge management for stateful flows (`ChallengeStore`, `MemoryChallengeStore`, `ChallengeId`)**: generates 32-byte OS-CSPRNG base64url challenge IDs with redacted `Debug` output, atomically consumes stateful challenges on first read, and enforces bounded TTL and capacity limits (stateless callers manage persistence, single-use removal, and expiry themselves).
- **Targeted and discoverable (usernameless) passkey flows**: supports both stateful ceremonies and stateless methods (`start_*_stateless`, `verify_*_stateless`, `identify_discoverable`) for custom Redis, SQL, or session storage.
- **Laravel for Rust 0.4 helpers (`laravel` module, default feature)**: provides the bounded `WebAuthnJson` extractor (`DEFAULT_MAX_BODY_BYTES` = 64 KiB), non-cacheable `challenge_json_response` / `error_response` builders (`Cache-Control: no-store`), and `register_webauthn_service` for `Inject<WebAuthnService<S>>`. Disable default features (`default-features = false`) for framework-free usage.

## Documentation

- [Getting Started](getting-started.md) — installation, relying-party setup, and Laravel 0.3 routes
- [Cookbook](cookbook.md) — discoverable passkeys, custom `ChallengeStore` backends, stateless ceremonies, and standalone usage
- [Security](security.md) — session binding, counter persistence, multi-process stores, and `SpoofMethods`
- [Troubleshooting](troubleshooting.md) — common configuration, origin, replay, and HTTP status issues
