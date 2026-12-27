# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.3
Update your dependencies in `Cargo.toml`.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-webauthn = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-webauthn = "0.4"
```

## [0.3.0] - 2026-12-24

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The install lines and requirement lines in `README.md` and the guides name the current versions, and so do the guides' framework version mentions.

### Migration from 0.2

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-webauthn = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-webauthn = "0.3"
```

## [0.2.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.1

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-webauthn = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-webauthn = "0.2"
```


## [0.1.0] - 2026-12-14

### Added

- `WebAuthnConfig` and `WebAuthnConfigBuilder` validating canonical DNS `rp_id`, strict `https://` origins (with explicit `.allow_insecure_localhost()` opt-in for `http://localhost`), bounded challenge TTL (`30..=900` s), and store capacity (`1..=1_000_000`).
- `WebAuthnService` backed by `webauthn-rs` 0.6 supporting stateful and stateless passkey registration (`attestation: none` by default; validates challenge, origin, RP ID hash, UP/UV flags, and COSE public key structure without hardware provenance attestation) and targeted/discoverable authentication (verifying COSE public key signatures over `authData || SHA-256(clientDataJSON)` and signature counter/backup state), with `type == "public-key"`, same-origin `crossOrigin` / non-null `topOrigin` enforcement, and `VerifiedAssertion::apply_to` credential updates.
- `ChallengeId` (32-byte OS-CSPRNG unpadded base64url token with redacted `Debug`), `ChallengeStore` trait, and bounded `MemoryChallengeStore` enforcing atomic single-use consumption and expiration sweeps for stateful `begin_*`/`finish_*` ceremonies (stateless `*_stateless` callers own persistence, single-use removal, and expiry).
- Laravel for Rust 0.3 helpers (`laravel::WebAuthnJson`, `laravel::read_webauthn_json`, `laravel::challenge_json_response`, `laravel::error_response`, `laravel::register_webauthn_service`) behind the default `laravel` feature with incremental body capping (`DEFAULT_MAX_BODY_BYTES` = 64 KiB) and `Cache-Control: no-store`.
- Threat model (`design/threat-model.md`), standalone `fuzz/` crate with three libFuzzer targets (`finish_registration`, `finish_authentication`, `challenge_store`) and 18 committed synthetic seeds, and runnable `quickstart` and `laravel_route` examples.
