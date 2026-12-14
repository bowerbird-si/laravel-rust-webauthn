# 0001: Delegate WebAuthn Cryptography to `webauthn-rs` 0.6 with Atomic Single-Use Challenge Storage

- **Status:** Accepted
- **Date:** 2026-12-14

## Context

W3C WebAuthn registration and authentication require CBOR attestation parsing, COSE public key decoding, RP ID SHA-256 verification, authenticator flags validation, signature verification across supported algorithms, and signature-counter / backup-state tracking. Checking only `clientDataJSON` leaves applications vulnerable to forged credentials and replayed assertions.

## Decision

1. **Back all ceremonies with `webauthn-rs` 0.6 (`default-features = false`, features `["conditional-ui", "danger-allow-state-serialisation"]`)**:
   - Uses pure-Rust cryptography (`crypto-glue` / `p256 0.14` / `crypto-bigint 0.7`) with zero OpenSSL system dependency and zero `cargo deny` advisories on Rust 1.99.
   - Enables serializable ceremony state so applications can implement `ChallengeStore` on Redis, SQL, or encrypted sessions in multi-process deployments.
2. **Layer defense-in-depth wrapper checks**:
   - Enforce `response.type_ == "public-key"` on registration and assertion completions.
   - Enforce `crossOrigin != true` on assertions after `webauthn-rs` verifies the cryptographic signature over `clientDataJSON` (covering an omission in `webauthn-rs` 0.6.3 where `crossOrigin` is checked on registration only).
   - Verify that a supplied `user_id` matches `response.get_user_unique_id()` when both are present during targeted authentication.
   - Restrict origins strictly to HTTPS (allowing `http://localhost` only via explicit `.allow_insecure_localhost()` when `rp_id == "localhost"`).
3. **Require atomic single-use challenge consumption**:
   - `ChallengeStore::take_*` removes pending ceremony state before expiry checks and cryptographic verification so failed or succeeded challenges can never be replayed.
   - `ChallengeId` is generated from 32 OS-CSPRNG bytes (`getrandom`), validated strictly on parse/deserialization, and redacted from `Debug`.
4. **Provide bounded, non-cacheable Laravel 0.3 helpers behind the default `laravel` feature**:
   - `WebAuthnJson` / `read_webauthn_json` stream request frames up to an inclusive cap (default 64 KiB) and reject trailers and read errors.
   - All challenge and error responses carry `Cache-Control: no-store` and generic error bodies.

## Consequences

- Full W3C WebAuthn cryptographic verification works out of the box on Rust 1.99 with or without Laravel.
- Multi-process deployments must supply a shared atomic `ChallengeStore` (rather than the default in-process `MemoryChallengeStore`) and bind `ChallengeId` to the initiating browser session.
