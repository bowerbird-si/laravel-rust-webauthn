# Specification: `laravel-rust-webauthn`

## Purpose

`laravel-rust-webauthn` provides W3C WebAuthn / FIDO2 passkey registration and authentication for Laravel for Rust 0.3 applications and framework-free Rust services, backed by `webauthn-rs` 0.6.

Passkey registration validates the challenge, origin, RP ID SHA-256 hash, UP/UV flags, and attested COSE public key structure through `webauthn-rs` 0.6 (`attestation: none` by default, so hardware authenticator provenance is not verified). Authentication verifies the COSE public key signature over `authData || SHA-256(clientDataJSON)` alongside challenge, origin, RP ID hash, UP/UV flags, and signature counter/backup state. Both ceremonies enforce `response.type_ == "public-key"` and the same-origin policy (`crossOrigin != true` and no non-null `topOrigin` field). Stateful `begin_*`/`finish_*` flows enforce automatic single-use challenge consumption and expiry via `ChallengeStore`, whereas stateless callers own challenge persistence, single-use removal, and expiry checks. The crate exposes no unverified `clientDataJSON`-only verification fallback.

## Scope for v0.1.0

1. **Validated relying-party configuration (`WebAuthnConfig`, `WebAuthnConfigBuilder`)**
   - Enforces canonical lowercase DNS hostname syntax for `rp_id` (no IP literals, whitespace, or control characters).
   - Requires `https://` origins matching `rp_id` or a strict subdomain with empty userinfo, `/` path, and no query or fragment.
   - Permits `http://localhost` (with optional port) only when `rp_id == "localhost"` and `.allow_insecure_localhost()` is explicitly enabled.
   - Bounds challenge TTL (`30..=900` seconds, default `300`) and built-in store capacity (`1..=1_000_000`, default `10_000`).

2. **Atomic single-use challenge persistence (`ChallengeId`, `ChallengeStore`, `MemoryChallengeStore`)**
   - `ChallengeId`: opaque 32-byte OS-CSPRNG (`getrandom`) unpadded base64url token (43 characters), validated on parse and deserialization (`serde(try_from = "String")`), with redacted `Debug` output (`ChallengeId([REDACTED])`).
   - `ChallengeStore` trait (`Send + Sync`): `insert_*` and atomic single-use `take_*` methods for registrations (`StoredRegistration`), targeted authentications (`StoredAuthentication`), and discoverable authentications (`StoredDiscoverableAuthentication`).
   - `MemoryChallengeStore`: thread-safe shared in-process store enforcing a global entry cap across all ceremony types, sweeping expired entries before rejecting inserts (`ChallengeStoreFull`), refusing duplicate ID overwrites, and redacting secrets from `Debug`.

3. **Stateful and stateless passkey ceremonies (`WebAuthnService`)**
   - Stateful methods (`begin_registration` / `finish_registration`, `begin_authentication` / `finish_authentication`, `begin_discoverable_authentication` / `finish_discoverable_authentication`) atomically consume pending challenges on first read (even when verification fails), check exclusive expiration (`now >= expires_at`), and run full `webauthn-rs` verification.
   - Stateless methods (`start_*_stateless`, `verify_*_stateless`, `identify_discoverable`) let applications persist confidential ceremony state in external session/cache/database storage.
   - `VerifiedAssertion` exposes verified credential ID, counter, `needs_update()`, `user_verified()`, `backup_state()`, `backup_eligible()`, and `apply_to(&mut Passkey)`.
   - Re-exports core `webauthn-rs` protocol and credential types (`Passkey`, `CreationChallengeResponse`, `RegisterPublicKeyCredential`, `RequestChallengeResponse`, `PublicKeyCredential`, `AuthenticationResult`, `CredentialID`, `Url`, `Uuid`).

4. **Laravel for Rust 0.3 helpers (default `laravel` feature)**
   - `laravel::WebAuthnJson<T, MAX_BODY_BYTES>` extractor and `laravel::read_webauthn_json`: stream request bodies frame by frame up to an inclusive cap (default `DEFAULT_MAX_BODY_BYTES` = 64 KiB), rejecting HTTP trailers and stream errors (`400`) and oversized bodies (`413`).
   - `laravel::challenge_json_response`: returns `application/json` with `Cache-Control: no-store`.
   - `laravel::error_response`: maps `WebAuthnError` to generic non-cacheable JSON problem responses (`400`, `401`, `429`, `500`) without exposing internal details.
   - `laravel::register_webauthn_service`: registers `WebAuthnService<S>` as a container singleton for `Inject<WebAuthnService<S>>`.
   - Disabling default features (`default-features = false`) removes `laravel-rust` while retaining the full verifier and store.

## Explicit Non-Goals for v0.1.0

- Database schema or user-account persistence for stored `Passkey` records (applications own account storage and atomic counter updates).
- Session cookie management, CSRF middleware, or rate limiting (provided by the host Laravel application).
- Enterprise/MDS attestation CA trust-chain enforcement beyond `webauthn-rs`'s passkey ceremony defaults.
- Any unverified `clientDataJSON`-only decode or verification helper.
