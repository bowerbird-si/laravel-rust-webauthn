# Security

`laravel-rust-webauthn` is a security-sensitive package (`security_sensitive = true`). Review the threat model in [design/threat-model.md](https://github.com/bowerbird-si/laravel-rust-webauthn/blob/main/design/threat-model.md) before deploying to production.

## Cryptographic and Ceremony Guarantees

- **Separate registration and assertion guarantees (via `webauthn-rs` 0.6):** Passkey registration validates the challenge, origin, RP ID SHA-256 hash, UP/UV flags, and attested COSE public key structure; because `start_passkey_registration` requests `attestation: none`, it accepts empty attestation statements and does not verify hardware authenticator provenance. Authentication verifies the COSE public key signature over `authData || SHA-256(clientDataJSON)` together with challenge, origin, RP ID hash, UP/UV flags, and signature counter/backup state. There is no unverified `clientDataJSON`-only fallback.
- **Defense-in-depth wrapper checks:** `WebAuthnService` enforces `response.type_ == "public-key"`, rejects `crossOrigin == true`, and rejects any non-null `topOrigin` field (WebAuthn Level 3 same-origin policy) on both registration and authentication, and checks `user_id` against `response.get_user_unique_id()` when both are present.
- **Atomic single-use challenges (stateful API):** `ChallengeId` uses 32 OS-CSPRNG bytes (`getrandom`) with redacted `Debug` output (`ChallengeId([REDACTED])`). Stateful `finish_*` methods atomically remove pending challenges before checking expiry or verifying credentials, preventing replay after either success or failure; callers using `*_stateless` methods must enforce single-use removal and expiration in their own storage layer.
- **Strict origin and TTL validation:** `WebAuthnConfigBuilder` requires canonical lowercase DNS hostnames and `https://` origins (permitting `http://localhost` only via `.allow_insecure_localhost()`), bounds challenge TTL to `30..=900` seconds, and caps `MemoryChallengeStore` entries to prevent unbounded memory growth.
- **Bounded, non-cacheable Laravel helpers:** `WebAuthnJson` and `read_webauthn_json` stream request frames incrementally up to an inclusive cap (default 64 KiB), reject HTTP trailers and read errors, and `challenge_json_response` / `error_response` emit `Cache-Control: no-store` with generic error messages.

## Application Responsibilities

1. **Bind `ChallengeId` to the initiating browser session:** Store `challenge_id` in the authenticated enrollment session (registration) or pre-login browser session (authentication) rather than accepting an unbound challenge ID from an untrusted client alone. Enforce CSRF protection and rate limiting on WebAuthn endpoints.
2. **Persist updated passkeys and enforce monotonic counters in a transaction:** After `finish_authentication` or `finish_discoverable_authentication`, call `assertion.apply_to(&mut passkey)` and commit the updated credential in a database transaction that checks any non-zero signature counter increased monotonically before issuing a login session.
3. **Use a shared atomic `ChallengeStore` across multiple processes:** `MemoryChallengeStore` is in-process only. Multi-instance deployments must implement `ChallengeStore` on a shared atomic backend (such as Redis `GETDEL` or a SQL `DELETE ... RETURNING` transaction) or use the stateless methods with encrypted server-side sessions.
4. **Remove global `SpoofMethods` in Laravel when bounding form requests:** Laravel 0.3's global `SpoofMethods` middleware can read form-encoded `POST` bodies before route extractors run. Call `middleware.global.remove::<SpoofMethods>()` inside `Application::configure().with_middleware(...)` if `WebAuthnJson`'s byte cap must cover form-typed requests.
5. **Keep host clocks NTP-synchronized:** Challenge expiration uses `SystemTime::now()` by default.

## Vulnerability Reporting

See [SECURITY.md](https://github.com/bowerbird-si/laravel-rust-webauthn/blob/main/SECURITY.md) for responsible disclosure instructions.
