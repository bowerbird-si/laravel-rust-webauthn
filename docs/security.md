# Security

`laravel-rust-webauthn` is a security-sensitive package (`security_sensitive = true`). Review the threat model in [design/threat-model.md](https://github.com/bowerbird-si/laravel-rust-webauthn/blob/main/design/threat-model.md) before deploying to production.

## Cryptographic and Ceremony Guarantees

- **Full `webauthn-rs` verification:** Every registration and assertion completion runs full W3C WebAuthn cryptographic verification (origin, RP ID SHA-256 hash, challenge binding, UP/UV flags, COSE key signature, and counter/backup checks) via `webauthn-rs` 0.6. There is no unverified `clientDataJSON`-only fallback.
- **Defense-in-depth wrapper checks:** `WebAuthnService` enforces `response.type_ == "public-key"` on both registration and authentication, rejects `crossOrigin == true` on assertions after cryptographic signature verification, and checks `user_id` against `response.get_user_unique_id()` when both are present.
- **Atomic single-use challenges:** `ChallengeId` uses 32 OS-CSPRNG bytes (`getrandom`) with redacted `Debug` output (`ChallengeId([REDACTED])`). Stateful `finish_*` methods atomically remove pending challenges before checking expiry or verifying credentials, preventing replay after either success or failure.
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
