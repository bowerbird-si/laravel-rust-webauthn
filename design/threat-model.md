# Threat Model

`laravel-rust-webauthn` is a security-sensitive crate (`security_sensitive = true`) sitting on the authentication boundary between untrusted browser WebAuthn payloads and application login / passkey enrollment state.

## Assets

- Integrity and authenticity of passkey registrations (`RegisteredPasskey`) and authentication assertions (`VerifiedAssertion`).
- Confidentiality and single-use integrity of pending ceremony challenges (`ChallengeId`, `StoredRegistration`, `StoredAuthentication`, `StoredDiscoverableAuthentication`).
- Availability of challenge storage and HTTP WebAuthn endpoints under untrusted traffic.

## Threats and Implemented Controls

1. **Forged credentials, unverified assertions, or cross-origin iframe abuse (`crossOrigin` / `topOrigin`)**
   - *Control:* The crate exposes no unverified `clientDataJSON`-only verification helper. `WebAuthnService` (`crates/laravel-rust-webauthn/src/service.rs`) delegates registration and assertion validation to `webauthn-rs` 0.6: registration validates challenge binding, origin, RP ID SHA-256 hash, authenticator flags (UP/UV), and attested COSE public key structure (`attestation: none` by default, so empty attestation statements are permitted and hardware authenticator provenance is not asserted); authentication cryptographically verifies the COSE public key signature over `authData || SHA-256(clientDataJSON)` alongside challenge, origin, RP ID hash, UP/UV flags, and counter/backup checks.
   - *Control:* `verify_registration_stateless` and `verified_assertion` (covering both targeted and discoverable assertions) enforce `response.type_ == "public-key"` and call `check_same_origin_client_data` after `webauthn-rs` verification to reject `crossOrigin == true` and any non-null `topOrigin` field (WebAuthn Level 3 same-origin policy).
   - *Control:* `verify_authentication_stateless` rejects assertions whose `response.get_user_unique_id()` disagrees with the expected `user_id` when both are present. `verify_discoverable_stateless` requires caller lookup to match both `(user_id, credential_id)` before cryptographic verification.

2. **Challenge replay, guessing, cross-ceremony confusion, or expiration bypass**
   - *Control:* `ChallengeId::generate` (`crates/laravel-rust-webauthn/src/store.rs`) draws 32 random bytes from the OS CSPRNG (`getrandom::fill`) and encodes them as canonical 43-character unpadded base64url. `ChallengeId::validate` enforces exact length and canonical decoding on both `FromStr` and `serde(try_from = "String")`.
   - *Control:* Stateful `finish_registration`, `finish_authentication`, and `finish_discoverable_authentication` call `ChallengeStore::take_*` first so the pending record is atomically removed on the first attempt regardless of whether expiry or cryptographic verification succeeds; callers using `*_stateless` methods must enforce single-use removal and expiration in their own storage layer. `MemoryChallengeStore` separates ceremony variants (`Registration`, `Authentication`, `Discoverable`) so a challenge from one ceremony cannot complete another, and rejects duplicate ID overwrites.
   - *Control:* `require_fresh` enforces exclusive expiration (`now >= expires_at` returns `ChallengeExpired`), and `MemoryChallengeStore::insert` rejects already-expired records (`expires_at <= now`).

3. **Insecure origin or relying-party misconfiguration**
   - *Control:* `WebAuthnConfigBuilder::build` (`crates/laravel-rust-webauthn/src/config.rs`) requires canonical lowercase DNS hostnames (`<= 253` chars, labels `1..=63` chars, no leading/trailing `-`, no IP literals), requires `https://` origins matching `rp_id` or a strict subdomain with empty userinfo, `/` path, and no query or fragment, allows `http://localhost` only when `rp_id == "localhost"` and `.allow_insecure_localhost()` is explicitly opted in, requires `https://` on all `with_allowed_sub_origin` entries, and bounds challenge TTL (`30..=900` s) and built-in store capacity (`1..=1_000_000`).

4. **Memory exhaustion on challenge storage or HTTP JSON bodies**
   - *Control:* `MemoryChallengeStore` enforces a hard `max_entries` cap shared across all ceremony types, sweeping expired entries when at capacity and returning `WebAuthnError::ChallengeStoreFull` if still full.
   - *Control:* `laravel::read_webauthn_json` and `laravel::WebAuthnJson` (`crates/laravel-rust-webauthn/src/laravel.rs`) read request bodies frame by frame up to an inclusive cap (default `DEFAULT_MAX_BODY_BYTES` = 64 KiB) without arithmetic underflow, rejecting HTTP trailers and stream errors (`400`) even after valid JSON and oversized payloads (`413`).

5. **Secret leakage via logs, HTTP caching, or error messages**
   - *Control:* `ChallengeId::fmt` always renders `ChallengeId([REDACTED])`; `MemoryChallengeStore::fmt` outputs only entry count and `max_entries`; `WebAuthnService::fmt` outputs only `challenge_ttl_secs` (`finish_non_exhaustive`); `WebAuthnError::Display` messages are static generic strings.
   - *Control:* `laravel::challenge_json_response` and `laravel::error_response` set `Cache-Control: no-store` and `Content-Type: application/json`, mapping errors to generic JSON problem responses (`400`, `401`, `429`, `500`) with no internal cryptographic details.

6. **Memory safety and panic freedom**
   - *Control:* The workspace sets `unsafe_code = "forbid"`, `missing_docs = "deny"`, `clippy::unwrap_used = "deny"`, and `clippy::expect_used = "deny"`. Production library sources contain no explicit `unwrap()`, `expect()`, or `panic!()` calls.

## Fuzzing Coverage

The standalone `fuzz/` crate provides three libFuzzer targets (`fuzz/support/mod.rs` holds shared fixture setup outside `fuzz_targets/`) backed by 18 committed synthetic corpus files (six per target in `fuzz/corpus/<target>/seed_01` through `seed_06`):

- `finish_registration` (`fuzz/fuzz_targets/finish_registration.rs`): parses arbitrary bytes as `RegisterPublicKeyCredential` JSON and checks parity between `finish_registration` and `verify_registration_stateless` plus single-use consumption (`ChallengeNotFound` on immediate replay).
- `finish_authentication` (`fuzz/fuzz_targets/finish_authentication.rs`): parses arbitrary bytes as `PublicKeyCredential` JSON and exercises `finish_authentication`, `identify_discoverable`, `finish_discoverable_authentication`, and single-use consumption on both targeted and discoverable flows.
- `challenge_store` (`fuzz/fuzz_targets/challenge_store.rs`): extracts three raw `u64` timestamps (`now`, `expires`, `later`) directly from the leading 24 raw bytes before UTF-8 decoding the remainder, asserting `MemoryChallengeStore` expiry, capacity, sweep, and single-use invariants alongside `ChallengeId::from_str` and `WebAuthnConfigBuilder::build`.

## Application Responsibilities and Explicit Limitations

- **Bind `ChallengeId` to the browser session:** Do not treat `ChallengeId` as a bearer token independent of the user's session; store it in the authenticated enrollment session (for registration) or pre-login browser session (for authentication) and enforce CSRF protection and rate limiting on WebAuthn routes.
- **Persist credential updates atomically:** After `finish_authentication` / `finish_discoverable_authentication`, call `assertion.apply_to(&mut passkey)` and persist the updated `Passkey` (and enforce monotonic non-zero signature counters in a database transaction) before issuing a login session to prevent concurrent-assertion counter races and detect cloned authenticators.
- **Shared atomic store for multi-process deployments:** `MemoryChallengeStore` is in-process only. Multi-process or horizontally scaled deployments must implement `ChallengeStore` on a shared atomic backend (such as Redis `GETDEL` or a SQL `DELETE ... RETURNING` transaction) or use the stateless methods with encrypted server-side session storage.
- **Global `SpoofMethods` middleware in Laravel:** Laravel 0.3's global `SpoofMethods` middleware can read form-encoded `POST` bodies before route extractors run. Remove `SpoofMethods` via `middleware.global.remove::<SpoofMethods>()` if `WebAuthnJson`'s byte cap must also govern requests sent with a form content type.
- **Host clock accuracy:** Challenge expiration uses `SystemTime::now()` by default; keep host clocks NTP-synchronized across instances.
