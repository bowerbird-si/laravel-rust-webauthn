# Troubleshooting

## `WebAuthnError::InvalidConfig` when building `WebAuthnConfig`

- **`rp_id` must be a canonical lowercase DNS hostname** (`example.com`, `localhost`), not an IP address like `127.0.0.1`, an uppercase domain, or a URL with a scheme.
- **`rp_origin` must use `https://`** with no path, query, fragment, or userinfo, and its host must match `rp_id` or a subdomain of `rp_id`. For local development on `http://localhost:<port>`, set `rp_id` to `"localhost"` and call `.allow_insecure_localhost()`.
- **Challenge TTL** must be between `30` and `900` seconds inclusive, and **`max_pending_challenges`** must be between `1` and `1_000_000` inclusive.

## `WebAuthnError::ChallengeNotFound` on completion

- Challenges are strictly **single-use** and are atomically consumed on the first `finish_*` attempt (even if the first attempt fails). Start a new ceremony before retrying.
- A registration challenge cannot be consumed by `finish_authentication` or `finish_discoverable_authentication`, and vice versa.
- In multi-process deployments, `MemoryChallengeStore` does not share state across processes; implement `ChallengeStore` on Redis or SQL.

## `WebAuthnError::ChallengeExpired`

The ceremony exceeded `challenge_ttl` (default 300 seconds) or host clocks drifted across instances. Verify NTP synchronization and issue a fresh challenge.

## `WebAuthnError::ChallengeStoreFull` (`429 Too Many Requests`)

`MemoryChallengeStore` reached `max_pending_challenges` with unexpired entries even after sweeping expired records. Apply rate limiting on `/start` endpoints or increase `.with_max_pending_challenges(...)`.

## `400 Bad Request`, `401 Unauthorized`, or `413 Payload Too Large` on Laravel routes

- `400 Bad Request`: invalid JSON body, HTTP trailers or body read error, invalid `ChallengeId` format, or invalid username/display name.
- `401 Unauthorized`: challenge missing/replayed/expired, unknown discoverable credential, missing user credentials, or cryptographic verification failure (origin, RP ID hash, signature, flags, `crossOrigin`, or counter mismatch).
- `413 Payload Too Large`: request body exceeded `WebAuthnJson`'s byte cap (`DEFAULT_MAX_BODY_BYTES` = 64 KiB by default).
