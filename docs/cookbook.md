# Cookbook

## Authenticate a Known User and Persist Counter Updates

Pass the user's stored `Passkey` slice to `begin_authentication`, verify the browser's `PublicKeyCredential`, apply any credential update, and persist it before starting a session:

```rust
use laravel_rust_webauthn::{
    ChallengeId, Passkey, PublicKeyCredential, Uuid, VerifiedAssertion, WebAuthnError,
    WebAuthnService,
};

fn complete_login(
    service: &WebAuthnService,
    challenge_id: &ChallengeId,
    credential: &PublicKeyCredential,
    stored_passkey: &mut Passkey,
) -> Result<VerifiedAssertion, WebAuthnError> {
    let assertion = service.finish_authentication(challenge_id, credential)?;
    if assertion.apply_to(stored_passkey).is_none() {
        return Err(WebAuthnError::VerificationFailed);
    }
    // Persist `stored_passkey` in a database transaction before creating the login session.
    Ok(assertion)
}
```

## Discoverable (Usernameless) Passkey Sign-In

Start a discoverable ceremony without asking for a username, then resolve the `(user_id, credential_id)` pair from your database inside `finish_discoverable_authentication`:

```rust
use laravel_rust_webauthn::{
    AuthenticationStart, ChallengeId, CredentialID, Passkey, PublicKeyCredential, Uuid,
    VerifiedAssertion, WebAuthnError, WebAuthnService,
};

fn start_passkey_autofill(service: &WebAuthnService) -> Result<AuthenticationStart, WebAuthnError> {
    service.begin_discoverable_authentication()
}

fn finish_passkey_autofill(
    service: &WebAuthnService,
    challenge_id: &ChallengeId,
    credential: &PublicKeyCredential,
    lookup: impl FnOnce(Uuid, &CredentialID) -> Option<Passkey>,
) -> Result<VerifiedAssertion, WebAuthnError> {
    service.finish_discoverable_authentication(challenge_id, credential, lookup)
}
```

## Stateless Ceremonies with External Session or Database Storage

If you persist serialized WebAuthn ceremony state in an encrypted server-side session or database table directly, use the `*_stateless` methods and enforce atomic single-use consumption and expiry checks in your storage layer:

```rust
use laravel_rust_webauthn::{
    CreationChallengeResponse, Passkey, RegisterPublicKeyCredential, Uuid, WebAuthnService,
};

fn start_stateless(
    service: &WebAuthnService,
    user_id: Uuid,
) -> Result<(CreationChallengeResponse, Vec<u8>), Box<dyn std::error::Error>> {
    let (options, state) = service.start_registration_stateless(user_id, "alice", "Alice", None)?;
    Ok((options, serde_json::to_vec(&state)?))
}

fn finish_stateless(
    service: &WebAuthnService,
    credential: &RegisterPublicKeyCredential,
    stored_state_json: &[u8],
) -> Result<Passkey, Box<dyn std::error::Error>> {
    let state = serde_json::from_slice(stored_state_json)?;
    Ok(service.verify_registration_stateless(credential, &state)?)
}
```

## Custom Body Limit on `WebAuthnJson`

Override `DEFAULT_MAX_BODY_BYTES` (64 KiB) via the const generic parameter on `WebAuthnJson`:

```rust
use laravel::{http::Response, routing::Router};
use laravel_rust_webauthn::{
    PublicKeyCredential,
    laravel::{WebAuthnJson, challenge_json_response},
};

fn routes(router: &mut Router) {
    router.post(
        "/webauthn/assertion",
        |WebAuthnJson(_cred): WebAuthnJson<PublicKeyCredential, 32_768>| async {
            challenge_json_response(&serde_json::json!({ "ok": true }))
        },
    );
}
```

## Standalone Usage Without Laravel

Disable default features to use `WebAuthnConfig`, `WebAuthnService`, and `MemoryChallengeStore` without pulling in `laravel-rust`:

```bash
cargo add laravel-rust-webauthn --no-default-features
```
