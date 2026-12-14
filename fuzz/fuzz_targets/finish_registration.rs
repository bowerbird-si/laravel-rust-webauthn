#![no_main]

#[path = "../support/mod.rs"]
mod support;

use laravel_rust_webauthn::{
    ChallengeStore, MemoryChallengeStore, RegisterPublicKeyCredential, StoredRegistration, WebAuthnError,
    WebAuthnService,
};
use libfuzzer_sys::fuzz_target;
use support::{EXPIRES, NOW, config, fixtures, id};

fuzz_target!(|bytes: &[u8]| {
    let Ok(response) = serde_json::from_slice::<RegisterPublicKeyCredential>(bytes) else {
        return;
    };
    let fixture = fixtures();
    let id = id();
    let store = MemoryChallengeStore::new(1);
    let service = WebAuthnService::with_store(config(), store.clone())
        .unwrap()
        .with_clock(|| NOW);
    store
        .insert_registration(
            id.clone(),
            StoredRegistration {
                user_id: fixture.user,
                state: fixture.registration.clone(),
                expires_at_unix_secs: EXPIRES,
            },
            NOW,
        )
        .unwrap();

    let stateful = service.finish_registration(&id, &response);
    let stateless = service.verify_registration_stateless(&response, &fixture.registration);
    assert_eq!(stateful.is_ok(), stateless.is_ok());
    assert!(matches!(
        service.finish_registration(&id, &response),
        Err(WebAuthnError::ChallengeNotFound)
    ));
});
