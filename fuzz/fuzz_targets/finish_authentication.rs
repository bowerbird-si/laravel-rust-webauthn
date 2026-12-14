#![no_main]

#[path = "../support/mod.rs"]
mod support;

use laravel_rust_webauthn::{
    ChallengeStore, MemoryChallengeStore, PublicKeyCredential, StoredAuthentication,
    StoredDiscoverableAuthentication, WebAuthnError, WebAuthnService,
};
use libfuzzer_sys::fuzz_target;
use support::{EXPIRES, NOW, config, fixtures, id};

fuzz_target!(|bytes: &[u8]| {
    let Ok(response) = serde_json::from_slice::<PublicKeyCredential>(bytes) else {
        return;
    };
    let fixture = fixtures();
    let id = id();
    let store = MemoryChallengeStore::new(1);
    let service = WebAuthnService::with_store(config(), store.clone())
        .unwrap()
        .with_clock(|| NOW);
    store
        .insert_authentication(
            id.clone(),
            StoredAuthentication {
                user_id: fixture.user,
                state: fixture.authentication.clone(),
                expires_at_unix_secs: EXPIRES,
            },
            NOW,
        )
        .unwrap();
    let _ = service.finish_authentication(&id, &response);
    assert!(matches!(
        service.finish_authentication(&id, &response),
        Err(WebAuthnError::ChallengeNotFound)
    ));

    store
        .insert_discoverable(
            id.clone(),
            StoredDiscoverableAuthentication {
                state: fixture.discoverable.clone(),
                expires_at_unix_secs: EXPIRES,
            },
            NOW,
        )
        .unwrap();
    let _ = service.identify_discoverable(&response);
    let _ = service.finish_discoverable_authentication(&id, &response, |user, cred| {
        (user == fixture.user && cred == fixture.passkey.cred_id()).then(|| fixture.passkey.clone())
    });
    assert!(matches!(
        service.finish_discoverable_authentication(&id, &response, |_, _| unreachable!()),
        Err(WebAuthnError::ChallengeNotFound)
    ));
});
