//! End-to-end verification with a synthetic ES256 authenticator.
#![allow(
    clippy::unwrap_used,
    reason = "invalid fixtures should fail tests immediately"
)]

#[path = "../examples/support/mod.rs"]
mod support;

use std::sync::{
    Arc, Barrier,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use laravel_rust_webauthn::{
    ChallengeId, ChallengeStore, MemoryChallengeStore, Passkey, RegisteredPasskey, StoredRegistration, Url,
    Uuid, WebAuthnConfig, WebAuthnError, WebAuthnService,
};
use support::{Authenticator, CeremonyData, ORIGIN};

fn enroll(service: &WebAuthnService, auth: &mut Authenticator) -> RegisteredPasskey {
    let start = service
        .begin_registration(Uuid::new_v4(), "alice", "Alice", None)
        .unwrap();
    let response = auth.register(&start.options);
    service
        .finish_registration(&start.challenge_id, &response)
        .unwrap()
}

#[test]
fn registration_authentication_and_discovery_update_the_same_credential() {
    let service = support::service();
    let mut auth = Authenticator::new(1);
    let RegisteredPasskey { user_id, mut passkey } = enroll(&service, &mut auth);
    let start = service
        .begin_authentication(user_id, std::slice::from_ref(&passkey))
        .unwrap();
    let response = auth.assertion(&start.options, 4);
    let assertion = service
        .finish_authentication(&start.challenge_id, &response)
        .unwrap();
    assert_eq!(assertion.user_id, Some(user_id));
    assert_eq!(assertion.counter(), 4);
    assert_eq!(assertion.credential_id(), passkey.cred_id());
    assert!(assertion.user_verified());
    assert!(assertion.needs_update());
    assert!(!assertion.backup_state());
    assert!(!assertion.backup_eligible());
    assert_eq!(assertion.apply_to(&mut passkey), Some(true));
    assert_eq!(assertion.apply_to(&mut passkey), Some(false));

    let start = service.begin_discoverable_authentication().unwrap();
    assert!(start.options.public_key.allow_credentials.is_empty());
    assert!(start.options.mediation.is_some());
    let response = auth.assertion(&start.options, 7);
    let assertion = service
        .finish_discoverable_authentication(&start.challenge_id, &response, |user, cred| {
            assert_eq!(user, user_id);
            assert_eq!(cred, passkey.cred_id());
            Some(passkey.clone())
        })
        .unwrap();
    assert_eq!(assertion.user_id, Some(user_id));
    assert_eq!(assertion.counter(), 7);
    assert_eq!(assertion.apply_to(&mut passkey), Some(true));
    assert!(matches!(
        service.finish_discoverable_authentication(&start.challenge_id, &response, |_, _| unreachable!()),
        Err(WebAuthnError::ChallengeNotFound)
    ));
}

#[test]
fn stateless_round_trips_with_serialized_server_state() {
    fn persisted<T: serde::Serialize + serde::de::DeserializeOwned>(state: &T) -> T {
        serde_json::from_slice(&serde_json::to_vec(state).unwrap()).unwrap()
    }
    let service = support::service();
    let user = Uuid::new_v4();
    let mut auth = Authenticator::new(1);
    let (options, state) = service
        .start_registration_stateless(user, "alice", "Alice", None)
        .unwrap();
    let passkey = service
        .verify_registration_stateless(&auth.register(&options), &persisted(&state))
        .unwrap();

    let (options, state) = service
        .start_authentication_stateless(std::slice::from_ref(&passkey))
        .unwrap();
    let result = service
        .verify_authentication_stateless(Some(user), &auth.assertion(&options, 1), &persisted(&state))
        .unwrap();
    assert_eq!(result.user_id, Some(user));

    let (options, state) = service.start_discoverable_stateless().unwrap();
    let response = auth.assertion(&options, 2);
    assert_eq!(
        service.identify_discoverable(&response).unwrap(),
        (user, passkey.cred_id().clone())
    );
    let result = service
        .verify_discoverable_stateless(&response, persisted(&state), |_, _| Some(passkey.clone()))
        .unwrap();
    assert_eq!(result.credential_id(), passkey.cred_id());
}

#[test]
fn registration_rejects_bad_client_data_and_authenticator_data() {
    let service = support::service();
    for change in [
        (|data: &mut CeremonyData| data.challenge[0] ^= 1) as fn(&mut CeremonyData),
        |data| data.origin = "https://other.example.test".to_owned(),
        |data| data.kind = "webauthn.get",
        |data| data.cross_origin = true,
        |data| data.top_origin = Some("https://parent.example.test".to_owned()),
        |data| data.rp_id = "other.test".to_owned(),
        |data| data.flags &= !0x01,
        |data| data.flags &= !0x04,
    ] {
        let start = service
            .begin_registration(Uuid::new_v4(), "alice", "Alice", None)
            .unwrap();
        let mut auth = Authenticator::new(1);
        let response = auth.register_with(&start.options, change);
        assert!(matches!(
            service.finish_registration(&start.challenge_id, &response),
            Err(WebAuthnError::VerificationFailed)
        ));
        assert!(matches!(
            service.finish_registration(&start.challenge_id, &auth.register(&start.options)),
            Err(WebAuthnError::ChallengeNotFound)
        ));
    }
}

#[test]
fn authentication_rejects_bad_client_data_and_authenticator_data() {
    let service = support::service();
    let mut auth = Authenticator::new(1);
    let enrollment = enroll(&service, &mut auth);
    for change in [
        (|data: &mut CeremonyData| data.challenge[0] ^= 1) as fn(&mut CeremonyData),
        |data| data.origin = "https://example.test:444".to_owned(),
        |data| data.kind = "webauthn.create",
        |data| data.cross_origin = true,
        |data| data.top_origin = Some("https://parent.example.test".to_owned()),
        |data| data.rp_id = "other.test".to_owned(),
        |data| data.flags &= !0x01,
        |data| data.flags &= !0x04,
        |data| data.flags |= 0x10,
    ] {
        let start = service
            .begin_authentication(enrollment.user_id, std::slice::from_ref(&enrollment.passkey))
            .unwrap();
        let response = auth.assertion_with(&start.options, 1, change);
        assert!(matches!(
            service.finish_authentication(&start.challenge_id, &response),
            Err(WebAuthnError::VerificationFailed)
        ));
        assert!(matches!(
            service.finish_authentication(&start.challenge_id, &auth.assertion(&start.options, 1)),
            Err(WebAuthnError::ChallengeNotFound)
        ));
    }

    // Reject topOrigin in discoverable authentication and outer credential type != "public-key" across all three ceremonies.
    let reg_start = service
        .begin_registration(Uuid::new_v4(), "alice", "Alice", None)
        .unwrap();
    let mut reg_auth = Authenticator::new(9);
    let mut bad_reg = reg_auth.register(&reg_start.options);
    bad_reg.type_ = "invalid".to_owned();
    assert!(matches!(
        service.finish_registration(&reg_start.challenge_id, &bad_reg),
        Err(WebAuthnError::VerificationFailed)
    ));

    let auth_start = service
        .begin_authentication(enrollment.user_id, std::slice::from_ref(&enrollment.passkey))
        .unwrap();
    let mut bad_auth = auth.assertion(&auth_start.options, 1);
    bad_auth.type_ = "invalid".to_owned();
    assert!(matches!(
        service.finish_authentication(&auth_start.challenge_id, &bad_auth),
        Err(WebAuthnError::VerificationFailed)
    ));

    let disc_start = service.begin_discoverable_authentication().unwrap();
    let cross_origin_disc = auth.assertion_with(&disc_start.options, 1, |data| {
        data.cross_origin = true;
    });
    assert!(matches!(
        service.finish_discoverable_authentication(
            &disc_start.challenge_id,
            &cross_origin_disc,
            |user, cred| {
                (user == enrollment.user_id && cred == enrollment.passkey.cred_id())
                    .then(|| enrollment.passkey.clone())
            }
        ),
        Err(WebAuthnError::VerificationFailed)
    ));

    let disc_start = service.begin_discoverable_authentication().unwrap();
    let top_origin_disc = auth.assertion_with(&disc_start.options, 1, |data| {
        data.top_origin = Some("https://parent.example.test".to_owned());
    });
    assert!(matches!(
        service.finish_discoverable_authentication(
            &disc_start.challenge_id,
            &top_origin_disc,
            |user, cred| {
                (user == enrollment.user_id && cred == enrollment.passkey.cred_id())
                    .then(|| enrollment.passkey.clone())
            }
        ),
        Err(WebAuthnError::VerificationFailed)
    ));

    let disc_start = service.begin_discoverable_authentication().unwrap();
    let mut bad_disc = auth.assertion(&disc_start.options, 1);
    bad_disc.type_ = "invalid".to_owned();
    assert!(matches!(
        service.finish_discoverable_authentication(&disc_start.challenge_id, &bad_disc, |user, cred| {
            (user == enrollment.user_id && cred == enrollment.passkey.cred_id())
                .then(|| enrollment.passkey.clone())
        }),
        Err(WebAuthnError::VerificationFailed)
    ));
}

#[test]
fn assertion_rejects_a_modified_signature_wrong_key_or_wrong_user() {
    let service = support::service();
    let mut auth = Authenticator::new(1);
    let enrollment = enroll(&service, &mut auth);
    for mutate in [
        (|response: &mut laravel_rust_webauthn::PublicKeyCredential| response.response.signature[0] ^= 1)
            as fn(&mut laravel_rust_webauthn::PublicKeyCredential),
        |response| {
            let other = Authenticator::new(2);
            response.response.signature = other.sign(
                &response.response.authenticator_data,
                &response.response.client_data_json,
            );
        },
        |response| response.response.user_handle = Some(Uuid::nil().as_bytes().to_vec()),
    ] {
        let start = service
            .begin_authentication(enrollment.user_id, std::slice::from_ref(&enrollment.passkey))
            .unwrap();
        let mut response = auth.assertion(&start.options, 1);
        mutate(&mut response);
        assert!(matches!(
            service.finish_authentication(&start.challenge_id, &response),
            Err(WebAuthnError::VerificationFailed)
        ));
    }
}

#[test]
fn counter_rollback_and_reuse_are_rejected_after_update() {
    let service = support::service();
    let mut auth = Authenticator::new(1);
    let RegisteredPasskey { user_id, mut passkey } = enroll(&service, &mut auth);
    let start = service
        .begin_authentication(user_id, std::slice::from_ref(&passkey))
        .unwrap();
    let assertion = service
        .finish_authentication(&start.challenge_id, &auth.assertion(&start.options, 8))
        .unwrap();
    assert_eq!(assertion.apply_to(&mut passkey), Some(true));

    for counter in [0, 7, 8] {
        let start = service
            .begin_authentication(user_id, std::slice::from_ref(&passkey))
            .unwrap();
        assert!(matches!(
            service.finish_authentication(&start.challenge_id, &auth.assertion(&start.options, counter)),
            Err(WebAuthnError::VerificationFailed)
        ));
    }
    let start = service.begin_discoverable_authentication().unwrap();
    assert!(matches!(
        service.finish_discoverable_authentication(
            &start.challenge_id,
            &auth.assertion(&start.options, 7),
            |_, _| Some(passkey.clone())
        ),
        Err(WebAuthnError::VerificationFailed)
    ));
}

#[test]
fn discoverable_lookup_must_match_the_returned_credential_and_unknown_keys_consume_the_challenge() {
    let service = support::service();
    let mut auth = Authenticator::new(1);
    let enrolled = enroll(&service, &mut auth);
    let other = enroll(&service, &mut Authenticator::new(2));

    let start = service.begin_discoverable_authentication().unwrap();
    let response = auth.assertion(&start.options, 1);
    assert!(matches!(
        service
            .finish_discoverable_authentication(&start.challenge_id, &response, |_, _| Some(other.passkey)),
        Err(WebAuthnError::VerificationFailed)
    ));

    let start = service.begin_discoverable_authentication().unwrap();
    let response = auth.assertion(&start.options, 1);
    assert!(matches!(
        service.finish_discoverable_authentication(&start.challenge_id, &response, |_, _| None),
        Err(WebAuthnError::CredentialNotFound)
    ));
    assert!(matches!(
        service.finish_discoverable_authentication(&start.challenge_id, &response, |_, _| Some(
            enrolled.passkey
        )),
        Err(WebAuthnError::ChallengeNotFound)
    ));
}

#[test]
fn only_one_thread_can_finish_a_pending_registration() {
    let service = support::service();
    let start = service
        .begin_registration(Uuid::new_v4(), "alice", "Alice", None)
        .unwrap();
    let response = Authenticator::new(1).register(&start.options);
    let barrier = Barrier::new(8);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    match service.finish_registration(&start.challenge_id, &response) {
                        Ok(_) => 1,
                        Err(WebAuthnError::ChallengeNotFound) => 0,
                        Err(error) => panic!("unexpected error: {error}"),
                    }
                })
            })
            .collect();
        assert_eq!(
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .sum::<u32>(),
            1
        );
    });
}

#[test]
fn expiry_is_exclusive_and_capacity_reclaims_expired_records() {
    let now = Arc::new(AtomicU64::new(100));
    let clock = Arc::clone(&now);
    let config = support::config()
        .with_challenge_ttl(Duration::from_secs(30))
        .with_max_pending_challenges(1)
        .build()
        .unwrap();
    let service = WebAuthnService::new(config)
        .unwrap()
        .with_clock(move || clock.load(Ordering::Relaxed));
    let user = Uuid::new_v4();
    let mut auth = Authenticator::new(1);
    let first = service.begin_registration(user, "alice", "Alice", None).unwrap();
    assert_eq!(first.expires_at, 130);
    assert!(matches!(
        service.begin_discoverable_authentication(),
        Err(WebAuthnError::ChallengeStoreFull)
    ));
    now.store(129, Ordering::Relaxed);
    let passkey = service
        .finish_registration(&first.challenge_id, &auth.register(&first.options))
        .unwrap()
        .passkey;

    let start = service
        .begin_authentication(user, std::slice::from_ref(&passkey))
        .unwrap();
    now.store(159, Ordering::Relaxed);
    let response = auth.assertion(&start.options, 1);
    assert!(matches!(
        service.finish_authentication(&start.challenge_id, &response),
        Err(WebAuthnError::ChallengeExpired)
    ));
    assert!(matches!(
        service.finish_authentication(&start.challenge_id, &response),
        Err(WebAuthnError::ChallengeNotFound)
    ));

    let old = service.begin_discoverable_authentication().unwrap();
    now.store(old.expires_at, Ordering::Relaxed);
    assert!(service.begin_discoverable_authentication().is_ok());
    assert!(matches!(
        service.finish_discoverable_authentication(
            &old.challenge_id,
            &auth.assertion(&old.options, 2),
            |_, _| unreachable!()
        ),
        Err(WebAuthnError::ChallengeNotFound)
    ));
}

#[test]
fn credential_exclusion_and_invalid_input_are_enforced() {
    let service = support::service();
    let mut auth = Authenticator::new(1);
    let RegisteredPasskey { user_id, passkey } = enroll(&service, &mut auth);
    for (name, display) in [("", "Alice"), (" ", "Alice"), ("alice", "Alice\n")] {
        assert!(matches!(
            service.begin_registration(user_id, name, display, None),
            Err(WebAuthnError::InvalidInput)
        ));
    }
    assert!(matches!(
        service.begin_authentication(user_id, &[]),
        Err(WebAuthnError::NoCredentials)
    ));
    let challenge = service
        .begin_registration(user_id, "alice", "Alice", Some(vec![passkey.cred_id().clone()]))
        .unwrap();
    assert!(matches!(
        service.finish_registration(&challenge.challenge_id, &auth.register(&challenge.options)),
        Err(WebAuthnError::VerificationFailed)
    ));
    assert!(matches!(
        service
            .with_clock(|| u64::MAX)
            .begin_discoverable_authentication(),
        Err(WebAuthnError::InvalidClock)
    ));
}

#[test]
fn config_checks_origins_hostname_policy_and_limits() {
    for (rp_id, origin) in [
        ("", ORIGIN),
        (" example.test", ORIGIN),
        ("example.test\n", ORIGIN),
        ("example.test", "https://notexample.test"),
        ("example.test", "https://example.test/path"),
        ("example.test", "https://user@example.test"),
        ("example.test", "http://example.test"),
        ("localhost", "http://localhost.evil.test"),
        ("127.0.0.1", "http://127.0.0.1"),
        ("-foo.test", "https://-foo.test"),
    ] {
        assert!(
            WebAuthnConfig::builder(rp_id, Url::parse(origin).unwrap())
                .allow_insecure_localhost()
                .build()
                .is_err()
        );
    }
    let config = || WebAuthnConfig::builder("localhost", Url::parse("http://localhost:3000").unwrap());
    assert!(config().build().is_err());
    assert!(config().allow_insecure_localhost().build().is_ok());
    for seconds in [29, 901] {
        assert!(
            support::config()
                .with_challenge_ttl(Duration::from_secs(seconds))
                .build()
                .is_err()
        );
    }
    for capacity in [0, 1_000_001] {
        assert!(
            support::config()
                .with_max_pending_challenges(capacity)
                .build()
                .is_err()
        );
    }
    for url in ["http://login.example.test", "https://unrelated.test"] {
        assert!(
            support::config()
                .with_allowed_sub_origin(Url::parse(url).unwrap())
                .build()
                .is_err()
        );
    }
}

#[test]
fn allowed_sub_origin_is_exact_and_keeps_rp_id() {
    let origin = "https://login.example.test:8443";
    let config = support::config()
        .with_allowed_sub_origin(Url::parse(origin).unwrap())
        .build()
        .unwrap();
    let service = WebAuthnService::new(config).unwrap();
    let start = service
        .begin_registration(Uuid::new_v4(), "alice", "Alice", None)
        .unwrap();
    let response =
        Authenticator::new(1).register_with(&start.options, |ceremony| ceremony.origin = origin.to_owned());
    assert!(
        service
            .finish_registration(&start.challenge_id, &response)
            .is_ok()
    );
}

#[test]
fn token_parsing_and_debug_output_redact_pending_state() {
    let store = MemoryChallengeStore::new(2);
    let service = WebAuthnService::with_store(support::config().build().unwrap(), store.clone())
        .unwrap()
        .with_clock(|| 100);
    let start = service
        .begin_registration(Uuid::new_v4(), "alice", "Alice", None)
        .unwrap();
    let token = start.challenge_id.as_str();
    assert_eq!(token.len(), 43);
    assert_eq!(token.parse::<ChallengeId>().unwrap(), start.challenge_id);
    assert_eq!(
        serde_json::from_value::<ChallengeId>(serde_json::json!(token)).unwrap(),
        start.challenge_id
    );
    for value in [
        "",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
    ] {
        assert!(value.parse::<ChallengeId>().is_err());
        assert!(serde_json::from_value::<ChallengeId>(serde_json::json!(value)).is_err());
    }
    assert_eq!(format!("{:?}", start.challenge_id), "ChallengeId([REDACTED])");
    let store_debug = format!("{store:?}");
    assert_eq!(store_debug, "MemoryChallengeStore { entries: 1, max_entries: 2 }");
    let service_debug = format!("{service:?}");
    assert_eq!(service_debug, "WebAuthnService { challenge_ttl_secs: 300, .. }");

    let stored = store.take_registration(&start.challenge_id).unwrap().unwrap();
    let stored = StoredRegistration {
        expires_at_unix_secs: 100,
        ..stored
    };
    assert!(matches!(
        store.insert_registration(start.challenge_id, stored, 100),
        Err(WebAuthnError::ChallengeExpired)
    ));
}

#[test]
fn counterless_passkeys_may_update_backup_state() {
    let service = support::service();
    let mut auth = Authenticator::new(1);
    let registration = service
        .begin_registration(Uuid::new_v4(), "alice", "Alice", None)
        .unwrap();
    let response = auth.register_with(&registration.options, |data| data.flags |= 0x08);
    let RegisteredPasskey { user_id, mut passkey } = service
        .finish_registration(&registration.challenge_id, &response)
        .unwrap();
    let start = service
        .begin_authentication(user_id, std::slice::from_ref(&passkey))
        .unwrap();
    let response = auth.assertion_with(&start.options, 0, |data| data.flags |= 0x18);
    let verified = service
        .finish_authentication(&start.challenge_id, &response)
        .unwrap();
    assert!(verified.backup_state());
    assert!(verified.backup_eligible());
    assert!(verified.needs_update());
    assert_eq!(verified.apply_to(&mut passkey), Some(true));
    let saved: Passkey = serde_json::from_value(serde_json::to_value(passkey).unwrap()).unwrap();
    let next = service.begin_authentication(user_id, &[saved]).unwrap();
    let response = auth.assertion_with(&next.options, 0, |data| data.flags |= 0x18);
    assert!(
        !service
            .finish_authentication(&next.challenge_id, &response)
            .unwrap()
            .needs_update()
    );
}
