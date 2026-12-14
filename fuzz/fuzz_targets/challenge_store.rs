#![no_main]

#[path = "../support/mod.rs"]
mod support;

use std::time::Duration;

use laravel_rust_webauthn::{
    ChallengeId, ChallengeStore, MemoryChallengeStore, StoredRegistration, Url, WebAuthnConfig, WebAuthnError,
};
use libfuzzer_sys::fuzz_target;
use support::{SECOND_ID, fixtures, id};

fuzz_target!(|bytes: &[u8]| {
    let Some((now, bytes)) = bytes.split_first_chunk::<8>() else {
        return;
    };
    let Some((expires, bytes)) = bytes.split_first_chunk::<8>() else {
        return;
    };
    let Some((later, bytes)) = bytes.split_first_chunk::<8>() else {
        return;
    };
    let (now, expires, later) = (
        u64::from_le_bytes(*now),
        u64::from_le_bytes(*expires),
        u64::from_le_bytes(*later),
    );
    let (mut token, mut rp_id, mut origin) = ("", "", "");
    if let Ok(tail) = std::str::from_utf8(bytes) {
        let mut parts = tail.splitn(3, '|');
        token = parts.next().unwrap_or_default();
        rp_id = parts.next().unwrap_or_default();
        origin = parts.next().unwrap_or_default();
    }

    let first = token.parse::<ChallengeId>().unwrap_or_else(|_| id());
    let second = if first.as_str() == SECOND_ID {
        id()
    } else {
        SECOND_ID.parse().unwrap()
    };
    let fixture = fixtures();
    let store = MemoryChallengeStore::new(1);
    let pending = StoredRegistration {
        user_id: fixture.user,
        state: fixture.registration.clone(),
        expires_at_unix_secs: expires,
    };
    let inserted = store.insert_registration(first.clone(), pending.clone(), now);
    assert_eq!(inserted.is_ok(), expires > now);
    let later = later.max(now);
    let next = store.insert_registration(
        second.clone(),
        StoredRegistration {
            expires_at_unix_secs: later.saturating_add(1),
            ..pending
        },
        later,
    );
    if later == u64::MAX {
        assert!(matches!(next, Err(WebAuthnError::ChallengeExpired)));
        assert_eq!(store.take_registration(&first).unwrap().is_some(), expires > now);
    } else if expires > later {
        assert!(matches!(next, Err(WebAuthnError::ChallengeStoreFull)));
        assert!(store.take_registration(&first).unwrap().is_some());
    } else {
        assert!(next.is_ok());
        assert!(store.take_registration(&first).unwrap().is_none());
        assert!(store.take_registration(&second).unwrap().is_some());
    }
    assert!(store.take_registration(&first).unwrap().is_none());
    assert!(store.take_registration(&second).unwrap().is_none());

    if let Ok(origin) = Url::parse(origin) {
        let _ = WebAuthnConfig::builder(rp_id, origin)
            .with_challenge_ttl(Duration::from_secs(now))
            .with_max_pending_challenges(expires as usize)
            .build();
    }
});
