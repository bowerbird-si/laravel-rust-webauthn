//! Register and authenticate a passkey locally with a synthetic ES256 authenticator.

#[path = "support/mod.rs"]
mod support;

use laravel_rust_webauthn::Uuid;
use support::Authenticator;

fn main() -> Result<(), laravel_rust_webauthn::WebAuthnError> {
    let service = support::service();
    let user_id = Uuid::new_v4();
    let mut authenticator = Authenticator::new(1);

    let registration = service.begin_registration(user_id, "alice", "Alice", None)?;
    let response = authenticator.register(&registration.options);
    let mut enrolled = service.finish_registration(&registration.challenge_id, &response)?;

    let authentication = service.begin_authentication(user_id, std::slice::from_ref(&enrolled.passkey))?;
    let response = authenticator.assertion(&authentication.options, 1);
    let assertion = service.finish_authentication(&authentication.challenge_id, &response)?;
    assert_eq!(assertion.user_id, Some(enrolled.user_id));
    assert!(assertion.user_verified());
    assert_eq!(assertion.apply_to(&mut enrolled.passkey), Some(true));
    println!(
        "Registered a passkey and verified assertion counter {}",
        assertion.counter()
    );
    Ok(())
}
