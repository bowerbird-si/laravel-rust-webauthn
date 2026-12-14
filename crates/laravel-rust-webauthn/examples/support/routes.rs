use std::sync::{Arc, Mutex};

use laravel::{
    Application,
    container::Inject,
    http::{Response, middleware::SpoofMethods},
};
use laravel_rust_webauthn::{
    ChallengeId, PublicKeyCredential, RegisterPublicKeyCredential, RegisteredPasskey, Uuid,
    VerifiedAssertion, WebAuthnError, WebAuthnService,
    laravel::{WebAuthnJson, challenge_json_response, error_response, register_webauthn_service},
};
use serde::Deserialize;

#[derive(Deserialize)]
struct Completion<T> {
    challenge_id: ChallengeId,
    credential: T,
}

struct Enrollment {
    registration: RegisteredPasskey,
    last_assertion_counter: u32,
}

type Account = Arc<Mutex<Option<Enrollment>>>;

// This router has one synthetic account and is never served. A real application must
// authenticate enrollment, bind challenge IDs to sessions, and persist credentials.
pub fn application(service: WebAuthnService) -> Application {
    let user_id = Uuid::new_v4();
    let account = Account::default();

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_services(move |services| register_webauthn_service(services, service))
        .with_middleware(|middleware, _| {
            middleware.global.remove::<SpoofMethods>();
        })
        .with_routing(move |routing, _| {
            routing.routes(move |router| {
                router.post(
                    "/registration/start",
                    move |service: Inject<WebAuthnService>| async move {
                        match service.begin_registration(user_id, "alice", "Alice", None) {
                            Ok(start) => challenge_json_response(&start),
                            Err(error) => error_response(&error),
                        }
                    },
                );

                let enrollment = Arc::clone(&account);
                router.post("/registration/finish", move |
                    service: Inject<WebAuthnService>,
                    WebAuthnJson(input): WebAuthnJson<Completion<RegisterPublicKeyCredential>>,
                | {
                    let enrollment = Arc::clone(&enrollment);
                    async move {
                        match service.finish_registration(&input.challenge_id, &input.credential) {
                            Ok(passkey) => match enrollment.lock() {
                                Ok(mut stored) => {
                                    *stored = Some(Enrollment {
                                        registration: passkey,
                                        last_assertion_counter: 0,
                                    });
                                    challenge_json_response(&serde_json::json!({"registered": true}))
                                }
                                Err(_) => storage_error(),
                            },
                            Err(error) => error_response(&error),
                        }
                    }
                });

                let stored = Arc::clone(&account);
                router.post(
                    "/authentication/start",
                    move |service: Inject<WebAuthnService>| {
                        let stored = Arc::clone(&stored);
                        async move {
                            let Ok(stored) = stored.lock() else {
                                return storage_error();
                            };
                            let Some(enrollment) = stored.as_ref() else {
                                return error_response(&WebAuthnError::NoCredentials);
                            };
                            match service.begin_authentication(
                                user_id,
                                std::slice::from_ref(&enrollment.registration.passkey),
                            ) {
                                Ok(start) => challenge_json_response(&start),
                                Err(error) => error_response(&error),
                            }
                        }
                    },
                );

                let stored = Arc::clone(&account);
                router.post("/authentication/finish", move |
                    service: Inject<WebAuthnService>,
                    WebAuthnJson(input): WebAuthnJson<Completion<PublicKeyCredential>>,
                | {
                    let stored = Arc::clone(&stored);
                    async move {
                        match service.finish_authentication(&input.challenge_id, &input.credential) {
                            Ok(assertion) => save_assertion(&stored, &assertion),
                            Err(error) => error_response(&error),
                        }
                    }
                });

                router.post(
                    "/discoverable/start",
                    |service: Inject<WebAuthnService>| async move {
                        match service.begin_discoverable_authentication() {
                            Ok(start) => challenge_json_response(&start),
                            Err(error) => error_response(&error),
                        }
                    },
                );

                router.post("/discoverable/finish", move |
                    service: Inject<WebAuthnService>,
                    WebAuthnJson(input): WebAuthnJson<Completion<PublicKeyCredential>>,
                | {
                    let stored = Arc::clone(&account);
                    async move {
                        let result = service.finish_discoverable_authentication(
                            &input.challenge_id, &input.credential, |user, cred| {
                                let stored = stored.lock().ok()?;
                                let enrollment = &stored.as_ref()?.registration;
                                (user == enrollment.user_id && cred == enrollment.passkey.cred_id())
                                    .then(|| enrollment.passkey.clone())
                            },
                        );
                        match result {
                            Ok(assertion) => save_assertion(&stored, &assertion),
                            Err(error) => error_response(&error),
                        }
                    }
                });
            });
        })
        .create()
}

fn storage_error() -> Response {
    error_response(&WebAuthnError::ChallengeStoreUnavailable)
}

fn save_assertion(stored: &Account, assertion: &VerifiedAssertion) -> Response {
    let Ok(mut stored) = stored.lock() else {
        return storage_error();
    };
    let Some(enrollment) = stored.as_mut() else {
        return error_response(&WebAuthnError::CredentialNotFound);
    };
    let counter = assertion.counter();
    let registration = &mut enrollment.registration;
    if assertion.user_id != Some(registration.user_id)
        || (enrollment.last_assertion_counter > 0 && counter <= enrollment.last_assertion_counter)
        || assertion.apply_to(&mut registration.passkey).is_none()
    {
        return error_response(&WebAuthnError::VerificationFailed);
    }
    enrollment.last_assertion_counter = counter;
    challenge_json_response(&serde_json::json!({"counter": counter}))
}
