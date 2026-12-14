//! Laravel routing helpers for bounded JSON and non-cacheable responses.
//!
//! Use [WebAuthnJson] as the last handler argument to consume the raw body before Laravel
//! loads input. Remove Laravel's global `SpoofMethods` middleware if the same byte cap must
//! cover POSTs with a form content type. It can otherwise read those bodies before routing.
//! Bind challenge IDs to the initiating browser session and apply the application's CSRF,
//! enrollment authorization and rate limiting policies on its WebAuthn endpoints.

use std::{future::poll_fn, pin::Pin};

use ::laravel::{
    axum::{
        body::{Body, HttpBody as _},
        extract::FromRequest,
    },
    container::Registrar,
    http::{Response, StatusCode},
};
use serde::{Serialize, de::DeserializeOwned};

use crate::{ChallengeStore, WebAuthnError, WebAuthnService};

/// Default inclusive JSON body limit in bytes.
///
/// ```
/// assert_eq!(laravel_rust_webauthn::laravel::DEFAULT_MAX_BODY_BYTES, 65_536);
/// ```
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024;

/// Extract JSON from a bounded raw request body in a Laravel route.
///
/// Configure a different cap via the const generic argument. The extractor reads every
/// frame before parsing and rejects trailers and stream errors, even after valid JSON.
///
/// ```
/// use laravel::{http::Response, routing::Router};
/// use laravel_rust_webauthn::{PublicKeyCredential, laravel::{WebAuthnJson, challenge_json_response}};
/// fn register_routes(router: &mut Router) {
///     router.post("/assertion", |WebAuthnJson(_response): WebAuthnJson<PublicKeyCredential>| async {
///         // Pass the response and session-bound challenge ID to the verifier here.
///         challenge_json_response(&serde_json::json!({"received": true}))
///     });
/// }
/// ```
pub struct WebAuthnJson<T, const MAX_BODY_BYTES: usize = DEFAULT_MAX_BODY_BYTES>(
    /// Deserialized client input. Pass it to the service for verification.
    pub T,
);

impl<S, T, const MAX_BODY_BYTES: usize> FromRequest<S> for WebAuthnJson<T, MAX_BODY_BYTES>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = Response;

    async fn from_request(
        request: ::laravel::axum::extract::Request,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        read_webauthn_json(request.into_body(), MAX_BODY_BYTES)
            .await
            .map(Self)
    }
}

/// Read and decode JSON with an inclusive byte limit. Use a raw body that upstream
/// middleware and extractors have not already consumed.
///
/// ```
/// use laravel::{axum::body::Body, http::Response};
/// use laravel_rust_webauthn::{PublicKeyCredential, laravel::read_webauthn_json};
/// async fn read(body: Body) -> Result<PublicKeyCredential, Response> {
///     read_webauthn_json(body, 64 * 1024).await
/// }
/// ```
pub async fn read_webauthn_json<T: DeserializeOwned>(
    mut body: Body,
    max_body_bytes: usize,
) -> Result<T, Response> {
    let mut bytes = Vec::new();
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let frame = frame.map_err(|_| problem(StatusCode::BAD_REQUEST))?;
        let chunk = frame.into_data().map_err(|_| problem(StatusCode::BAD_REQUEST))?;
        if chunk.len() > max_body_bytes - bytes.len() {
            return Err(problem(StatusCode::PAYLOAD_TOO_LARGE));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| problem(StatusCode::BAD_REQUEST))
}

/// Return a non-cacheable JSON challenge or a generic 500 response if serialization fails.
///
/// ```
/// use laravel_rust_webauthn::laravel::challenge_json_response;
/// let response = challenge_json_response(&serde_json::json!({"publicKey": {}}));
/// assert_eq!(response.headers()["cache-control"], "no-store");
/// ```
pub fn challenge_json_response(value: &impl Serialize) -> Response {
    match serde_json::to_vec(value) {
        Ok(json) => json_response(StatusCode::OK, json.into()),
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Convert a WebAuthn error to a non-cacheable response without exposing details.
///
/// ```
/// use laravel_rust_webauthn::{WebAuthnError, laravel::error_response};
/// assert_eq!(error_response(&WebAuthnError::ChallengeNotFound).status().as_u16(), 401);
/// ```
pub fn error_response(error: &WebAuthnError) -> Response {
    let status = match error {
        WebAuthnError::InvalidInput | WebAuthnError::InvalidChallengeId => StatusCode::BAD_REQUEST,
        WebAuthnError::NoCredentials
        | WebAuthnError::ChallengeNotFound
        | WebAuthnError::ChallengeExpired
        | WebAuthnError::CredentialNotFound
        | WebAuthnError::VerificationFailed => StatusCode::UNAUTHORIZED,
        WebAuthnError::ChallengeStoreFull => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    problem(status)
}

/// Register a service singleton for use with Laravel's `Inject<WebAuthnService<S>>`.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_webauthn::{WebAuthnService, laravel::register_webauthn_service};
/// fn application(service: WebAuthnService) {
///     let _app = Application::configure()
///         .with_services(move |services| register_webauthn_service(services, service))
///         .create();
/// }
/// ```
pub fn register_webauthn_service<S: ChallengeStore + 'static>(
    services: &mut Registrar,
    service: WebAuthnService<S>,
) {
    services.singleton(move |_| {
        let service = service.clone();
        async move { Ok(service) }
    });
}

fn problem(status: StatusCode) -> Response {
    let body = match status {
        StatusCode::BAD_REQUEST => r#"{"error":"invalid request"}"#,
        StatusCode::UNAUTHORIZED => r#"{"error":"verification failed"}"#,
        StatusCode::PAYLOAD_TOO_LARGE => r#"{"error":"request too large"}"#,
        StatusCode::TOO_MANY_REQUESTS => r#"{"error":"too many requests"}"#,
        _ => r#"{"error":"internal server error"}"#,
    };
    json_response(status, Body::from(body))
}

fn json_response(status: StatusCode, body: Body) -> Response {
    use ::laravel::axum::http::{HeaderValue, header};

    let mut response = Response::from_http(::laravel::axum::http::Response::new(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
