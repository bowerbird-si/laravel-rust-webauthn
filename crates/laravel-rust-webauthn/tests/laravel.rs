//! End-to-end tests through Laravel's application router.
#![cfg(feature = "laravel")]
#![allow(
    clippy::unwrap_used,
    reason = "invalid fixtures should fail tests immediately"
)]

#[path = "../examples/support/routes.rs"]
mod routes;
#[path = "../examples/support/mod.rs"]
mod support;

use std::io;

use futures_util::stream;
use http_body::Frame;
use http_body_util::{BodyExt as _, StreamBody};
use laravel::axum::{
    Router,
    body::{Body, Bytes},
    http::{HeaderMap, Request, StatusCode, header},
};
use laravel_rust_webauthn::{
    ChallengeId, CreationChallengeResponse, RequestChallengeResponse, WebAuthnService,
    laravel::DEFAULT_MAX_BODY_BYTES,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use support::Authenticator;
use tower::ServiceExt as _;

async fn post(router: &Router, path: &str, body: Body) -> (StatusCode, Value) {
    send(router, path, body, "application/json").await
}

async fn send(router: &Router, path: &str, body: Body, content_type: &str) -> (StatusCode, Value) {
    let request = Request::post(path)
        .header(header::CONTENT_TYPE, content_type)
        .body(body)
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn start<T: DeserializeOwned>(router: &Router, path: &str) -> (ChallengeId, T) {
    let (status, mut response) = post(router, path, Body::empty()).await;
    assert_eq!(status, StatusCode::OK);
    let id = serde_json::from_value(response["challenge_id"].take()).unwrap();
    let options = serde_json::from_value(response["options"].take()).unwrap();
    assert!(response["expires_at"].is_u64());
    (id, options)
}

fn framed<const N: usize>(frames: [Result<Frame<Bytes>, io::Error>; N]) -> Body {
    Body::new(StreamBody::new(stream::iter(frames)))
}

fn as_body(value: &Value) -> Body {
    Body::from(serde_json::to_vec(value).unwrap())
}

#[tokio::test]
async fn verifies_three_ceremonies_and_rejects_replays_and_tampering() {
    let router = routes::application(support::service()).into_router();
    let mut auth = Authenticator::new(1);

    let (id, options) = start::<CreationChallengeResponse>(&router, "/registration/start").await;
    let payload = json!({"challenge_id": id, "credential": auth.register(&options)});
    let mut bytes = serde_json::to_vec(&payload).unwrap();
    bytes.resize(DEFAULT_MAX_BODY_BYTES, b' ');
    let mut tail = Bytes::from(bytes);
    let head = tail.split_to(32);
    let chunked = framed([Ok(Frame::data(head)), Ok(Frame::data(tail))]);
    assert_eq!(
        post(&router, "/registration/finish", chunked).await,
        (StatusCode::OK, json!({"registered": true}))
    );
    assert_eq!(
        post(&router, "/registration/finish", as_body(&payload)).await.0,
        StatusCode::UNAUTHORIZED
    );

    let (id, options) = start::<RequestChallengeResponse>(&router, "/authentication/start").await;
    let payload = json!({"challenge_id": id, "credential": auth.assertion(&options, 1)});
    assert_eq!(
        post(&router, "/authentication/finish", as_body(&payload)).await,
        (StatusCode::OK, json!({"counter": 1}))
    );
    assert_eq!(
        post(&router, "/authentication/finish", as_body(&payload)).await.0,
        StatusCode::UNAUTHORIZED
    );

    let (id, options) = start::<RequestChallengeResponse>(&router, "/discoverable/start").await;
    let payload = json!({"challenge_id": id, "credential": auth.assertion(&options, 2)});
    assert_eq!(
        post(&router, "/discoverable/finish", as_body(&payload)).await,
        (StatusCode::OK, json!({"counter": 2}))
    );
    assert_eq!(
        post(&router, "/discoverable/finish", as_body(&payload)).await.0,
        StatusCode::UNAUTHORIZED
    );

    let (id, options) = start::<RequestChallengeResponse>(&router, "/authentication/start").await;
    let mut credential = auth.assertion(&options, 3);
    credential.response.signature[0] ^= 1;
    let invalid = json!({"challenge_id": id, "credential": credential});
    assert_eq!(
        post(&router, "/authentication/finish", as_body(&invalid)).await,
        (StatusCode::UNAUTHORIZED, json!({"error": "verification failed"}))
    );
    let good = json!({"challenge_id": id, "credential": auth.assertion(&options, 3)});
    assert_eq!(
        post(&router, "/authentication/finish", as_body(&good)).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn rejects_malformed_trailers_stream_errors_and_oversized_bodies() {
    let router = routes::application(support::service()).into_router();
    let path = "/registration/finish";
    let (id, options) = start::<CreationChallengeResponse>(&router, "/registration/start").await;
    let payload = json!({"challenge_id": id, "credential": Authenticator::new(1).register(&options)});
    let bytes = Bytes::from(serde_json::to_vec(&payload).unwrap());

    let error = framed([
        Ok(Frame::data(bytes.clone())),
        Err(io::Error::other("synthetic transport error")),
    ]);
    let mut trailers = HeaderMap::new();
    trailers.insert("x-test-trailer", "synthetic".parse().unwrap());
    let trailer = framed([Ok(Frame::data(bytes.clone())), Ok(Frame::trailers(trailers))]);
    for body in [Body::from("{"), error, trailer] {
        assert_eq!(
            post(&router, path, body).await,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid request"}))
        );
    }
    for content_type in ["application/json", "application/x-www-form-urlencoded"] {
        let over = framed([
            Ok(Frame::data(bytes.clone())),
            Ok(Frame::data(Bytes::from(vec![
                b' ';
                DEFAULT_MAX_BODY_BYTES - bytes.len()
                    + 1
            ]))),
        ]);
        assert_eq!(
            send(&router, path, over, content_type).await,
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "request too large"})
            )
        );
    }
    assert_eq!(post(&router, path, as_body(&payload)).await.0, StatusCode::OK);
}

#[tokio::test]
async fn maps_capacity_and_clock_errors_to_generic_responses() {
    let config = support::config().with_max_pending_challenges(1).build().unwrap();
    let service = WebAuthnService::new(config).unwrap();
    let router = routes::application(service.clone()).into_router();
    assert_eq!(
        post(&router, "/registration/start", Body::empty()).await.0,
        StatusCode::OK
    );
    assert_eq!(
        post(&router, "/discoverable/start", Body::empty()).await,
        (
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "too many requests"})
        )
    );

    let router = routes::application(service.with_clock(|| u64::MAX)).into_router();
    assert_eq!(
        post(&router, "/registration/start", Body::empty()).await,
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "internal server error"})
        )
    );
}

#[tokio::test]
async fn stale_authentication_challenges_cannot_roll_back_the_account_counter() {
    let router = routes::application(support::service()).into_router();
    let mut auth = Authenticator::new(1);
    let (id, options) = start::<CreationChallengeResponse>(&router, "/registration/start").await;
    let payload = json!({"challenge_id": id, "credential": auth.register(&options)});
    assert_eq!(
        post(&router, "/registration/finish", as_body(&payload)).await.0,
        StatusCode::OK
    );

    let (stale_id, stale_options) = start::<RequestChallengeResponse>(&router, "/authentication/start").await;
    let (id, options) = start::<RequestChallengeResponse>(&router, "/authentication/start").await;
    let payload = json!({"challenge_id": id, "credential": auth.assertion(&options, 2)});
    assert_eq!(
        post(&router, "/authentication/finish", as_body(&payload)).await.0,
        StatusCode::OK
    );

    let payload = json!({"challenge_id": stale_id, "credential": auth.assertion(&stale_options, 1)});
    assert_eq!(
        post(&router, "/authentication/finish", as_body(&payload)).await.0,
        StatusCode::UNAUTHORIZED
    );
}
