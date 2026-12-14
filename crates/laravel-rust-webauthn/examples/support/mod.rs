//! Synthetic ES256 authenticator for examples and tests.
#![allow(
    clippy::unwrap_used,
    reason = "invalid synthetic fixtures should fail immediately"
)]

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use laravel_rust_webauthn::{
    CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse,
    Url, WebAuthnConfig, WebAuthnService,
};
use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use serde_cbor_2::Value;
use serde_json::json;
use sha2::{Digest as _, Sha256};

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const ATTESTED_DATA: u8 = 0x40;

pub const ORIGIN: &str = "https://example.test";

pub fn config() -> laravel_rust_webauthn::WebAuthnConfigBuilder {
    WebAuthnConfig::builder("example.test", Url::parse(ORIGIN).unwrap())
}

pub fn service() -> WebAuthnService {
    WebAuthnService::new(config().build().unwrap()).unwrap()
}

pub struct Authenticator {
    key: SigningKey,
    credential_id: [u8; 32],
    user_handle: Option<Vec<u8>>,
}

pub struct CeremonyData {
    pub kind: &'static str,
    pub challenge: Vec<u8>,
    pub origin: String,
    pub cross_origin: bool,
    pub top_origin: Option<String>,
    pub rp_id: String,
    pub flags: u8,
}

impl CeremonyData {
    fn new(kind: &'static str, challenge: &[u8], rp_id: &str, flags: u8) -> Self {
        Self {
            kind,
            challenge: challenge.to_vec(),
            origin: ORIGIN.to_owned(),
            cross_origin: false,
            top_origin: None,
            rp_id: rp_id.to_owned(),
            flags,
        }
    }

    fn client_data(&self) -> Vec<u8> {
        let mut obj = serde_json::Map::new();
        obj.insert("type".to_owned(), json!(self.kind));
        obj.insert(
            "challenge".to_owned(),
            json!(URL_SAFE_NO_PAD.encode(&self.challenge)),
        );
        obj.insert("origin".to_owned(), json!(self.origin));
        obj.insert("crossOrigin".to_owned(), json!(self.cross_origin));
        if let Some(top_origin) = &self.top_origin {
            obj.insert("topOrigin".to_owned(), json!(top_origin));
        }
        serde_json::to_vec(&serde_json::Value::Object(obj)).unwrap()
    }

    fn authenticator_data(&self, counter: u32) -> Vec<u8> {
        let mut data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        data.push(self.flags);
        data.extend_from_slice(&counter.to_be_bytes());
        data
    }
}

impl Authenticator {
    pub fn new(seed: u8) -> Self {
        Self {
            key: SigningKey::from_bytes(&[seed; 32].into()).unwrap(),
            credential_id: [seed; 32],
            user_handle: None,
        }
    }

    pub fn register(&mut self, options: &CreationChallengeResponse) -> RegisterPublicKeyCredential {
        self.register_with(options, |_| {})
    }

    pub fn register_with(
        &mut self,
        options: &CreationChallengeResponse,
        configure: impl FnOnce(&mut CeremonyData),
    ) -> RegisterPublicKeyCredential {
        let options = &options.public_key;
        self.user_handle = Some(options.user.id.clone());
        let mut ceremony = CeremonyData::new(
            "webauthn.create",
            &options.challenge,
            &options.rp.id,
            USER_PRESENT | USER_VERIFIED | ATTESTED_DATA,
        );
        configure(&mut ceremony);

        let point = self.key.verifying_key().to_sec1_point(false);
        let cose_key = Value::Map(BTreeMap::from([
            (Value::Integer(1), Value::Integer(2)),  // kty: EC2
            (Value::Integer(3), Value::Integer(-7)), // alg: ES256
            (Value::Integer(-1), Value::Integer(1)), // crv: P-256
            (Value::Integer(-2), Value::Bytes(point.x().unwrap().to_vec())),
            (Value::Integer(-3), Value::Bytes(point.y().unwrap().to_vec())),
        ]));
        let mut auth_data = ceremony.authenticator_data(0);
        auth_data.extend_from_slice(&[0; 16]); // AAGUID for none attestation
        auth_data.extend_from_slice(&32u16.to_be_bytes());
        auth_data.extend_from_slice(&self.credential_id);
        auth_data.extend_from_slice(&serde_cbor_2::to_vec(&cose_key).unwrap());
        let attestation = Value::Map(BTreeMap::from([
            (Value::Text("fmt".into()), Value::Text("none".into())),
            (Value::Text("attStmt".into()), Value::Map(BTreeMap::new())),
            (Value::Text("authData".into()), Value::Bytes(auth_data)),
        ]));

        let id = URL_SAFE_NO_PAD.encode(self.credential_id);
        serde_json::from_value(json!({
            "type": "public-key",
            "id": id,
            "rawId": id,
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(serde_cbor_2::to_vec(&attestation).unwrap()),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(ceremony.client_data()),
                "transports": ["internal"],
            },
            "clientExtensionResults": {},
        }))
        .unwrap()
    }

    pub fn assertion(&self, options: &RequestChallengeResponse, counter: u32) -> PublicKeyCredential {
        self.assertion_with(options, counter, |_| {})
    }

    pub fn assertion_with(
        &self,
        options: &RequestChallengeResponse,
        counter: u32,
        configure: impl FnOnce(&mut CeremonyData),
    ) -> PublicKeyCredential {
        let options = &options.public_key;
        let mut ceremony = CeremonyData::new(
            "webauthn.get",
            &options.challenge,
            &options.rp_id,
            USER_PRESENT | USER_VERIFIED,
        );
        configure(&mut ceremony);
        let auth_data = ceremony.authenticator_data(counter);
        let client_data = ceremony.client_data();
        let signature = self.sign(&auth_data, &client_data);
        let id = URL_SAFE_NO_PAD.encode(self.credential_id);
        serde_json::from_value(json!({
            "type": "public-key",
            "id": id,
            "rawId": id,
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(auth_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "signature": URL_SAFE_NO_PAD.encode(signature),
                "userHandle": self.user_handle.as_ref().map(|handle| URL_SAFE_NO_PAD.encode(handle)),
            },
            "clientExtensionResults": {},
        }))
        .unwrap()
    }

    pub fn sign(&self, auth_data: &[u8], client_data: &[u8]) -> Vec<u8> {
        let mut signed = auth_data.to_vec();
        signed.extend_from_slice(&Sha256::digest(client_data));
        let signature: Signature = self.key.sign(&signed);
        signature.to_der().as_bytes().to_vec()
    }
}
