//! Server-side passkey registration and authentication using WebAuthn.
//!
//! Use a distinct random account [Uuid] as the WebAuthn user handle. Bind registration to
//! an authenticated enrollment session, and save the resulting [Passkey] against that account.
//! For authentication, bind the challenge ID to the initiating browser session and establish
//! a login session only after verification and persistence of any credential updates.
//!
//! ```
//! use laravel_rust_webauthn::{Url, Uuid, WebAuthnConfig, WebAuthnService};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let config = WebAuthnConfig::builder("example.com", Url::parse("https://example.com")?)
//!     .build()?;
//! let service = WebAuthnService::new(config)?;
//! let start = service.begin_registration(Uuid::new_v4(), "alice", "Alice", None)?;
//! // Save start.challenge_id in the session and send start.options to the browser.
//! # Ok(())
//! # }
//! ```

mod config;
mod error;
mod service;
mod store;

#[cfg(feature = "laravel")]
pub mod laravel;

pub use config::{WebAuthnConfig, WebAuthnConfigBuilder};
pub use error::WebAuthnError;
pub use service::{
    AuthenticationStart, RegisteredPasskey, RegistrationStart, VerifiedAssertion, WebAuthnService,
};
pub use store::{
    ChallengeId, ChallengeStore, MemoryChallengeStore, StoredAuthentication,
    StoredDiscoverableAuthentication, StoredRegistration,
};
pub use webauthn_rs::prelude::{
    AuthenticationResult, CreationChallengeResponse, CredentialID, DiscoverableAuthentication, Passkey,
    PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse, Url, Uuid,
};

/// Return the version of this crate.
///
/// ```
/// assert_eq!(laravel_rust_webauthn::version(), env!("CARGO_PKG_VERSION"));
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
