/// A WebAuthn failure with a message suitable for logging without ceremony data.
///
/// ```
/// use laravel_rust_webauthn::WebAuthnError;
/// assert_eq!(WebAuthnError::ChallengeNotFound.to_string(), "challenge not found");
/// ```
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WebAuthnError {
    /// The relying party, origin or challenge settings are invalid.
    #[error("invalid WebAuthn configuration")]
    InvalidConfig,
    /// An account name or display name is missing or invalid.
    #[error("invalid WebAuthn input")]
    InvalidInput,
    /// The supplied ID is not a canonical 32-byte base64url token.
    #[error("invalid challenge ID")]
    InvalidChallengeId,
    /// The account has no credentials with which to start authentication.
    #[error("no credentials available")]
    NoCredentials,
    /// No pending ceremony matched the supplied challenge ID and ceremony type.
    #[error("challenge not found")]
    ChallengeNotFound,
    /// The challenge reached its expiration time.
    #[error("challenge expired")]
    ChallengeExpired,
    /// The discoverable credential lookup did not find a matching passkey.
    #[error("credential not found")]
    CredentialNotFound,
    /// The response failed WebAuthn verification.
    #[error("WebAuthn verification failed")]
    VerificationFailed,
    /// The challenge store has reached its capacity.
    #[error("challenge store full")]
    ChallengeStoreFull,
    /// The challenge store could not complete its operation.
    #[error("challenge store unavailable")]
    ChallengeStoreUnavailable,
    /// No valid UTC timestamp or expiration time could be computed.
    #[error("invalid clock")]
    InvalidClock,
    /// The operating system could not supply randomness for the challenge ID.
    #[error("randomness unavailable")]
    RandomnessUnavailable,
    /// The verifier could not start a ceremony.
    #[error("could not start WebAuthn ceremony")]
    CeremonyStartFailed,
}
