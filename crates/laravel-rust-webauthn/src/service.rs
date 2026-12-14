use std::{
    fmt,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{DiscoverableKey, Webauthn};
use webauthn_rs_proto::ResidentKeyRequirement;

use crate::{
    AuthenticationResult, ChallengeId, ChallengeStore, CreationChallengeResponse, CredentialID,
    DiscoverableAuthentication, MemoryChallengeStore, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse, StoredAuthentication,
    StoredDiscoverableAuthentication, StoredRegistration, Uuid, WebAuthnConfig, WebAuthnError,
    config::valid_name,
};

/// A registration challenge to return to the browser. See [WebAuthnService::begin_registration].
#[derive(Clone, Serialize)]
pub struct RegistrationStart {
    /// Opaque ID for consuming the pending registration.
    pub challenge_id: ChallengeId,
    /// Options for the browser's WebAuthn credential creation call.
    pub options: CreationChallengeResponse,
    /// Exclusive Unix expiration timestamp in seconds.
    pub expires_at: u64,
}

/// An assertion challenge to return to the browser. See [WebAuthnService::begin_authentication].
#[derive(Clone, Serialize)]
pub struct AuthenticationStart {
    /// Opaque ID for consuming the pending authentication.
    pub challenge_id: ChallengeId,
    /// Options for the browser's WebAuthn assertion call.
    pub options: RequestChallengeResponse,
    /// Exclusive Unix expiration timestamp in seconds.
    pub expires_at: u64,
}

/// A verified enrollment. Store the credential under a unique credential ID in your database.
///
/// ```
/// use laravel_rust_webauthn::RegisteredPasskey;
/// fn credential_for_storage(enrollment: RegisteredPasskey) -> serde_json::Result<Vec<u8>> {
///     serde_json::to_vec(&enrollment.passkey)
/// }
/// ```
pub struct RegisteredPasskey {
    /// Account that initiated the enrollment.
    pub user_id: Uuid,
    /// The new passkey to associate with the account.
    pub passkey: Passkey,
}

/// A cryptographically verified WebAuthn assertion.
///
/// Persist updates to the credential before issuing a login session. To guard against
/// concurrent assertions based on stale credential state, compare against the latest
/// stored counter in the same transaction that persists the update.
///
/// ```
/// use laravel_rust_webauthn::{Passkey, VerifiedAssertion};
/// fn update(assertion: &VerifiedAssertion, stored_passkey: &mut Passkey) -> Option<bool> {
///     assert!(assertion.user_verified());
///     assert_eq!(assertion.credential_id(), stored_passkey.cred_id());
///     assertion.apply_to(stored_passkey)
/// }
/// ```
pub struct VerifiedAssertion {
    /// Account bound to the ceremony, when supplied or resolved.
    pub user_id: Option<Uuid>,
    /// Verified credential metadata and counter.
    pub result: AuthenticationResult,
}

impl VerifiedAssertion {
    /// Return the ID of the credential that signed the assertion.
    pub fn credential_id(&self) -> &CredentialID {
        self.result.cred_id()
    }

    /// Return the authenticator's signature counter.
    pub fn counter(&self) -> u32 {
        self.result.counter()
    }

    /// Indicate whether the credential snapshot used by the verifier needs an update.
    pub fn needs_update(&self) -> bool {
        self.result.needs_update()
    }

    /// Indicate whether the authenticator verified the user.
    pub fn user_verified(&self) -> bool {
        self.result.user_verified()
    }

    /// Indicate whether the authenticator reports this credential as backed up.
    pub fn backup_state(&self) -> bool {
        self.result.backup_state()
    }

    /// Indicate whether the credential can be backed up.
    pub fn backup_eligible(&self) -> bool {
        self.result.backup_eligible()
    }

    /// Update the matching credential. Return `None` if its ID differs or
    /// `Some(changed)` if it matches.
    pub fn apply_to(&self, passkey: &mut Passkey) -> Option<bool> {
        passkey.update_credential(&self.result)
    }
}

/// A relying-party verifier with optional single-use server-side ceremony persistence.
///
/// Clones share the verifier and challenge store. See the [crate-level example](crate)
/// to configure a service and begin an enrollment ceremony.
pub struct WebAuthnService<S: ChallengeStore = MemoryChallengeStore> {
    verifier: Arc<Webauthn>,
    store: Arc<S>,
    ttl_secs: u64,
    clock: Arc<dyn Fn() -> Result<u64, WebAuthnError> + Send + Sync>,
}

impl<S: ChallengeStore> Clone for WebAuthnService<S> {
    fn clone(&self) -> Self {
        Self {
            verifier: Arc::clone(&self.verifier),
            store: Arc::clone(&self.store),
            ttl_secs: self.ttl_secs,
            clock: Arc::clone(&self.clock),
        }
    }
}

impl<S: ChallengeStore> fmt::Debug for WebAuthnService<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnService")
            .field("challenge_ttl_secs", &self.ttl_secs)
            .finish_non_exhaustive()
    }
}

impl WebAuthnService {
    /// Construct a service with a shared in-process challenge store sized from the configuration.
    pub fn new(config: WebAuthnConfig) -> Result<Self, WebAuthnError> {
        let store = MemoryChallengeStore::new(config.max_pending_challenges);
        Self::with_store(config, store)
    }
}

impl<S: ChallengeStore> WebAuthnService<S> {
    /// Construct a service using the supplied trusted store.
    pub fn with_store(config: WebAuthnConfig, store: S) -> Result<Self, WebAuthnError> {
        Ok(Self {
            verifier: Arc::new(config.verifier()?),
            store: Arc::new(store),
            ttl_secs: config.challenge_ttl.as_secs() + u64::from(config.challenge_ttl.subsec_nanos() != 0),
            clock: Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|time| time.as_secs())
                    .map_err(|_| WebAuthnError::InvalidClock)
            }),
        })
    }

    /// Supply a trusted Unix clock in seconds. Use a shared clock source across instances.
    ///
    /// ```
    /// use laravel_rust_webauthn::WebAuthnService;
    /// fn with_test_clock(service: WebAuthnService) -> WebAuthnService {
    ///     service.with_clock(|| 1_800_000_000)
    /// }
    /// ```
    #[must_use]
    pub fn with_clock(mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(move || Ok(clock()));
        self
    }

    /// Start a registration for an authenticated account and retain its state until completion.
    /// See the [crate-level example](crate).
    pub fn begin_registration(
        &self,
        user_id: Uuid,
        username: &str,
        display_name: &str,
        exclude_credentials: Option<Vec<CredentialID>>,
    ) -> Result<RegistrationStart, WebAuthnError> {
        let (options, state) =
            self.start_registration_stateless(user_id, username, display_name, exclude_credentials)?;
        let (challenge_id, now, expires_at) = self.new_challenge()?;
        self.store.insert_registration(
            challenge_id.clone(),
            StoredRegistration {
                user_id,
                state,
                expires_at_unix_secs: expires_at,
            },
            now,
        )?;
        Ok(RegistrationStart {
            challenge_id,
            options,
            expires_at,
        })
    }

    /// Consume the session-bound registration challenge and verify the attestation.
    /// Store the returned [RegisteredPasskey] under its account and credential ID.
    ///
    /// ```
    /// use laravel_rust_webauthn::{
    ///     ChallengeId, RegisterPublicKeyCredential, RegisteredPasskey, WebAuthnError, WebAuthnService,
    /// };
    /// fn finish(service: &WebAuthnService, session_id: &ChallengeId, response: &RegisterPublicKeyCredential)
    ///     -> Result<RegisteredPasskey, WebAuthnError> {
    ///     service.finish_registration(session_id, response)
    /// }
    /// ```
    pub fn finish_registration(
        &self,
        challenge_id: &ChallengeId,
        response: &RegisterPublicKeyCredential,
    ) -> Result<RegisteredPasskey, WebAuthnError> {
        let stored = self
            .store
            .take_registration(challenge_id)?
            .ok_or(WebAuthnError::ChallengeNotFound)?;
        self.require_fresh(stored.expires_at_unix_secs)?;
        let passkey = self.verify_registration_stateless(response, &stored.state)?;
        Ok(RegisteredPasskey {
            user_id: stored.user_id,
            passkey,
        })
    }

    /// Start an assertion for the given account and its credentials.
    ///
    /// ```
    /// use laravel_rust_webauthn::{Passkey, Uuid, WebAuthnService};
    /// fn start(service: &WebAuthnService, account: Uuid, passkey: &Passkey)
    ///     -> Result<(), laravel_rust_webauthn::WebAuthnError> {
    ///     let challenge = service.begin_authentication(account, std::slice::from_ref(passkey))?;
    ///     Ok(())
    /// }
    /// ```
    pub fn begin_authentication(
        &self,
        user_id: Uuid,
        allow_credentials: &[Passkey],
    ) -> Result<AuthenticationStart, WebAuthnError> {
        let (options, state) = self.start_authentication_stateless(allow_credentials)?;
        let (challenge_id, now, expires_at) = self.new_challenge()?;
        self.store.insert_authentication(
            challenge_id.clone(),
            StoredAuthentication {
                user_id,
                state,
                expires_at_unix_secs: expires_at,
            },
            now,
        )?;
        Ok(AuthenticationStart {
            challenge_id,
            options,
            expires_at,
        })
    }

    /// Consume the session-bound authentication challenge and verify the assertion.
    /// See [VerifiedAssertion] for credential update handling.
    ///
    /// ```
    /// use laravel_rust_webauthn::{
    ///     ChallengeId, PublicKeyCredential, VerifiedAssertion, WebAuthnError, WebAuthnService,
    /// };
    /// fn finish(service: &WebAuthnService, session_id: &ChallengeId, response: &PublicKeyCredential)
    ///     -> Result<VerifiedAssertion, WebAuthnError> {
    ///     service.finish_authentication(session_id, response)
    /// }
    /// ```
    pub fn finish_authentication(
        &self,
        challenge_id: &ChallengeId,
        response: &PublicKeyCredential,
    ) -> Result<VerifiedAssertion, WebAuthnError> {
        let stored = self
            .store
            .take_authentication(challenge_id)?
            .ok_or(WebAuthnError::ChallengeNotFound)?;
        self.require_fresh(stored.expires_at_unix_secs)?;
        self.verify_authentication_stateless(Some(stored.user_id), response, &stored.state)
    }

    /// Start a conditional WebAuthn assertion for a discoverable credential.
    ///
    /// ```
    /// use laravel_rust_webauthn::{AuthenticationStart, WebAuthnError, WebAuthnService};
    /// fn autofill(service: &WebAuthnService) -> Result<AuthenticationStart, WebAuthnError> {
    ///     service.begin_discoverable_authentication()
    /// }
    /// ```
    pub fn begin_discoverable_authentication(&self) -> Result<AuthenticationStart, WebAuthnError> {
        let (options, state) = self.start_discoverable_stateless()?;
        let (challenge_id, now, expires_at) = self.new_challenge()?;
        self.store.insert_discoverable(
            challenge_id.clone(),
            StoredDiscoverableAuthentication {
                state,
                expires_at_unix_secs: expires_at,
            },
            now,
        )?;
        Ok(AuthenticationStart {
            challenge_id,
            options,
            expires_at,
        })
    }

    /// Consume the session-bound challenge, look up the account's credential and verify the assertion.
    /// The lookup must match both the account and credential ID in trusted storage.
    ///
    /// ```
    /// use laravel_rust_webauthn::{ChallengeId, PublicKeyCredential, RegisteredPasskey, WebAuthnService};
    /// fn finish(service: &WebAuthnService, id: &ChallengeId, response: &PublicKeyCredential,
    ///     enrollment: &RegisteredPasskey) -> Result<(), laravel_rust_webauthn::WebAuthnError> {
    ///     let assertion = service.finish_discoverable_authentication(id, response, |user, cred| {
    ///         (user == enrollment.user_id && cred == enrollment.passkey.cred_id())
    ///             .then(|| enrollment.passkey.clone())
    ///     })?;
    ///     Ok(())
    /// }
    /// ```
    pub fn finish_discoverable_authentication<F>(
        &self,
        challenge_id: &ChallengeId,
        response: &PublicKeyCredential,
        lookup: F,
    ) -> Result<VerifiedAssertion, WebAuthnError>
    where
        F: FnOnce(Uuid, &CredentialID) -> Option<Passkey>,
    {
        let stored = self
            .store
            .take_discoverable(challenge_id)?
            .ok_or(WebAuthnError::ChallengeNotFound)?;
        self.require_fresh(stored.expires_at_unix_secs)?;
        self.verify_discoverable_stateless(response, stored.state, lookup)
    }

    /// Build registration options and confidential state. Bind the state to the
    /// authenticated account and browser session in trusted server-side storage.
    ///
    /// ```
    /// use laravel_rust_webauthn::{CreationChallengeResponse, Uuid, WebAuthnService};
    /// fn start(service: &WebAuthnService, user_id: Uuid)
    ///     -> Result<(CreationChallengeResponse, Vec<u8>), Box<dyn std::error::Error>> {
    ///     let (options, state) = service.start_registration_stateless(user_id, "alice", "Alice", None)?;
    ///     Ok((options, serde_json::to_vec(&state)?))
    /// }
    /// ```
    pub fn start_registration_stateless(
        &self,
        user_id: Uuid,
        username: &str,
        display_name: &str,
        exclude_credentials: Option<Vec<CredentialID>>,
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), WebAuthnError> {
        if !valid_name(username) || !valid_name(display_name) {
            return Err(WebAuthnError::InvalidInput);
        }
        let (mut options, state) = self
            .verifier
            .start_passkey_registration(user_id, username, display_name, exclude_credentials)
            .map_err(|_| WebAuthnError::CeremonyStartFailed)?;
        if let Some(selection) = &mut options.public_key.authenticator_selection {
            selection.resident_key = Some(ResidentKeyRequirement::Preferred);
        }
        Ok((options, state))
    }

    /// Verify registration using trusted state that the caller has atomically consumed
    /// and checked for expiry. Associate the resulting key with the account bound to that state.
    ///
    /// ```
    /// use laravel_rust_webauthn::{Passkey, RegisterPublicKeyCredential, WebAuthnService};
    /// fn verify(service: &WebAuthnService, response: &RegisterPublicKeyCredential, state: &[u8])
    ///     -> Result<Passkey, Box<dyn std::error::Error>> {
    ///     let state = serde_json::from_slice(state)?;
    ///     Ok(service.verify_registration_stateless(response, &state)?)
    /// }
    /// ```
    pub fn verify_registration_stateless(
        &self,
        response: &RegisterPublicKeyCredential,
        state: &PasskeyRegistration,
    ) -> Result<Passkey, WebAuthnError> {
        let passkey = self
            .verifier
            .finish_passkey_registration(response, state)
            .map_err(|_| WebAuthnError::VerificationFailed)?;
        if response.type_ != "public-key" {
            return Err(WebAuthnError::VerificationFailed);
        }
        check_same_origin_client_data(&response.response.client_data_json)?;
        Ok(passkey)
    }

    /// Build assertion options and confidential state using the credential owner's passkeys.
    /// Bind the owner and session to the state and persist it in trusted server-side storage.
    ///
    /// ```
    /// use laravel_rust_webauthn::{Passkey, RequestChallengeResponse, WebAuthnService};
    /// fn start(service: &WebAuthnService, passkeys: &[Passkey])
    ///     -> Result<(RequestChallengeResponse, Vec<u8>), Box<dyn std::error::Error>> {
    ///     let (options, state) = service.start_authentication_stateless(passkeys)?;
    ///     Ok((options, serde_json::to_vec(&state)?))
    /// }
    /// ```
    pub fn start_authentication_stateless(
        &self,
        allow_credentials: &[Passkey],
    ) -> Result<(RequestChallengeResponse, PasskeyAuthentication), WebAuthnError> {
        if allow_credentials.is_empty() {
            return Err(WebAuthnError::NoCredentials);
        }
        self.verifier
            .start_passkey_authentication(allow_credentials)
            .map_err(|_| WebAuthnError::CeremonyStartFailed)
    }

    /// Verify an assertion using trusted state that the caller has atomically consumed and
    /// checked for expiry. Supply the original trusted account ID if it was persisted with
    /// the state. If omitted, the caller must identify the account by verified credential ID.
    ///
    /// ```
    /// use laravel_rust_webauthn::{PublicKeyCredential, Uuid, VerifiedAssertion, WebAuthnService};
    /// fn verify(service: &WebAuthnService, account: Uuid, response: &PublicKeyCredential, state: &[u8])
    ///     -> Result<VerifiedAssertion, Box<dyn std::error::Error>> {
    ///     let state = serde_json::from_slice(state)?;
    ///     Ok(service.verify_authentication_stateless(Some(account), response, &state)?)
    /// }
    /// ```
    pub fn verify_authentication_stateless(
        &self,
        user_id: Option<Uuid>,
        response: &PublicKeyCredential,
        state: &PasskeyAuthentication,
    ) -> Result<VerifiedAssertion, WebAuthnError> {
        let result = self
            .verifier
            .finish_passkey_authentication(response, state)
            .map_err(|_| WebAuthnError::VerificationFailed)?;
        if let (Some(user_id), Some(handle)) = (user_id, response.get_user_unique_id())
            && handle != user_id.as_bytes()
        {
            return Err(WebAuthnError::VerificationFailed);
        }
        verified_assertion(response, result, user_id)
    }

    /// Build discoverable assertion options and confidential state.
    /// Bind the state to the browser session in trusted server-side storage.
    ///
    /// ```
    /// use laravel_rust_webauthn::{RequestChallengeResponse, WebAuthnService};
    /// fn start(service: &WebAuthnService)
    ///     -> Result<(RequestChallengeResponse, Vec<u8>), Box<dyn std::error::Error>> {
    ///     let (options, state) = service.start_discoverable_stateless()?;
    ///     Ok((options, serde_json::to_vec(&state)?))
    /// }
    /// ```
    pub fn start_discoverable_stateless(
        &self,
    ) -> Result<(RequestChallengeResponse, DiscoverableAuthentication), WebAuthnError> {
        self.verifier
            .start_discoverable_authentication()
            .map_err(|_| WebAuthnError::CeremonyStartFailed)
    }

    /// Extract untrusted credential lookup hints from a discoverable assertion.
    /// Use both values to look up a key and call [Self::verify_discoverable_stateless]
    /// before making any authentication decision.
    pub fn identify_discoverable(
        &self,
        response: &PublicKeyCredential,
    ) -> Result<(Uuid, CredentialID), WebAuthnError> {
        self.verifier
            .identify_discoverable_authentication(response)
            .map(|(user_id, credential_id)| (user_id, credential_id.to_vec()))
            .map_err(|_| WebAuthnError::VerificationFailed)
    }

    /// Verify a discoverable assertion using trusted state that the caller has atomically
    /// consumed and checked for expiry. The lookup must match both supplied identifiers.
    ///
    /// ```
    /// use laravel_rust_webauthn::{PublicKeyCredential, RegisteredPasskey, VerifiedAssertion, WebAuthnService};
    /// fn verify(service: &WebAuthnService, response: &PublicKeyCredential, state: &[u8], key: &RegisteredPasskey)
    ///     -> Result<VerifiedAssertion, Box<dyn std::error::Error>> {
    ///     let state = serde_json::from_slice(state)?;
    ///     Ok(service.verify_discoverable_stateless(response, state, |user, cred| {
    ///         (user == key.user_id && cred == key.passkey.cred_id()).then(|| key.passkey.clone())
    ///     })?)
    /// }
    /// ```
    pub fn verify_discoverable_stateless<F>(
        &self,
        response: &PublicKeyCredential,
        state: DiscoverableAuthentication,
        lookup: F,
    ) -> Result<VerifiedAssertion, WebAuthnError>
    where
        F: FnOnce(Uuid, &CredentialID) -> Option<Passkey>,
    {
        let (user_id, credential_id) = self.identify_discoverable(response)?;
        let passkey = lookup(user_id, &credential_id).ok_or(WebAuthnError::CredentialNotFound)?;
        // Use the DiscoverableKey-based API for webauthn-rs 0.6 compatibility.
        #[allow(deprecated)]
        let result = self
            .verifier
            .finish_discoverable_authentication(response, state, &[DiscoverableKey::from(&passkey)])
            .map_err(|_| WebAuthnError::VerificationFailed)?;
        verified_assertion(response, result, Some(user_id))
    }

    fn new_challenge(&self) -> Result<(ChallengeId, u64, u64), WebAuthnError> {
        let now = (self.clock)()?;
        let expires_at = now
            .checked_add(self.ttl_secs)
            .ok_or(WebAuthnError::InvalidClock)?;
        Ok((ChallengeId::generate()?, now, expires_at))
    }

    fn require_fresh(&self, expires_at: u64) -> Result<(), WebAuthnError> {
        if (self.clock)()? >= expires_at {
            return Err(WebAuthnError::ChallengeExpired);
        }
        Ok(())
    }
}

fn verified_assertion(
    response: &PublicKeyCredential,
    result: AuthenticationResult,
    user_id: Option<Uuid>,
) -> Result<VerifiedAssertion, WebAuthnError> {
    if response.type_ != "public-key" {
        return Err(WebAuthnError::VerificationFailed);
    }
    check_same_origin_client_data(&response.response.client_data_json)?;
    Ok(VerifiedAssertion { user_id, result })
}

fn check_same_origin_client_data(client_data_json: &[u8]) -> Result<(), WebAuthnError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Context {
        cross_origin: Option<bool>,
        #[serde(default, deserialize_with = "present")]
        top_origin: bool,
    }

    fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
        let value = Option::<serde::de::IgnoredAny>::deserialize(deserializer)?;
        Ok(value.is_some())
    }

    // Enforce the package's same-origin policy on both registration and assertion ceremonies:
    // reject crossOrigin: true and reject any non-null topOrigin field (WebAuthn Level 3).
    let context: Context =
        serde_json::from_slice(client_data_json).map_err(|_| WebAuthnError::VerificationFailed)?;
    if context.cross_origin.unwrap_or(false) || context.top_origin {
        return Err(WebAuthnError::VerificationFailed);
    }
    Ok(())
}
