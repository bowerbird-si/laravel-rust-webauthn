use std::time::Duration;

use webauthn_rs::prelude::{Webauthn, WebauthnBuilder};

use crate::{Url, WebAuthnError};

/// Validated relying-party settings.
///
/// ```
/// use std::time::Duration;
/// use laravel_rust_webauthn::{Url, WebAuthnConfig};
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let config = WebAuthnConfig::builder("example.com", Url::parse("https://example.com")?)
///     .with_rp_name("Example")
///     .with_allowed_sub_origin(Url::parse("https://login.example.com")?)
///     .with_challenge_ttl(Duration::from_secs(120))
///     .with_max_pending_challenges(5_000)
///     .build()?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct WebAuthnConfig {
    rp_id: String,
    rp_origin: Url,
    rp_name: Option<String>,
    sub_origins: Vec<Url>,
    pub(crate) challenge_ttl: Duration,
    pub(crate) max_pending_challenges: usize,
}

impl WebAuthnConfig {
    /// Start configuring an RP ID in canonical DNS form and its primary origin.
    /// The default lifetime is 300 seconds and the default store capacity is 10,000.
    pub fn builder(rp_id: impl Into<String>, rp_origin: Url) -> WebAuthnConfigBuilder {
        WebAuthnConfigBuilder {
            config: Self {
                rp_id: rp_id.into(),
                rp_origin,
                rp_name: None,
                sub_origins: Vec::new(),
                challenge_ttl: Duration::from_secs(300),
                max_pending_challenges: 10_000,
            },
            insecure_localhost: false,
        }
    }

    pub(crate) fn verifier(&self) -> Result<Webauthn, WebAuthnError> {
        let mut builder = WebauthnBuilder::new(&self.rp_id, &self.rp_origin)
            .map_err(|_| WebAuthnError::InvalidConfig)?
            .timeout(self.challenge_ttl);
        if let Some(name) = &self.rp_name {
            builder = builder.rp_name(name);
        }
        for origin in &self.sub_origins {
            builder = builder.append_allowed_origin(origin);
        }
        builder.build().map_err(|_| WebAuthnError::InvalidConfig)
    }
}

/// Builder for validated [WebAuthnConfig] settings. See [WebAuthnConfig] for an example.
#[derive(Clone, Debug)]
#[must_use]
pub struct WebAuthnConfigBuilder {
    config: WebAuthnConfig,
    insecure_localhost: bool,
}

impl WebAuthnConfigBuilder {
    /// Permit `http://localhost` with RP ID `localhost` for local development.
    /// WebAuthn requires a DNS domain for the RP ID.
    pub fn allow_insecure_localhost(mut self) -> Self {
        self.insecure_localhost = true;
        self
    }

    /// Set the relying party display name presented by the browser.
    pub fn with_rp_name(mut self, name: impl Into<String>) -> Self {
        self.config.rp_name = Some(name.into());
        self
    }

    /// Allow a specific HTTPS origin within the RP ID's domain.
    /// The configured port is part of the origin.
    pub fn with_allowed_sub_origin(mut self, url: Url) -> Self {
        self.config.sub_origins.push(url);
        self
    }

    /// Set the challenge lifetime, from 30 to 900 seconds inclusive.
    /// The store rounds fractional lifetimes up to the next second.
    pub fn with_challenge_ttl(mut self, ttl: Duration) -> Self {
        self.config.challenge_ttl = ttl;
        self
    }

    /// Set the built-in store capacity, from one to one million entries inclusive.
    pub fn with_max_pending_challenges(mut self, max: usize) -> Self {
        self.config.max_pending_challenges = max;
        self
    }

    /// Validate the RP ID, origins, lifetime, display name and capacity.
    ///
    /// ```
    /// use laravel_rust_webauthn::{Url, WebAuthnConfig};
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = WebAuthnConfig::builder("localhost", Url::parse("http://localhost:3000")?)
    ///     .allow_insecure_localhost()
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn build(self) -> Result<WebAuthnConfig, WebAuthnError> {
        let config = self.config;
        let rp_id = config.rp_id.as_str();
        let ttl = config.challenge_ttl;
        if !valid_hostname(rp_id)
            || !valid_origin(&config.rp_origin, rp_id, self.insecure_localhost)
            || config
                .sub_origins
                .iter()
                .any(|url| !valid_origin(url, rp_id, false))
            || config.rp_name.as_deref().is_some_and(|name| !valid_name(name))
            || !(Duration::from_secs(30)..=Duration::from_secs(900)).contains(&ttl)
            || !(1..=1_000_000).contains(&config.max_pending_challenges)
        {
            return Err(WebAuthnError::InvalidConfig);
        }
        Ok(config)
    }
}

fn valid_hostname(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

fn valid_origin(url: &Url, rp_id: &str, insecure_localhost: bool) -> bool {
    let Some(domain) = url.domain() else {
        return false;
    };
    (url.scheme() == "https"
        || (insecure_localhost && url.scheme() == "http" && domain == "localhost" && rp_id == domain))
        && valid_hostname(domain)
        && (domain == rp_id
            || domain
                .strip_suffix(rp_id)
                .is_some_and(|prefix| prefix.ends_with('.')))
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
}

pub(crate) fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && !name.chars().any(char::is_control)
}
