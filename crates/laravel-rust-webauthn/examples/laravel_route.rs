//! Build a Laravel application with WebAuthn routes for a synthetic test account.

#[path = "support/routes.rs"]
mod routes;

use laravel_rust_webauthn::{Url, WebAuthnConfig, WebAuthnService};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = WebAuthnConfig::builder("example.test", Url::parse("https://example.test")?).build()?;
    let service = WebAuthnService::new(config)?;
    let _router = routes::application(service).into_router();
    Ok(())
}
