//! `factory login` — OAuth device flow (RFC 8628).

use anyhow::{Context, Result};
use factory_api::client::{DeviceTokenOutcome, FactoryClient};
use secrecy::{ExposeSecret, SecretString};
use std::time::Duration;
use tokio::time::Instant;

use crate::api_args::ApiClientArgs;

/// Upper bound on server-supplied device-flow durations, which keeps the
/// deadline arithmetic in range.
const MAX_WAIT_SECS: u64 = 24 * 60 * 60;

/// Server-supplied seconds as a wait in `1s..=MAX_WAIT_SECS`; negative values
/// fall back to 1s rather than wrapping.
fn wait_duration(secs: i64) -> Duration {
    Duration::from_secs(u64::try_from(secs).unwrap_or(1).clamp(1, MAX_WAIT_SECS))
}

/// Request a code, print the verification URL + user code, poll until
/// approved, store the token.
pub(crate) async fn cmd_login(api: &ApiClientArgs, public_base_url: Option<&str>) -> Result<()> {
    let api_url = api.resolved_api_url();
    let client = FactoryClient::anonymous(&api_url)
        .context("failed to initialize control-plane API client")?;
    let code = client
        .device_code()
        .await
        .context("failed to request device code")?;
    crate::terminal::print_untrusted(&format!(
        "Open this URL in your browser to approve:\n  {}\n",
        browser_verification_url(&api_url, public_base_url, &code.verification_uri)
    ))?;
    crate::terminal::print_untrusted(&format!(
        "Enter this user code:              {}\n",
        code.user_code
    ))?;
    let access_token = poll_for_token(code.expires_in, code.interval, async || {
        client
            .device_token_poll(code.device_code.expose_secret())
            .await
            .context("device token poll failed")
    })
    .await?;
    crate::credentials::save(&access_token, &api_url).context("failed to store credentials")?;
    crate::terminal::print_untrusted("Logged in.\n")?;
    Ok(())
}

/// Headless login with a local account: no browser, no device code.
pub(crate) async fn cmd_login_local(api: &ApiClientArgs, username: &str) -> Result<()> {
    let api_url = api.resolved_api_url();
    let client = FactoryClient::anonymous(&api_url)
        .context("failed to initialize control-plane API client")?;
    let password = crate::secret_input::read_password("Password: ")?;
    let access_token = client
        .local_token(username, &password)
        .await
        .context("local login failed")?;
    crate::credentials::save(&access_token, &api_url).context("failed to store credentials")?;
    crate::terminal::print_untrusted("Logged in.\n")?;
    Ok(())
}

fn browser_verification_url(
    api_url: &str,
    public_base_url: Option<&str>,
    verification_uri: &str,
) -> String {
    let base_url = public_base_url
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(api_url);
    format!("{}{}", base_url.trim_end_matches('/'), verification_uri)
}

/// Poll until authorized or a terminal outcome; no sleep outlasts the device
/// code's lifetime, however large the server's interval.
async fn poll_for_token(
    expires_in: i64,
    interval: i64,
    mut poll: impl AsyncFnMut() -> Result<DeviceTokenOutcome>,
) -> Result<SecretString> {
    const EXPIRED: &str = "device code expired before approval; run `factory login` again";
    let deadline = Instant::now() + wait_duration(expires_in);
    let mut interval = wait_duration(interval);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            anyhow::bail!(EXPIRED);
        }
        tokio::time::sleep(interval.min(remaining)).await;
        match poll().await? {
            DeviceTokenOutcome::Authorized { access_token } => return Ok(access_token),
            DeviceTokenOutcome::Pending => {}
            DeviceTokenOutcome::SlowDown { interval_secs } => {
                interval = wait_duration(interval_secs);
            }
            DeviceTokenOutcome::Expired => anyhow::bail!(EXPIRED),
            DeviceTokenOutcome::Consumed => {
                anyhow::bail!("device code already used; run `factory login` again");
            }
            DeviceTokenOutcome::InvalidGrant => {
                anyhow::bail!("device code rejected; run `factory login` again");
            }
            DeviceTokenOutcome::Denied => {
                anyhow::bail!(
                    "device login denied: the approver no longer has access; run `factory login` again"
                );
            }
            DeviceTokenOutcome::Temporary => {
                interval = wait_duration(
                    i64::try_from(interval.as_secs().saturating_mul(2).saturating_add(5))
                        .unwrap_or(i64::MAX),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn huge_server_durations_do_not_panic() {
        let token = poll_for_token(i64::MAX, i64::MAX, async || {
            Ok(DeviceTokenOutcome::Authorized {
                access_token: SecretString::from("t".to_owned()),
            })
        })
        .await
        .unwrap();
        assert_eq!(token.expose_secret(), "t");
    }

    #[tokio::test(start_paused = true)]
    async fn temporary_poll_failure_keeps_polling_until_authorized() {
        let mut calls = 0;
        let token = poll_for_token(600, 1, async || {
            calls += 1;
            if calls == 1 {
                Ok(DeviceTokenOutcome::Temporary)
            } else {
                Ok(DeviceTokenOutcome::Authorized {
                    access_token: SecretString::from("t".to_owned()),
                })
            }
        })
        .await
        .unwrap();
        assert_eq!(token.expose_secret(), "t");
        assert_eq!(calls, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn denied_poll_stops_polling_immediately() {
        let mut calls = 0;
        let err = poll_for_token(600, 1, async || {
            calls += 1;
            Ok(DeviceTokenOutcome::Denied)
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("denied"), "{err}");
        assert_eq!(calls, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_down_sleep_is_capped_by_the_deadline() {
        let started = Instant::now();
        let err = poll_for_token(600, 5, async || {
            Ok(DeviceTokenOutcome::SlowDown {
                interval_secs: i64::MAX,
            })
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("expired"), "{err}");
        assert_eq!(started.elapsed().as_secs(), 600);
    }
}
