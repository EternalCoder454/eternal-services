//! Mojang's `hasJoined`: whether a player joined the session server with the
//! given `serverId`, which only the account's owner can do.

use std::time::Duration;

use serde::Deserialize;

/// Maximum response body size accepted from Mojang's session server (64 KiB).
const MAX_PROFILE_BYTES: u64 = 64 * 1024;

pub struct Mojang {
    client: reqwest::Client,
    base: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Profile {
    /// Without hyphens.
    pub id: String,
    pub name: String,
}

impl Mojang {
    pub fn new(base: &str) -> Self {
        let base = base.trim_end_matches('/').to_owned();
        let require_https = base.starts_with("https://");
        Self {
            client: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .https_only(require_https)
                .pool_max_idle_per_host(16)
                .build()
                .expect("an HTTP client"),
            base,
        }
    }

    /// The profile when `username` joined with `server_id`; None when not.
    pub async fn has_joined(
        &self,
        username: &str,
        server_id: &str,
    ) -> Result<Option<Profile>, reqwest::Error> {
        let resp = self
            .client
            .get(format!("{}/session/minecraft/hasJoined", self.base))
            .query(&[("username", username), ("serverId", server_id)])
            .send()
            .await?;
        if resp.status() != reqwest::StatusCode::OK {
            return Ok(None);
        }
        if resp.content_length().is_some_and(|n| n > MAX_PROFILE_BYTES) {
            return Ok(None);
        }
        let body = resp.bytes().await?;
        if body.len() as u64 > MAX_PROFILE_BYTES {
            return Ok(None);
        }
        Ok(serde_json::from_slice(&body).ok())
    }
}
