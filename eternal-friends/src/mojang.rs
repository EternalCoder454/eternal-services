//! Mojang's `hasJoined`: whether a player joined the session server with the
//! given `serverId`, which only the account's owner can do.

use serde::Deserialize;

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
        Self {
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .expect("an HTTP client"),
            base: base.trim_end_matches('/').to_owned(),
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
        if resp.status() == reqwest::StatusCode::OK {
            Ok(Some(resp.json().await?))
        } else {
            Ok(None)
        }
    }
}
