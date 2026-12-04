use reqwest::header::{AUTHORIZATION, HeaderMap};

use crate::{
    error::{Error, InternalErrorKind},
    id::LogtailPrivateId,
    model::LogEntry,
};

/// A logtail client. The write-side logtail API is simple, and so is this struct. Create a client
/// with [`LogtailClient::new()`] and then send entries with [`LogtailClient::post_log_entry()`].
/// When control sends a log auth token, this should be passed to
/// [`LogtailClient::update_auth_token()`].
pub struct LogtailClient {
    client: reqwest::Client,
    logtail_url: String,
    auth_token: String,
}

impl LogtailClient {
    /// Create a new logtail client sending to the given [`LogtailPrivateId`]. The first time this
    /// method is called, `features_str` will be used to initialize the message sent with metrics
    /// exports. It should contain the cargo features used to compile the `tailscale` crate.
    pub fn new(collection: &str, logtail_privateid: LogtailPrivateId, features_str: &str) -> Self {
        crate::model::init_metrics_export_text(features_str);

        let privateid_str = hex::encode(logtail_privateid.0);
        LogtailClient {
            client: reqwest::Client::new(),
            logtail_url: format!(
                "https://log.tailscale.com/c/{}/{}",
                collection, privateid_str
            ),
            auth_token: String::new(),
        }
    }

    /// Store a new logtail auth token sent by control. Future requests to logtail will use this
    /// token.
    pub fn update_auth_token(&mut self, new_token: &String) {
        self.auth_token = new_token.to_owned();
    }

    /// POST a single log entry to logtail. `Ok` means we received a 2xx response. In `Err` cases
    /// it is recommended to back off and retry.
    #[tracing::instrument(skip_all, err)]
    pub async fn post_log_entry(&self, log_entry: &LogEntry<'_>) -> Result<(), Error> {
        let mut req = self
            .client
            .post(&self.logtail_url)
            .body(serde_json::to_vec(log_entry)?);
        if !self.auth_token.is_empty() {
            let mut headers = HeaderMap::new();
            headers.insert(
                AUTHORIZATION,
                format!("Bearer {}", self.auth_token).parse()?,
            );
            req = req.headers(headers);
        }

        let resp = req.send().await?;
        if resp.status().is_success() {
            Ok(())
        } else {
            tracing::error!(status = %resp.status(), "error sending log entry");
            Err(Error::Internal(InternalErrorKind::Http))
        }
    }
}
