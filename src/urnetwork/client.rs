use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::error::UrNetworkError;
use crate::secret::SecretString;
use crate::urnetwork::types::*;

const UA: &str = "resipool/0.1";

#[derive(Clone)]
pub struct UrNetworkClient {
    base_url: String,
    api_key: SecretString,
    http: reqwest::Client,
}

impl UrNetworkClient {
    pub fn new(
        base_url: impl Into<String>,
        api_key: SecretString,
        control_proxy: Option<&SecretString>,
        timeout_secs: u64,
    ) -> Result<Self, UrNetworkError> {
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .connect_timeout(Duration::from_secs(20));

        if let Some(proxy_url) = control_proxy {
            let proxy = reqwest::Proxy::all(proxy_url.expose())
                .map_err(|e| UrNetworkError::Transport(format!("invalid control_proxy: {e}")))?;
            builder = builder.proxy(proxy);
        }

        let http = builder
            .build()
            .map_err(|e| UrNetworkError::Transport(format!("http client build failed: {e}")))?;

        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            api_key,
            http,
        })
    }

    pub async fn list_proxies(&self) -> Result<ProxiesResponse, UrNetworkError> {
        let url = format!("{}/network/proxies", self.base_url);
        let resp = self
            .http
            .get(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.api_key.expose()))
            .header(USER_AGENT, UA)
            .send()
            .await
            .map_err(|e| UrNetworkError::Transport(e.to_string()))?;
        parse_response(resp).await
    }

    pub async fn find_provider_locations(
        &self,
        query: &str,
    ) -> Result<FindProviderLocationsResponse, UrNetworkError> {
        self.post_json(
            "/network/find-provider-locations",
            &FindProviderLocationsRequest {
                query: query.to_string(),
            },
        )
        .await
    }

    pub async fn find_providers2(
        &self,
        req: &FindProviders2Request,
    ) -> Result<FindProviders2Response, UrNetworkError> {
        let resp: FindProviders2Response = self.post_json("/network/find-providers2", req).await?;
        if let Some(err) = &resp.error {
            let msg = err.to_string();
            if msg.to_lowercase().contains("limit") {
                return Err(UrNetworkError::RateLimited { message: msg });
            }
            return Err(UrNetworkError::ApiError { message: msg });
        }
        Ok(resp)
    }

    pub async fn auth_client_pinned(
        &self,
        provider_client_id: &str,
    ) -> Result<AuthClientResponse, UrNetworkError> {
        let req = AuthClientRequest::pinned_to_provider(provider_client_id);
        let resp: AuthClientResponse = self.post_json("/network/auth-client", &req).await?;
        if let Some(err) = &resp.error {
            let msg = err.to_string();
            if msg.to_lowercase().contains("limit") || msg.to_lowercase().contains("rate") {
                return Err(UrNetworkError::RateLimited { message: msg });
            }
            return Err(UrNetworkError::ApiError { message: msg });
        }
        Ok(resp)
    }

    pub async fn remove_client(&self, proxy_client_id: &str) -> Result<(), UrNetworkError> {
        let url = format!("{}/network/remove-client", self.base_url);
        let resp = self
            .http
            .post(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.api_key.expose()))
            .header(CONTENT_TYPE, "application/json")
            .header(USER_AGENT, UA)
            .json(&RemoveClientRequest {
                client_id: proxy_client_id.to_string(),
            })
            .send()
            .await
            .map_err(|e| UrNetworkError::Transport(e.to_string()))?;

        let status = resp.status().as_u16();
        if status == 401 || status == 403 {
            let body = resp.text().await.unwrap_or_default();
            return Err(UrNetworkError::AuthFailed {
                status,
                message: truncate(&body, 250),
            });
        }
        if status == 429 {
            let body = resp.text().await.unwrap_or_default();
            return Err(UrNetworkError::RateLimited {
                message: truncate(&body, 250),
            });
        }
        if !(200..300).contains(&status) {
            let body = resp.text().await.unwrap_or_default();
            return Err(UrNetworkError::ApiError {
                message: format!("remove-client HTTP {status}: {}", truncate(&body, 250)),
            });
        }
        Ok(())
    }

    async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        body: &Req,
    ) -> Result<Resp, UrNetworkError> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .http
            .post(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.api_key.expose()))
            .header(CONTENT_TYPE, "application/json")
            .header(USER_AGENT, UA)
            .json(body)
            .send()
            .await
            .map_err(|e| UrNetworkError::Transport(e.to_string()))?;
        parse_response(resp).await
    }
}

async fn parse_response<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T, UrNetworkError> {
    let status = resp.status().as_u16();
    let text = resp
        .text()
        .await
        .map_err(|e| UrNetworkError::Transport(e.to_string()))?;
    if status == 401 || status == 403 {
        return Err(UrNetworkError::AuthFailed {
            status,
            message: truncate(&text, 250),
        });
    }
    if status == 429 {
        return Err(UrNetworkError::RateLimited {
            message: truncate(&text, 250),
        });
    }
    if !(200..300).contains(&status) {
        if text.to_lowercase().contains("limit") {
            return Err(UrNetworkError::RateLimited {
                message: format!("HTTP {status}: {}", truncate(&text, 250)),
            });
        }
        return Err(UrNetworkError::ApiError {
            message: format!("HTTP {status}: {}", truncate(&text, 250)),
        });
    }
    serde_json::from_str(&text).map_err(|e| {
        UrNetworkError::Transport(format!("invalid json from URnetwork: {e}; body={}", truncate(&text, 200)))
    })
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", &s[..max])
    }
}
