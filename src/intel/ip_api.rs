use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;

use crate::error::ResiPoolError;
use crate::intel::{IpInfo, IpIntelProvider};

#[derive(Clone)]
pub struct IpApiClient {
    base_url: String,
    http: reqwest::Client,
}

#[derive(Debug, Deserialize)]
struct IpApiRaw {
    status: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    country: String,
    #[serde(rename = "regionName", default)]
    region_name: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    isp: String,
    #[serde(default)]
    org: String,
    #[serde(rename = "as", default)]
    asn: String,
    #[serde(default)]
    proxy: bool,
    #[serde(default)]
    hosting: bool,
    #[serde(default)]
    query: String,
}

impl IpApiClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent("resipool/0.1")
            .build()
            .expect("ip-api reqwest client");
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http,
        }
    }
}

#[async_trait]
impl IpIntelProvider for IpApiClient {
    async fn lookup(&self, ip: &str) -> Result<IpInfo, ResiPoolError> {
        let url = format!(
            "{}/json/{ip}?fields=status,message,country,regionName,city,isp,org,as,proxy,hosting,query",
            self.base_url
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| ResiPoolError::IpIntel(format!("ip-api request failed: {e}")))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(ResiPoolError::IpIntel(format!("ip-api HTTP {status}")));
        }
        let raw: IpApiRaw = resp
            .json()
            .await
            .map_err(|e| ResiPoolError::IpIntel(format!("ip-api json decode failed: {e}")))?;
        if raw.status != "success" {
            return Err(ResiPoolError::IpIntel(format!(
                "ip-api status={}: {}",
                raw.status,
                raw.message.unwrap_or_default()
            )));
        }
        Ok(IpInfo {
            ip: if raw.query.is_empty() {
                ip.to_string()
            } else {
                raw.query
            },
            country: raw.country,
            region: raw.region_name,
            city: raw.city,
            isp: raw.isp,
            org: raw.org,
            asn: raw.asn,
            proxy: raw.proxy,
            hosting: raw.hosting,
            vpn: false,
            tor: false,
            net_coffee_proxy: None,
            net_coffee_vpn: None,
            net_coffee_tor: None,
            net_coffee_datacenter: None,
            net_coffee_score: None,
        })
    }
}
