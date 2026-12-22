use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;

use crate::error::ResiPoolError;
use crate::intel::{IpInfo, IpIntelProvider};

#[derive(Debug, Clone, Deserialize)]
pub struct NetCoffeeReport {
    #[serde(default, rename = "isResidential")]
    pub is_residential: bool,
    #[serde(default)]
    pub is_datacenter: bool,
    #[serde(default)]
    pub is_proxy: bool,
    #[serde(default)]
    pub is_vpn: bool,
    #[serde(default)]
    pub is_tor: bool,
    #[serde(default)]
    pub is_abuser: bool,
    #[serde(default)]
    pub trust_score: Option<i64>,
    #[serde(default)]
    pub abuser_score: Option<String>,
    #[serde(default)]
    pub intelligence: Option<NetCoffeeIntel>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NetCoffeeIntel {
    #[serde(default)]
    pub threats: Vec<NetCoffeeThreat>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NetCoffeeThreat {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub severity: String,
}

#[derive(Clone)]
pub struct NetCoffeeClient {
    base_url: String,
    http: reqwest::Client,
}

impl NetCoffeeClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent("resipool/0.1")
            .build()
            .expect("net.coffee reqwest client");
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http,
        }
    }

    pub async fn lookup(&self, ip: &str) -> Result<NetCoffeeReport, ResiPoolError> {
        let url = format!("{}/api/ip/lookup/{ip}", self.base_url);
        let referer = format!("{}/ip/{ip}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .header("Referer", referer)
            .send()
            .await
            .map_err(|e| ResiPoolError::IpIntel(format!("ip.net.coffee request failed: {e}")))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(ResiPoolError::IpIntel(format!("ip.net.coffee HTTP {status}")));
        }
        let report: NetCoffeeReport = resp
            .json()
            .await
            .map_err(|e| ResiPoolError::IpIntel(format!("ip.net.coffee json decode failed: {e}")))?;
        Ok(report)
    }
}

#[derive(Debug, Clone)]
pub struct NetCoffeePolicy {
    pub reject_proxy: bool,
    pub reject_vpn: bool,
    pub reject_tor: bool,
    pub reject_datacenter: bool,
}

impl Default for NetCoffeePolicy {
    fn default() -> Self {
        Self {
            reject_proxy: true,
            reject_vpn: true,
            reject_tor: true,
            reject_datacenter: true,
        }
    }
}

/// Combines a primary `IpIntelProvider` (`ip-api.com`) with `ip.net.coffee`.
/// Short-circuits before calling `ip.net.coffee` when the primary source already flags
/// the IP as `proxy` or `hosting` to conserve external API requests.
#[derive(Clone)]
pub struct CompositeIpIntel {
    primary: std::sync::Arc<dyn IpIntelProvider>,
    net_coffee: Option<NetCoffeeClient>,
    policy: NetCoffeePolicy,
}

impl CompositeIpIntel {
    pub fn new(
        primary: std::sync::Arc<dyn IpIntelProvider>,
        net_coffee: Option<NetCoffeeClient>,
        policy: NetCoffeePolicy,
    ) -> Self {
        Self {
            primary,
            net_coffee,
            policy,
        }
    }
}

#[async_trait]
impl IpIntelProvider for CompositeIpIntel {
    async fn lookup(&self, ip: &str) -> Result<IpInfo, ResiPoolError> {
        let mut info = self.primary.lookup(ip).await?;
        let Some(nc) = &self.net_coffee else {
            return Ok(info);
        };
        // Skip secondary lookup when primary already rejected purity.
        if info.proxy || info.hosting {
            return Ok(info);
        }
        let report = nc.lookup(&info.ip).await?;
        info.net_coffee_proxy = Some(report.is_proxy);
        info.net_coffee_vpn = Some(report.is_vpn);
        info.net_coffee_tor = Some(report.is_tor);
        info.net_coffee_datacenter = Some(report.is_datacenter);
        info.net_coffee_score = report.trust_score;
        if self.policy.reject_proxy && report.is_proxy {
            info.proxy = true;
        }
        if self.policy.reject_vpn && report.is_vpn {
            info.vpn = true;
        }
        if self.policy.reject_tor && report.is_tor {
            info.tor = true;
        }
        if self.policy.reject_datacenter && report.is_datacenter {
            info.hosting = true;
        }
        Ok(info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_net_coffee_sample() {
        let raw = r#"{
            "ip": "173.66.95.226",
            "isResidential": true,
            "is_datacenter": false,
            "is_vpn": false,
            "is_proxy": true,
            "is_tor": false,
            "is_abuser": false,
            "trust_score": 94,
            "abuser_score": "0.0005 (Very Low)",
            "intelligence": {"threats": [{"label": "Open proxy", "severity": "bad"}]}
        }"#;
        let parsed: NetCoffeeReport = serde_json::from_str(raw).unwrap();
        assert!(parsed.is_residential);
        assert!(parsed.is_proxy);
        assert!(!parsed.is_vpn);
        assert!(!parsed.is_datacenter);
        assert_eq!(parsed.trust_score, Some(94));
    }
}
