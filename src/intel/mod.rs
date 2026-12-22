pub mod ip_api;
pub mod net_coffee;
pub mod rules;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::ResiPoolError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpInfo {
    pub ip: String,
    pub country: String,
    pub region: String,
    pub city: String,
    pub isp: String,
    pub org: String,
    pub asn: String,
    pub proxy: bool,
    pub hosting: bool,
    #[serde(default)]
    pub vpn: bool,
    #[serde(default)]
    pub tor: bool,
    #[serde(default)]
    pub net_coffee_proxy: Option<bool>,
    #[serde(default)]
    pub net_coffee_vpn: Option<bool>,
    #[serde(default)]
    pub net_coffee_tor: Option<bool>,
    #[serde(default)]
    pub net_coffee_datacenter: Option<bool>,
    #[serde(default)]
    pub net_coffee_score: Option<i64>,
}

impl IpInfo {
    pub fn purity_summary(&self) -> String {
        let mut s = format!(
            "proxy={}, hosting={}, vpn={}, tor={}",
            self.proxy, self.hosting, self.vpn, self.tor
        );
        if self.net_coffee_proxy.is_some()
            || self.net_coffee_vpn.is_some()
            || self.net_coffee_score.is_some()
        {
            s.push_str(&format!(
                " (net.coffee: proxy={:?}, vpn={:?}, tor={:?}, dc={:?}, score={:?})",
                self.net_coffee_proxy,
                self.net_coffee_vpn,
                self.net_coffee_tor,
                self.net_coffee_datacenter,
                self.net_coffee_score
            ));
        }
        s
    }
}

#[async_trait]
pub trait IpIntelProvider: Send + Sync {
    async fn lookup(&self, ip: &str) -> Result<IpInfo, ResiPoolError>;
}
