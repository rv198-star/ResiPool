pub mod ip_api;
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
}

#[async_trait]
pub trait IpIntelProvider: Send + Sync {
    async fn lookup(&self, ip: &str) -> Result<IpInfo, ResiPoolError>;
}
