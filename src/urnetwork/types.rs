use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Deserialize)]
pub struct ProxiesResponse {
    #[serde(default)]
    pub clients: Vec<ActiveProxyClient>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ActiveProxyClient {
    pub client_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindProviderLocationsRequest {
    pub query: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FindProviderLocationsResponse {
    #[serde(default)]
    pub locations: Vec<ProviderLocation>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProviderLocation {
    pub location_id: String,
    #[serde(default)]
    pub country_location_id: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub location_type: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub provider_count: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderSpec {
    pub location_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindProviders2Request {
    pub specs: Vec<ProviderSpec>,
    pub count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclude_client_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FindProviders2Response {
    #[serde(default)]
    pub providers: Vec<ProviderItem>,
    #[serde(default)]
    pub error: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProviderItem {
    pub client_id: String,
    #[serde(default)]
    pub estimated_bytes_per_second: Option<u64>,
    #[serde(default)]
    pub tier: Option<i64>,
    #[serde(default)]
    pub location: Option<ProviderItemLocation>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProviderItemLocation {
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthClientRequest {
    pub proxy_config: ProxyConfigSpec,
}

impl AuthClientRequest {
    pub fn pinned_to_provider(provider_client_id: impl Into<String>) -> Self {
        Self {
            proxy_config: ProxyConfigSpec {
                initial_device_state: InitialDeviceState {
                    location: DeviceLocation {
                        connect_location_id: ConnectLocationId {
                            client_id: provider_client_id.into(),
                        },
                    },
                },
            },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyConfigSpec {
    pub initial_device_state: InitialDeviceState,
}

#[derive(Debug, Clone, Serialize)]
pub struct InitialDeviceState {
    pub location: DeviceLocation,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceLocation {
    pub connect_location_id: ConnectLocationId,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectLocationId {
    pub client_id: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthClientResponse {
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub error: Option<Value>,
    #[serde(default)]
    pub proxy_config_result: Option<ProxyConfigResult>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProxyConfigResult {
    #[serde(default)]
    pub auth_token: Option<String>,
    #[serde(default)]
    pub proxy_host: Option<String>,
    #[serde(default)]
    pub http_proxy_port: Option<u16>,
    #[serde(default)]
    pub https_proxy_port: Option<u16>,
    #[serde(default)]
    pub socks_proxy_port: Option<u16>,
    #[serde(default)]
    pub http_proxy_url: Option<String>,
    #[serde(default)]
    pub https_proxy_url: Option<String>,
    #[serde(default)]
    pub socks_proxy_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoveClientRequest {
    pub client_id: String,
}
