use thiserror::Error;

#[derive(Debug, Error)]
pub enum ResiPoolError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("urnetwork error: {0}")]
    UrNetwork(#[from] UrNetworkError),

    #[error("scorer error: {0}")]
    Scorer(#[from] ScorerError),

    #[error("ip intel error: {0}")]
    IpIntel(String),

    #[error("internal error: {0}")]
    Internal(String),
}

#[derive(Debug, Error)]
pub enum UrNetworkError {
    #[error("authentication failed (HTTP {status}): {message}")]
    AuthFailed { status: u16, message: String },

    #[error("rate limited: {message}")]
    RateLimited { message: String },

    #[error("api error: {message}")]
    ApiError { message: String },

    #[error("transport error: {0}")]
    Transport(String),
}

#[derive(Debug, Error)]
pub enum ScorerError {
    #[error("scorer budget exceeded: {0}")]
    BudgetExceeded(String),

    #[error("scorer transport error: {0}")]
    Transport(String),

    #[error("scorer timeout after {0}s")]
    Timeout(u64),

    #[error("scorer http {status}: {body}")]
    Http { status: u16, body: String },

    #[error("scorer schema error: {0}")]
    Schema(String),

    #[error("all decision chain models exhausted: {0}")]
    ChainExhausted(String),

    #[error("scorer misconfigured: {0}")]
    Config(String),
}

impl ScorerError {
    /// Matches Quanthus PriorityBackend failover semantics: only transient HTTP statuses,
    /// transport failures, and timeouts trigger failover to the next model in the chain.
    pub fn is_failover_class(&self) -> bool {
        match self {
            Self::Transport(_) | Self::Timeout(_) => true,
            Self::Http { status, .. } => {
                matches!(*status, 408 | 409 | 425 | 429 | 500 | 502 | 503 | 504)
            }
            Self::Schema(_) | Self::BudgetExceeded(_) | Self::ChainExhausted(_) | Self::Config(_) => {
                false
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CooldownReason {
    HostingOrProxy,
    NonUs,
    DcIsp,
    ManualRetire,
    TooSlow,
    Unstable,
    ExitChanged,
    NoExit,
    ProviderTimeout,
}

impl CooldownReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HostingOrProxy => "hosting_or_proxy",
            Self::NonUs => "non_us",
            Self::DcIsp => "dc_isp",
            Self::ManualRetire => "manual_retire",
            Self::TooSlow => "too_slow",
            Self::Unstable => "unstable",
            Self::ExitChanged => "exit_changed",
            Self::NoExit => "no_exit",
            Self::ProviderTimeout => "provider_timeout",
        }
    }
}
