use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Wrapper around sensitive strings (API keys, auth tokens, passwords, webhook URLs)
/// that always renders `[REDACTED]` in `Debug` and `Display` and zeroes memory on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::SecretString;

    #[test]
    fn secret_never_leaks_in_debug_or_display() {
        let s = SecretString::new("urn_super_secret_token_12345");
        let dbg = format!("{s:?}");
        let disp = format!("{s}");
        assert_eq!(dbg, "[REDACTED]");
        assert_eq!(disp, "[REDACTED]");
        assert!(!dbg.contains("urn_super"));
        assert!(!disp.contains("12345"));
        assert_eq!(s.expose(), "urn_super_secret_token_12345");
    }
}
