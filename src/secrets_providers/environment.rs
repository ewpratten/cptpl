use super::SecretProvider;
use anyhow::{Context, Result};

/// Secrets from this process's environment variables, named by `env://NAME`
pub struct Environment;

impl SecretProvider for Environment {
    fn scheme(&self) -> &'static str {
        "env"
    }

    fn name(&self) -> &'static str {
        "the environment"
    }

    fn resolve(&self, name: &str) -> Result<String> {
        std::env::var(name).with_context(|| format!("{name} is not set"))
    }
}
