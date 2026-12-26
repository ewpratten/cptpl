use super::SecretProvider;
use anyhow::{Context, Result, bail, ensure};
use std::io::Write;
use std::process::{Command, Stdio};
use uuid::Uuid;

/// Secrets from 1Password, read through the op CLI so its desktop app sign-in is reused
pub struct OnePassword;

impl SecretProvider for OnePassword {
    fn scheme(&self) -> &'static str {
        "op"
    }

    fn name(&self) -> &'static str {
        "1Password"
    }

    fn resolve(&self, reference: &str) -> Result<String> {
        Ok(self.resolve_all(&[reference])?.remove(0))
    }

    /// Every op call pays for process startup and a round trip to the desktop app, so resolve the
    /// whole batch with one `op inject`, separating the values with a random marker
    fn resolve_all(&self, references: &[&str]) -> Result<Vec<String>> {
        // Build a template with every reference in it
        let separator = Uuid::new_v4().simple().to_string();
        let template: String = references.iter().map(|reference| format!("{{{{ op://{reference} }}}}{separator}")).collect();

        // Fill in the template with op
        let mut op = Command::new("op")
            .arg("inject")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("Failed to run op")?;
        op.stdin.take().expect("Stdin is piped").write_all(template.as_bytes())?;
        let output = op.wait_with_output()?;
        if !output.status.success() {
            bail!("op inject failed: {}", String::from_utf8_lossy(&output.stderr).trim());
        }

        // Split the output back into separate values
        let mut values: Vec<String> = String::from_utf8(output.stdout)?.split(&separator).map(str::to_owned).collect();
        ensure!(values.pop().is_some_and(|rest| rest.trim().is_empty()), "op inject returned unexpected output");
        Ok(values)
    }
}
