mod diff;
mod redact;
mod secrets_providers;
mod ui;

use anyhow::{Context, Result, bail};
use clap::Parser;
use cptpl::Host;
use dialoguer::Confirm;
use dialoguer::theme::ColorfulTheme;
use diff::print_color_words;
use redact::Redactor;
use secrets_providers::{Rendered, Resolver};
use std::convert::Infallible;
use std::fmt;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

/// Render a file with its secrets injected and write it locally or to a remote host
#[derive(Parser)]
struct Args {
    /// Template holding secret references such as op://vault/item/field or env://NAME
    source: PathBuf,

    /// Local path or scp-style host:[path] to write to, where a directory receives the source's file name
    destination: Destination,

    /// Write without asking for confirmation
    #[arg(short, long)]
    yes: bool,

    /// Octal mode to give the file, instead of keeping an existing file's mode or defaulting to 600
    #[arg(short, long, value_parser = parse_mode)]
    mode: Option<u32>,

    /// Read and write the remote file as root, through passwordless sudo
    #[arg(short, long)]
    sudo: bool,
}

/// Where the rendered file is written, as given on the command line
#[derive(Clone)]
enum Destination {
    Local(PathBuf),
    Remote { host: String, path: PathBuf },
}

impl FromStr for Destination {
    type Err = Infallible;

    /// Destinations with a colon before any slash are scp-style
    fn from_str(destination: &str) -> Result<Self, Self::Err> {
        Ok(match destination.split_once(':') {
            Some((host, path)) if !host.contains('/') => {
                Self::Remote { host: host.to_owned(), path: PathBuf::from(if path.is_empty() { "." } else { path }) }
            }
            _ => Self::Local(PathBuf::from(destination)),
        })
    }
}

/// The exact file that will be written, on the host it lives on
struct Target {
    host_name: Option<String>,
    host: Host,
    path: PathBuf,
}

impl Target {
    /// Resolve a destination to a file, connecting to its host if it's remote
    async fn open(destination: Destination, file_name: &str, sudo: bool) -> Result<Self> {
        let (host_name, host, path) = match destination {
            Destination::Local(_) if sudo => bail!("--sudo is only supported for remote destinations"),
            Destination::Local(path) => (None, Host::Local, path),
            Destination::Remote { host, path } => {
                let progress = ui::spinner(format!("Connecting to {}", ui::emphasis(&host)));
                let connection = if sudo { Host::connect_with_sudo(&host).await? } else { Host::connect(&host).await? };
                progress.finish_and_clear();
                ui::success(format!("Connected to {}", ui::emphasis(&host)));
                (Some(host), connection, path)
            }
        };
        let path = if host.is_dir(&path).await { path.join(file_name) } else { path };
        Ok(Self { host_name, host, path })
    }

    /// Current contents of the file, if it exists
    async fn read(&self) -> Result<Option<String>> {
        let bytes = self.host.read(&self.path).await.with_context(|| format!("Failed to read {self}"))?;
        Ok(bytes.map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
    }

    async fn write(&self, contents: &str, mode: Option<u32>) -> Result<()> {
        self.host.write(&self.path, contents.as_bytes(), mode).await
    }
}

impl fmt::Display for Target {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        match &self.host_name {
            Some(host_name) => write!(formatter, "{host_name}:{}", self.path.display()),
            None => write!(formatter, "{}", self.path.display()),
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    run().await.unwrap_or_else(|error| {
        ui::failure(&error);
        ExitCode::FAILURE
    })
}

async fn run() -> Result<ExitCode> {
    let args = Args::parse();
    let file_name = args.source.file_name().context("Source has no file name")?.to_string_lossy().into_owned();
    let template = std::fs::read_to_string(&args.source).with_context(|| format!("Failed to read {}", args.source.display()))?;

    // Render in memory first, so a failed lookup never deploys a partial file
    let template = with_single_trailing_newline(&template);
    let progress = ui::spinner("Resolving secrets");
    let rendered = Resolver::default().render(&template, |provider, count| {
        progress.set_message(format!("Resolving {count} {} from {}", if count == 1 { "secret" } else { "secrets" }, ui::emphasis(provider)))
    })?;
    progress.finish_and_clear();
    match rendered.substitutions.len() {
        0 => {}
        1 => ui::success("Resolved 1 secret"),
        count => ui::success(format!("Resolved {count} secrets")),
    }

    let target = Target::open(args.destination, &file_name, args.sudo).await?;
    let result = deploy(&target, &template, &rendered, args.mode, args.yes).await;
    target.host.close().await?;
    result
}

async fn deploy(target: &Target, template: &str, rendered: &Rendered, mode: Option<u32>, yes: bool) -> Result<ExitCode> {
    // Skip the write entirely when nothing would change
    let progress = ui::spinner(format!("Reading {}", ui::emphasis(target)));
    let existing = target.read().await?;
    progress.finish_and_clear();
    let mode_matches = match mode {
        Some(mode) => target.host.has_mode(&target.path, mode).await,
        None => true,
    };
    if existing.as_deref() == Some(rendered.text.as_str()) && mode_matches {
        ui::success(format!("{} is already up to date", ui::emphasis(target)));
        return Ok(ExitCode::SUCCESS);
    }

    // Show what will change, without revealing any secrets
    let redactor = Redactor::new(template, &rendered.substitutions);
    let redacted_existing = existing.as_deref().map(|existing| redactor.redact_existing(existing));
    if redacted_existing.as_deref() != Some(redactor.redacted_rendered()) {
        print_color_words(&target.to_string(), redacted_existing.as_deref(), redactor.redacted_rendered());
    }
    if let Some(mode) = mode.filter(|_| !mode_matches) {
        ui::warning(format!("Mode changing to {}", ui::emphasis(format!("{mode:o}"))));
    }
    for reference in existing.as_deref().map(|existing| redactor.changed_secrets(existing)).unwrap_or_default() {
        ui::warning(format!("Secret changed: {}", ui::emphasis(reference)));
    }

    // Ask before writing, unless told not to
    if !yes && !confirm(&format!("Write {target}?"))? {
        ui::warning(format!("Left {} unchanged", ui::emphasis(target)));
        return Ok(ExitCode::FAILURE);
    }
    let progress = ui::spinner(format!("Writing {}", ui::emphasis(target)));
    target.write(&rendered.text, mode).await?;
    progress.finish_and_clear();
    ui::success(format!("Deployed to {}", ui::emphasis(target)));
    Ok(ExitCode::SUCCESS)
}

/// Parse an octal file mode such as 640 or 0o640
fn parse_mode(mode: &str) -> Result<u32, String> {
    u32::from_str_radix(mode.trim_start_matches("0o"), 8).ok().filter(|mode| *mode <= 0o7777).ok_or_else(|| format!("{mode} is not an octal file mode"))
}

/// Ends text with exactly one newline
fn with_single_trailing_newline(text: &str) -> String {
    format!("{}\n", text.trim_end_matches('\n'))
}

/// Ask a yes or no question on the terminal, defaulting to no
fn confirm(question: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        bail!("No terminal to confirm on, pass --yes to write anyway");
    }
    Ok(Confirm::with_theme(&ColorfulTheme::default()).with_prompt(question).default(false).interact()?)
}
