mod diff;
mod redact;
mod secrets_providers;
mod ui;

use anyhow::{Context, Result, bail};
use clap::Parser;
use dialoguer::Confirm;
use dialoguer::theme::ColorfulTheme;
use diff::print_color_words;
use openssh::{KnownHosts, SessionBuilder};
use openssh_sftp_client::error::{Error as SftpError, SftpErrorKind};
use openssh_sftp_client::metadata::Permissions;
use openssh_sftp_client::{Sftp, SftpOptions};
use redact::Redactor;
use secrets_providers::{Rendered, Resolver};
use std::convert::Infallible;
use std::fmt;
use std::io::{ErrorKind, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;
use tempfile::NamedTempFile;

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

/// The exact file that will be written, with an open connection to its host if it's remote
enum Target {
    Local(PathBuf),
    Remote { host: String, sftp: Sftp, path: PathBuf },
}

impl Target {
    /// Resolve a destination to a file, connecting through the system ssh client so its config applies
    async fn open(destination: Destination, file_name: &str) -> Result<Self> {
        match destination {
            Destination::Local(path) => Ok(Self::Local(if path.is_dir() { path.join(file_name) } else { path })),
            Destination::Remote { host, path } => {
                let progress = ui::spinner(format!("Connecting to {}", ui::emphasis(&host)));
                let session = SessionBuilder::default()
                    .known_hosts_check(KnownHosts::Strict)
                    .connect_timeout(Duration::from_secs(10))
                    .connect(&host)
                    .await
                    .with_context(|| format!("Failed to connect to {host}"))?;
                let sftp = Sftp::from_session(session, SftpOptions::default()).await?;
                progress.finish_and_clear();
                ui::success(format!("Connected to {}", ui::emphasis(&host)));
                let is_dir = sftp.fs().metadata(&path).await.ok().and_then(|metadata| metadata.file_type()).is_some_and(|file_type| file_type.is_dir());
                let path = if is_dir { path.join(file_name) } else { path };
                Ok(Self::Remote { host, sftp, path })
            }
        }
    }

    /// Current contents of the file, if it exists
    async fn read(&self) -> Result<Option<String>> {
        let bytes = match self {
            Self::Local(path) => match std::fs::read(path) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error).with_context(|| format!("Failed to read {self}")),
            },
            Self::Remote { sftp, path, .. } => match sftp.fs().read(path).await {
                Ok(bytes) => bytes.to_vec(),
                Err(SftpError::SftpError(SftpErrorKind::NoSuchFile, _)) => return Ok(None),
                Err(error) => return Err(error).with_context(|| format!("Failed to read {self}")),
            },
        };
        Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
    }

    /// Write to a private temporary file and swap it in, so readers never see a partial file
    async fn write(&self, contents: &str) -> Result<()> {
        match self {
            Self::Local(path) => {
                let directory = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
                let mut temporary_file = NamedTempFile::new_in(directory)?;
                temporary_file.write_all(contents.as_bytes())?;
                temporary_file.persist(path)?;
            }
            Self::Remote { sftp, path, .. } => {
                let mut temporary_path = path.clone().into_os_string();
                temporary_path.push(".cptpl");
                let mut fs = sftp.fs();
                let _ = fs.remove_file(&temporary_path).await;
                let mut file = sftp.options().write(true).create_new(true).open(&temporary_path).await?;
                file.set_permissions(*Permissions::new().set_read_by_owner(true).set_write_by_owner(true)).await?;
                file.write_all(contents.as_bytes()).await?;
                file.close().await?;
                fs.rename(&temporary_path, path).await?;
            }
        }
        Ok(())
    }

    /// Shut the connection down cleanly
    async fn close(self) -> Result<()> {
        if let Self::Remote { sftp, .. } = self {
            sftp.close().await?;
        }
        Ok(())
    }
}

impl fmt::Display for Target {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Local(path) => write!(formatter, "{}", path.display()),
            Self::Remote { host, path, .. } => write!(formatter, "{host}:{}", path.display()),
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

    let target = Target::open(args.destination, &file_name).await?;
    let result = deploy(&target, &template, &rendered, args.yes).await;
    target.close().await?;
    result
}

async fn deploy(target: &Target, template: &str, rendered: &Rendered, yes: bool) -> Result<ExitCode> {
    // Skip the write entirely when nothing would change
    let progress = ui::spinner(format!("Reading {}", ui::emphasis(target)));
    let existing = target.read().await?;
    progress.finish_and_clear();
    if existing.as_deref() == Some(rendered.text.as_str()) {
        ui::success(format!("{} is already up to date", ui::emphasis(target)));
        return Ok(ExitCode::SUCCESS);
    }

    // Show what will change, without revealing any secrets
    let redactor = Redactor::new(template, &rendered.substitutions);
    let redacted_existing = existing.as_deref().map(|existing| redactor.redact_existing(existing));
    if redacted_existing.as_deref() != Some(redactor.redacted_rendered()) {
        print_color_words(&target.to_string(), redacted_existing.as_deref(), redactor.redacted_rendered());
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
    target.write(&rendered.text).await?;
    progress.finish_and_clear();
    ui::success(format!("Deployed to {}", ui::emphasis(target)));
    Ok(ExitCode::SUCCESS)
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
