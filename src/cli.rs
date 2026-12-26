//! The command line arguments of `cptpl`

use std::convert::Infallible;
use std::path::PathBuf;
use std::str::FromStr;

use clap::Parser;

/// Render a file with its secrets injected and write it locally or to a remote host
#[derive(Debug, Parser)]
pub(crate) struct Args {
    /// Template holding secret references such as op://vault/item/field or env://NAME
    pub(crate) source: PathBuf,

    /// Local path or scp-style host:[path] to write to, where a directory receives the source's file name
    pub(crate) destination: Destination,

    /// Write without asking for confirmation
    #[arg(short, long)]
    pub(crate) yes: bool,

    /// Octal mode to give the file, instead of keeping an existing file's mode or defaulting to 600
    #[arg(short, long, value_parser = parse_mode)]
    pub(crate) mode: Option<u32>,

    /// Read and write the remote file as root, through passwordless sudo
    #[arg(short, long)]
    pub(crate) sudo: bool,
}

/// Where the rendered file is written, as given on the command line
#[derive(Debug, Clone)]
pub(crate) enum Destination {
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

/// Parse an octal file mode such as 640 or 0o640
fn parse_mode(mode: &str) -> Result<u32, String> {
    u32::from_str_radix(mode.trim_start_matches("0o"), 8).ok().filter(|mode| *mode <= 0o7777).ok_or_else(|| format!("{mode} is not an octal file mode"))
}
