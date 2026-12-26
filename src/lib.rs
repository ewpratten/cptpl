use anyhow::{Context, Result};
use openssh::{KnownHosts, Session, SessionBuilder, Stdio};
use openssh_sftp_client::error::{Error as SftpError, SftpErrorKind};
use openssh_sftp_client::metadata::{MetaDataBuilder, Permissions};
use openssh_sftp_client::{Sftp, SftpAuxiliaryData, SftpOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::NamedTempFile;

// Run the remote sftp-server as root, from wherever the distribution installs it
const SUDO_SFTP_SERVER: &str = r#"for server in /usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server /usr/libexec/sftp-server /usr/lib/ssh/sftp-server; do [ -x "$server" ] && exec "$server"; done; echo "No sftp-server found" >&2; exit 1"#;

/// A machine that files are read from and written to, over SFTP when it's remote
pub enum Host {
    Local,
    Remote(Sftp),
}

impl Host {
    /// Connect to a remote host through the system ssh client, so its config applies
    ///
    /// ```no_run
    /// # async fn example() -> anyhow::Result<()> {
    /// let host = cptpl::Host::connect("user@example.com").await?;
    /// # Ok(()) }
    /// ```
    pub async fn connect(destination: &str) -> Result<Self> {
        let session = open_session(destination).await?;
        Ok(Self::Remote(Sftp::from_session(session, SftpOptions::default()).await?))
    }

    /// Connect to a remote host and act as root there through passwordless sudo
    ///
    /// ```no_run
    /// # async fn example() -> anyhow::Result<()> {
    /// let host = cptpl::Host::connect_with_sudo("user@example.com").await?;
    /// # Ok(()) }
    /// ```
    pub async fn connect_with_sudo(destination: &str) -> Result<Self> {
        // Start an SFTP server as root on the remote host
        let session = Arc::new(open_session(destination).await?);
        let mut server = session
            .arc_command("sudo")
            .args(["-n", "sh", "-c", SUDO_SFTP_SERVER])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .await
            .with_context(|| format!("Failed to start sftp-server with sudo on {destination}"))?;
        let stdin = server.stdin().take().context("sftp-server has no stdin")?;
        let stdout = server.stdout().take().context("sftp-server has no stdout")?;

        // The server process lives as long as the connection, and is cleaned up with it
        let auxiliary = SftpAuxiliaryData::Boxed(Box::new(Mutex::new(server)));
        let sftp = Sftp::new_with_auxiliary(stdin, stdout, SftpOptions::default(), auxiliary)
            .await
            .with_context(|| format!("Failed to start sftp-server with sudo on {destination}"))?;
        Ok(Self::Remote(sftp))
    }

    /// Whether a directory exists at `path`
    ///
    /// ```
    /// # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
    /// assert!(cptpl::Host::Local.is_dir(std::path::Path::new("/")).await);
    /// # });
    /// ```
    pub async fn is_dir(&self, path: &Path) -> bool {
        match self {
            Self::Local => path.is_dir(),
            Self::Remote(sftp) => {
                sftp.fs().metadata(path).await.ok().and_then(|metadata| metadata.file_type()).is_some_and(|file_type| file_type.is_dir())
            }
        }
    }

    /// Whether a file exists with exactly this mode
    ///
    /// ```
    /// # tokio::runtime::Builder::new_current_thread().build()?.block_on(async {
    /// let directory = tempfile::tempdir()?;
    /// let path = directory.path().join("app.env");
    /// cptpl::Host::Local.write(&path, b"TOKEN=abc\n", Some(0o640)).await?;
    /// assert!(cptpl::Host::Local.has_mode(&path, 0o640).await);
    /// # anyhow::Ok(())
    /// # })?;
    /// # anyhow::Ok(())
    /// ```
    pub async fn has_mode(&self, path: &Path, mode: u32) -> bool {
        match self {
            Self::Local => std::fs::metadata(path).is_ok_and(|metadata| metadata.mode() & 0o7777 == mode),
            Self::Remote(sftp) => sftp.fs().metadata(path).await.ok().and_then(|metadata| metadata.permissions()) == Some(Permissions::from(mode as u16)),
        }
    }

    /// Current contents of a file, if it exists
    ///
    /// ```
    /// # tokio::runtime::Builder::new_current_thread().build()?.block_on(async {
    /// let directory = tempfile::tempdir()?;
    /// assert_eq!(cptpl::Host::Local.read(&directory.path().join("missing")).await?, None);
    /// # anyhow::Ok(())
    /// # })?;
    /// # anyhow::Ok(())
    /// ```
    pub async fn read(&self, path: &Path) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Local => match std::fs::read(path) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error.into()),
            },
            Self::Remote(sftp) => match sftp.fs().read(path).await {
                Ok(bytes) => Ok(Some(bytes.to_vec())),
                Err(SftpError::SftpError(SftpErrorKind::NoSuchFile, _)) => Ok(None),
                Err(error) => Err(error.into()),
            },
        }
    }

    /// Write to a temporary file and swap it in, so readers never see a partial file
    ///
    /// A file being replaced keeps its owner, and its mode unless one is given. New files default to being only readable by their owner
    ///
    /// ```
    /// # tokio::runtime::Builder::new_current_thread().build()?.block_on(async {
    /// let directory = tempfile::tempdir()?;
    /// let path = directory.path().join("app.env");
    /// cptpl::Host::Local.write(&path, b"TOKEN=abc\n", None).await?;
    /// assert_eq!(cptpl::Host::Local.read(&path).await?, Some(b"TOKEN=abc\n".to_vec()));
    /// assert!(cptpl::Host::Local.has_mode(&path, 0o600).await);
    /// # anyhow::Ok(())
    /// # })?;
    /// # anyhow::Ok(())
    /// ```
    pub async fn write(&self, path: &Path, contents: &[u8], mode: Option<u32>) -> Result<()> {
        match self {
            Self::Local => {
                let directory = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
                let existing = std::fs::metadata(path).ok();
                let mut temporary_file = NamedTempFile::new_in(directory)?;
                let mode = mode.or(existing.as_ref().map(|existing| existing.mode() & 0o7777)).unwrap_or(0o600);
                temporary_file.as_file().set_permissions(std::fs::Permissions::from_mode(mode))?;
                if let Some(existing) = existing {
                    let created = temporary_file.as_file().metadata()?;
                    if (created.uid(), created.gid()) != (existing.uid(), existing.gid()) {
                        std::os::unix::fs::fchown(temporary_file.as_file(), Some(existing.uid()), Some(existing.gid()))?;
                    }
                }
                temporary_file.write_all(contents)?;
                temporary_file.persist(path)?;
            }
            Self::Remote(sftp) => {
                let mut temporary_path = path.to_path_buf().into_os_string();
                temporary_path.push(".cptpl");
                let mut fs = sftp.fs();
                let existing = fs.metadata(path).await.ok();
                let _ = fs.remove_file(&temporary_path).await;
                let mut file = sftp.options().write(true).create_new(true).open(&temporary_path).await?;
                let permissions = match mode {
                    Some(mode) => Permissions::from(mode as u16),
                    None => existing.and_then(|existing| existing.permissions()).unwrap_or(Permissions::from(0o600)),
                };
                file.set_permissions(permissions).await?;
                if let Some(owner) = existing.and_then(|existing| existing.uid().zip(existing.gid())) {
                    let created = fs.metadata(&temporary_path).await?;
                    if created.uid().zip(created.gid()) != Some(owner) {
                        file.set_metadata(MetaDataBuilder::new().id(owner).create()).await?;
                    }
                }
                file.write_all(contents).await?;
                file.close().await?;
                fs.rename(&temporary_path, path).await?;
            }
        }
        Ok(())
    }

    /// Shut the connection down cleanly
    pub async fn close(self) -> Result<()> {
        if let Self::Remote(sftp) = self {
            sftp.close().await?;
        }
        Ok(())
    }
}

async fn open_session(destination: &str) -> Result<Session> {
    SessionBuilder::default()
        .known_hosts_check(KnownHosts::Strict)
        .connect_timeout(Duration::from_secs(10))
        .connect(destination)
        .await
        .with_context(|| format!("Failed to connect to {destination}"))
}
