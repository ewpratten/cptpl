use anyhow::{Context, Result};
use openssh::{KnownHosts, SessionBuilder};
use openssh_sftp_client::error::{Error as SftpError, SftpErrorKind};
use openssh_sftp_client::metadata::Permissions;
use openssh_sftp_client::{Sftp, SftpOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;
use tempfile::NamedTempFile;

/// A machine that files are read from and written to, over SFTP when it's remote
pub enum Host {
    Local,
    Remote(Sftp),
}

impl Host {
    /// Connect to a remote host through the system ssh client, so its config applies
    pub async fn connect(destination: &str) -> Result<Self> {
        let session = SessionBuilder::default()
            .known_hosts_check(KnownHosts::Strict)
            .connect_timeout(Duration::from_secs(10))
            .connect(destination)
            .await
            .with_context(|| format!("Failed to connect to {destination}"))?;
        Ok(Self::Remote(Sftp::from_session(session, SftpOptions::default()).await?))
    }

    pub async fn is_dir(&self, path: &Path) -> bool {
        match self {
            Self::Local => path.is_dir(),
            Self::Remote(sftp) => {
                sftp.fs().metadata(path).await.ok().and_then(|metadata| metadata.file_type()).is_some_and(|file_type| file_type.is_dir())
            }
        }
    }

    /// Current contents of a file, if it exists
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

    /// Write to a temporary file with the given mode and swap it in, so readers never see a partial file
    pub async fn write(&self, path: &Path, contents: &[u8], mode: u32) -> Result<()> {
        match self {
            Self::Local => {
                let directory = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
                let mut temporary_file = NamedTempFile::new_in(directory)?;
                temporary_file.as_file().set_permissions(std::fs::Permissions::from_mode(mode))?;
                temporary_file.write_all(contents)?;
                temporary_file.persist(path)?;
            }
            Self::Remote(sftp) => {
                let mut temporary_path = path.to_path_buf().into_os_string();
                temporary_path.push(".cptpl");
                let mut fs = sftp.fs();
                let _ = fs.remove_file(&temporary_path).await;
                let mut file = sftp.options().write(true).create_new(true).open(&temporary_path).await?;
                file.set_permissions(Permissions::from(mode as u16)).await?;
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
