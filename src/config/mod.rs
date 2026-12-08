//! Types and utilities for configuring a Tailscale [`Device`](crate::Device).

use std::path::Path;

use tokio::io::AsyncReadExt;
use ts_keys::PersistState;

#[cfg(unix)]
mod unix;

#[cfg(windows)]
mod windows;

const CONTROL_URL_VAR: &str = "TS_CONTROL_URL";
const HOSTNAME_VAR: &str = "TS_HOSTNAME";
const AUTHKEY_VAR: &str = "TS_AUTH_KEY";

/// Config for connecting to Tailscale.
pub struct Config {
    /// The cryptographic keys representing this node's identity.
    pub key_state: PersistState,

    // TODO(npry): let clients also define an app name once the sdk-level name moves
    //  to a dedicated field
    /// The name of this client.
    ///
    /// This is reported to control in the `Hostinfo.App` field.
    pub client_name: Option<String>,

    /// The URL of the control server to connect to.
    pub control_server_url: url::Url,

    /// The hostname this node will request.
    ///
    /// If left blank, uses the hostname reported by the OS.
    pub requested_hostname: Option<String>,

    /// Tags this node will request.
    pub requested_tags: Vec<String>,

    /// Whether this node should register itself as ephemeral.
    ///
    /// This means that the node will be deleted from the tailnet after it is offline for a brief
    /// period. It can be registered again with the same keys in the future but will have a
    /// different node id.
    ///
    /// See the [KB article on ephemeral nodes] for more information.
    ///
    /// [KB article on ephemeral nodes]: https://tailscale.com/docs/features/ephemeral-nodes
    pub ephemeral: bool,

    /// Whether this node should export metrics to Tailscale.
    ///
    /// If true, will report:
    /// * crate version
    /// * enabled cargo features
    /// * language binding in use, if any
    /// * coarse performance counters
    #[cfg(feature = "metrics")]
    pub export_metrics: bool,
}

impl Config {
    /// Create a new config with its [`key_state`](Config::key_state) populated from the
    /// specified key file and using default options for other configuration.
    ///
    /// # Usage model and security
    ///
    /// This function is provided as a convenience that we expect to work for most users in
    /// most cases. As a consequence of this model, `tailscale-rs` expects to own the file:
    /// external modification isn't supported, and we may unilaterally overwrite any
    /// permissions on the specified file, failing if we can't do so. This generally means
    /// unique access to the user `tailscale-rs` is running as, with no group or other ACL
    /// permissions (`0600` on unix).
    ///
    /// If you need more control over the permissions on the key file, you should manage
    /// loading and saving of [`PersistState`] yourself and construct [`Config`] directly.
    ///
    /// This function currently emits a warning if it can't apply expected permissions. This
    /// will become a hard error in the future.
    ///
    /// As a usability compromise for alternate (non-unix, non-Windows) platforms which
    /// support `std::fs`, a warning is emitted that we don't know how to secure the key
    /// file, but the function succeeds. This may become a hard error in the future.
    pub async fn default_with_key_file(p: impl AsRef<Path>) -> Result<Self, crate::Error> {
        Ok(Config {
            key_state: load_key_file(p, Default::default()).await?,
            ..Default::default()
        })
    }

    /// Construct a default config, setting certain fields from environment variables.
    ///
    /// The fields are only set if the corresponding environment variable is present, using
    /// the default value otherwise.
    ///
    /// Loads:
    ///
    /// - `control_server_url` from `TS_CONTROL_URL`
    /// - `requested_hostname` from `TS_HOSTNAME`
    pub fn default_from_env() -> Config {
        let mut config = Config::default();

        if let Ok(u) = std::env::var(CONTROL_URL_VAR) {
            match u.parse() {
                Ok(u) => config.control_server_url = u,
                Err(e) => {
                    tracing::error!(error = %e, "parsing {CONTROL_URL_VAR} (fall back to default value)");
                }
            }
        };

        config.requested_hostname = std::env::var(HOSTNAME_VAR).ok();

        config
    }

    /// A comma-separated string of the enabled cargo features, emitted by build.rs.
    #[cfg(feature = "metrics")]
    pub const FEATURES: &'static str = env!("TS_ENABLED_FEATURES");
}

/// Load an auth key from the `TS_AUTH_KEY` environment variable.
pub fn auth_key_from_env() -> Option<String> {
    std::env::var(AUTHKEY_VAR).ok()
}

/// Load key state from a path on the filesystem, or create a file with a new key state if
/// one doesn't exist.
///
/// The `bad_format` argument allows you to specify whether an existing file should be
/// overwritten if the contents can't be parsed.
///
/// # Usage model and security
///
/// This function is provided as a convenience that we expect to work for most users in most
/// cases. As a consequence of this model, `tailscale-rs` expects to semantically own the
/// file: external modification isn't supported, and we may unilaterally overwrite any
/// permissions on the specified file, failing if we can't do so. This generally means
/// unique access to the user `tailscale-rs` is running as, with no group or other ACL
/// permissions (`0600` on unix).
///
/// If you need more control over the permissions on the key file, you should manage loading
/// and saving of [`PersistState`] yourself and construct [`Config`] directly.
///
/// This function currently emits a warning if it can't apply expected permissions. This
/// will become a hard error in the future.
///
/// As a usability compromise for alternate (non-unix, non-Windows) platforms which support
/// `std::fs`, a warning is emitted that we don't know how to secure the key file, but the
/// function succeeds. This may become a hard error in the future.
pub async fn load_key_file(
    p: impl AsRef<Path>,
    bad_format: BadFormatBehavior,
) -> Result<PersistState, crate::Error> {
    let p = p.as_ref();

    tracing::trace!(key_file = %p.display(), "loading key file");

    let key_file = load_or_init::<KeyFile>(&p, bad_format).await?;
    Ok(key_file.key_state)
}

#[derive(serde::Deserialize, serde::Serialize, Default)]
struct KeyFile {
    key_state: PersistState,
}

impl From<&Config> for ts_control::Config {
    fn from(value: &Config) -> ts_control::Config {
        ts_control::Config {
            client_name: value.client_name.clone(),
            hostname: value.requested_hostname.clone(),
            server_url: value.control_server_url.clone(),
            tags: value.requested_tags.clone(),
            ephemeral: value.ephemeral,
        }
    }
}

impl From<PersistState> for Config {
    fn from(key_state: PersistState) -> Config {
        Config {
            key_state,
            ..Default::default()
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            key_state: Default::default(),
            client_name: None,
            control_server_url: ts_control::DEFAULT_CONTROL_SERVER.clone(),
            requested_hostname: None,
            requested_tags: vec![],
            ephemeral: false,
            #[cfg(feature = "metrics")]
            export_metrics: true,
        }
    }
}

/// What to do if the key file can't be parsed.
///
/// Default behavior: return an error.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub enum BadFormatBehavior {
    /// Return an error.
    #[default]
    Error,

    /// Overwrite the file with a newly-generated set of keys.
    Overwrite,
}

/// Attempt to load a file from a path. If it doesn't exist, create it with the
/// specified default value.
#[tracing::instrument(skip_all, fields(?bad_format_behavior, path = %path.as_ref().display()))]
async fn load_or_init<KeyState>(
    path: impl AsRef<Path>,
    bad_format_behavior: BadFormatBehavior,
) -> Result<KeyState, crate::Error>
where
    KeyState: Default + serde::Serialize + serde::de::DeserializeOwned,
{
    let path = path.as_ref();

    tokio::fs::create_dir_all(path.parent().unwrap())
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "creating parent dirs for key file");
            crate::Error::KeyFileWrite
        })?;

    match read_file(path).await {
        Ok(contents) => match serde_json::from_slice::<KeyState>(&contents) {
            Ok(state) => return Ok(state),
            Err(e) => match bad_format_behavior {
                BadFormatBehavior::Error => {
                    tracing::error!(error = %e, "parsing key file");
                    return Err(crate::Error::KeyFileRead);
                }
                BadFormatBehavior::Overwrite => {
                    tracing::warn!(
                        error = %e,
                        config_file_contents_len = contents.len(),
                        "failed loading version from key file, overwriting",
                    );
                }
            },
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::error!(error = %e, path = %path.display(), "reading key file");
            return Err(crate::Error::KeyFileRead);
        }
    }

    let value = KeyState::default();
    try_write(path, &value).await?;
    Ok(value)
}

/// Comparable to [`tokio::fs::read`], but also checks file permissions.
#[tracing::instrument(level = "debug", skip_all, fields(path = %path.as_ref().display()))]
async fn read_file(path: impl AsRef<Path>) -> std::io::Result<Vec<u8>> {
    let path = path.as_ref();
    let mut f = tokio::fs::File::open(path).await?;

    cfg_if::cfg_if! {
        if #[cfg(unix)] {
            // TODO(npry): bail with std::io::Error::other, see
            //  https://github.com/tailscale/tailscale-rs/issues/510
            if !unix::check_perms(&mut f).await? {
                tracing::warn!(
                    "tailscale-rs keyfile has dangerous permissions (expected 0600): fixing (this will become a hard error in the future)"
                );

                if let Err(e) = unix::fix_perms(&mut f).await {
                    tracing::error!(error = %e, "failed to fix permissions for key file");
                }
            }
        } else if #[cfg(windows)] {
            match windows::check_perms(&f) {
                Ok(()) => {},
                Err(windows::CheckError::Windows(e)) => {
                    return Err(e.into());
                },
                Err(e @ windows::CheckError::WrongOwner) => {
                    // NOTE(npry): if you're reading this to debug this error, this is
                    // to mitigate a potential threat vector where another user creates the key file
                    // before tailscale-rs runs for the first time, and they hold open a handle to
                    // it. If this happened, their handle would survive tailscale-rs auto-fixing the
                    // file owner and they would be able to read the key material we write into it.
                    // Hence, the only generally safe behavior in this case is for us to refuse to
                    // load the file if it has the wrong owner.

                    tracing::error!(error = %e, "key file is owned by another user, refusing to load");

                    return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, e));
                },
                // TODO(npry): bail with std::io::Error::other, see
                //  https://github.com/tailscale/tailscale-rs/issues/510
                Err(e) => {
                    tracing::warn!(error = %e, "key file has wrong permissions, fixing (this will become a hard error in the future)");
                    if let Err(e) = windows::fix_perms_for_path(path) {
                        tracing::error!(error = %e, "failed to fix permissions for key file");
                    }
                }
            }
        } else {
            tracing::warn!("protection of key state file permissions is not implemented on this platform");
        }
    }

    let mut contents = vec![];
    f.read_to_end(&mut contents).await?;

    Ok(contents)
}

async fn try_write(
    path: impl AsRef<Path>,
    value: &impl serde::Serialize,
) -> Result<(), crate::Error> {
    use tokio::io::AsyncWriteExt;

    cfg_if::cfg_if! {
        if #[cfg(windows)] {
            let f = windows::open_for_write(path);
        } else {
            let mut opts = tokio::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);

            #[cfg(unix)]
            {
                opts.mode(0o600);
            }

            #[cfg(not(unix))]
            {
                tracing::warn!(
                    "protection of key state file permissions is not implemented on this platform"
                );
            }

            let f = opts.open(path.as_ref()).await;
        }
    }

    let mut f = f.map_err(|e| {
        tracing::error!(error = %e, "opening key file for write");
        crate::Error::KeyFileWrite
    })?;

    let contents = serde_json::to_vec(value).map_err(|e| {
        tracing::error!(error = %e, "serializing key state");
        crate::Error::KeyFileWrite
    })?;

    f.write_all(&contents).await.map_err(|e| {
        tracing::error!(error = %e, "saving key state");
        crate::Error::KeyFileWrite
    })?;

    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;

    #[tokio::test]
    async fn roundtrip() {
        let state = KeyFile::default();

        let tmp = tempfile::NamedTempFile::new().unwrap();
        tokio::fs::create_dir_all(tmp.path().parent().unwrap())
            .await
            .unwrap();

        try_write(tmp.path(), &state).await.unwrap();

        let loaded = load_or_init::<KeyFile>(tmp.path(), BadFormatBehavior::Error)
            .await
            .unwrap();

        assert_eq!(
            loaded.key_state.machine_key.as_bytes(),
            state.key_state.machine_key.as_bytes()
        );
        assert_eq!(
            loaded.key_state.node_key.as_bytes(),
            state.key_state.node_key.as_bytes()
        );
        assert_eq!(
            loaded.key_state.network_lock_key.as_bytes(),
            state.key_state.network_lock_key.as_bytes()
        );
    }
}
