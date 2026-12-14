//! Profile store parsing, serialization, and management (~/.config/sqlicon/profiles.conf).

use crate::connection::params::{ConnectParams, REDACTED, SslMode};
use crate::error::{Error, Result};
use crate::profile::crypto::{decrypt_profile_secret, encrypt_profile_secret};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use zeroize::Zeroize;

/// A saved connection profile. `Debug` output never contains the password, and the
/// password is wiped from memory when the value is dropped.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Profile {
    pub name: String,
    pub host: Option<String>,
    pub port: Option<String>,
    pub server: Option<String>,
    pub database: Option<String>,
    pub user: Option<String>,
    pub password: Option<String>,
    pub client_locale: Option<String>,
    pub db_locale: Option<String>,
    /// Optional TLS enable flag (`onsocssl`).
    pub ssl_enable: Option<bool>,
    /// Optional TLS peer verification flag (`SSL_VERIFY_PEER`).
    pub ssl_verify_peer: Option<bool>,
    /// Optional path to a PEM CA bundle (`SSL_CA_FILE`).
    pub ssl_ca_file: Option<String>,
    /// Set when a stored `password_enc` field could not be decrypted (e.g.
    /// the profile was copied to another machine, or the key material
    /// changed). Distinguishes "decrypt failed" from "no password stored".
    pub password_decrypt_error: Option<String>,
    /// The stored `password_enc` ciphertext when it could not be decrypted. Saving writes it
    /// back unchanged unless a new `password` was set, so a profile copied from another
    /// machine keeps its password instead of losing it on the next save.
    pub(crate) undecryptable_password_enc: Option<String>,
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let password = self.password.as_ref().map(|_| REDACTED);
        f.debug_struct("Profile")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("server", &self.server)
            .field("database", &self.database)
            .field("user", &self.user)
            .field("password", &password)
            .field("client_locale", &self.client_locale)
            .field("db_locale", &self.db_locale)
            .field("ssl_enable", &self.ssl_enable)
            .field("ssl_verify_peer", &self.ssl_verify_peer)
            .field("ssl_ca_file", &self.ssl_ca_file)
            .field("password_decrypt_error", &self.password_decrypt_error)
            .field(
                "undecryptable_password_enc",
                &self.undecryptable_password_enc.as_ref().map(|_| REDACTED),
            )
            .finish()
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl Profile {
    pub fn new(name: impl Into<String>) -> Self {
        // Struct-update syntax is unavailable because Profile implements Drop.
        let mut profile = Self::default();
        profile.name = name.into();
        profile
    }

    pub fn to_connect_params(&self) -> Result<ConnectParams> {
        let host = self.host.as_deref().unwrap_or("127.0.0.1");
        let port = self.port.as_deref().unwrap_or("9088");
        let server = self.server.as_deref().ok_or_else(|| {
            Error::InvalidArgument(format!("Profile '{}' has no server specified", self.name))
        })?;

        let mut params = ConnectParams::new(host, port, server);
        if let Some(ref db) = self.database {
            params = params.database(db);
        }
        if let Some(ref user) = self.user {
            if self.password.is_none() {
                if let Some(ref err) = self.password_decrypt_error {
                    return Err(Error::Authentication(format!(
                        "Profile '{}' has a stored password that could not be decrypted: {err}",
                        self.name
                    )));
                }
            }
            let pass = self.password.as_deref().unwrap_or("");
            params = params.credentials(user, pass);
        }
        let cl = self.client_locale.as_deref().unwrap_or("en_US.utf8");
        let dl = self.db_locale.as_deref().unwrap_or("en_US.8859-1");
        params = params.locales(cl, dl);

        if self.ssl_enable.unwrap_or(false) {
            let mode = if self.ssl_verify_peer.unwrap_or(false) {
                SslMode::EnabledVerifyPeer
            } else {
                SslMode::Enabled
            };
            params = params.ssl(mode);
        }
        if let Some(ref ca) = self.ssl_ca_file {
            params = params.ssl_ca_file(ca);
        }

        Ok(params)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProfileStore {
    pub default_name: Option<String>,
    pub profiles: BTreeMap<String, Profile>,
}

/// Replaces `path` with `content` without ever exposing a partly written or
/// world-readable file (see [`ProfileStore::save_to_path`]).
fn write_atomically(path: &Path, content: &[u8]) -> Result<()> {
    use std::io::Write;

    let file_name = path.file_name().ok_or_else(|| {
        Error::InvalidArgument(format!(
            "profile store path has no file name: {}",
            path.display()
        ))
    })?;
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(format!(".tmp.{}", std::process::id()));
    let tmp_path = path.with_file_name(tmp_name);

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let written = options.open(&tmp_path).and_then(|mut file| {
        file.write_all(content)?;
        file.sync_all()
    });
    let result = written.and_then(|()| fs::rename(&tmp_path, path));
    if result.is_err() {
        // Best effort: the temporary file may not exist (open failed) and the original
        // error is the one worth reporting.
        let _ = fs::remove_file(&tmp_path);
    }
    result.map_err(Error::Io)
}

impl ProfileStore {
    pub fn config_dir() -> Result<PathBuf> {
        #[cfg(windows)]
        {
            if let Ok(appdata) = std::env::var("APPDATA") {
                if !appdata.is_empty() {
                    return Ok(PathBuf::from(appdata).join("sqlicon"));
                }
            }
            if let Ok(userprofile) = std::env::var("USERPROFILE") {
                if !userprofile.is_empty() {
                    return Ok(PathBuf::from(userprofile).join("AppData").join("Roaming").join("sqlicon"));
                }
            }
        }
        let home = std::env::var("HOME").map_err(|_| {
            Error::Configuration("HOME (or APPDATA) environment variable not set".into())
        })?;
        Ok(PathBuf::from(home).join(".config").join("sqlicon"))
    }


    pub fn config_file() -> Result<PathBuf> {
        Ok(Self::config_dir()?.join("profiles.conf"))
    }

    pub fn load() -> Result<Self> {
        let file_path = Self::config_file()?;
        if !file_path.exists() {
            return Ok(Self::default());
        }
        Self::load_from_path(&file_path)
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path).map_err(Error::Io)?;
        let mut store = Self::default();

        let mut version = 1;
        let mut kdf_method = String::new();

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            if let Some(val) = trimmed.strip_prefix("version=") {
                if let Ok(v) = val.parse::<i32>() {
                    version = v;
                }
                continue;
            }
            if let Some(val) = trimmed.strip_prefix("kdf_method=") {
                kdf_method = val.to_string();
                continue;
            }
            if let Some(val) = trimmed.strip_prefix("default=") {
                if !val.is_empty() {
                    store.default_name = Some(val.to_string());
                }
                continue;
            }

            if let Some(rest) = trimmed.strip_prefix("profile.") {
                let Some(eq_pos) = rest.find('=') else { continue };
                let (key, value) = (&rest[..eq_pos], &rest[eq_pos + 1..]);
                let Some(dot_pos) = key.rfind('.') else { continue };
                let (profile_name, field) = (&key[..dot_pos], &key[dot_pos + 1..]);

                let profile = store
                    .profiles
                    .entry(profile_name.to_string())
                    .or_insert_with(|| Profile::new(profile_name));

                match field {
                    "host" => profile.host = Some(value.to_string()),
                    "port" => profile.port = Some(value.to_string()),
                    "server" => profile.server = Some(value.to_string()),
                    "database" => profile.database = Some(value.to_string()),
                    "user" => profile.user = Some(value.to_string()),
                    "password" => profile.password = Some(value.to_string()),
                    "password_enc" => {
                        if version >= 2 && !kdf_method.is_empty() && kdf_method != "uuid_uid_v1" {
                            profile.password_decrypt_error =
                                Some(format!("unsupported key-derivation method '{kdf_method}'"));
                            profile.undecryptable_password_enc = Some(value.to_string());
                        } else {
                            match decrypt_profile_secret(value) {
                                Ok(plain) => profile.password = Some(plain),
                                Err(e) => {
                                    profile.password_decrypt_error = Some(e.to_string());
                                    profile.undecryptable_password_enc = Some(value.to_string());
                                }
                            }
                        }
                    }
                    "client_locale" => profile.client_locale = Some(value.to_string()),
                    "db_locale" => profile.db_locale = Some(value.to_string()),
                    "ssl_enable" => {
                        profile.ssl_enable = Some(matches!(
                            value.to_ascii_lowercase().as_str(),
                            "1" | "true" | "yes" | "on"
                        ));
                    }
                    "ssl_verify_peer" => {
                        profile.ssl_verify_peer = Some(matches!(
                            value.to_ascii_lowercase().as_str(),
                            "1" | "true" | "yes" | "on"
                        ));
                    }
                    "ssl_ca_file" => profile.ssl_ca_file = Some(value.to_string()),
                    _ => {}
                }
            }
        }

        Ok(store)
    }

    pub fn save(&self) -> Result<()> {
        let dir = Self::config_dir()?;
        fs::create_dir_all(&dir).map_err(Error::Io)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }

        let file_path = Self::config_file()?;
        self.save_to_path(&file_path)
    }

    /// Writes the store to `file_path`.
    ///
    /// The file is replaced atomically: the content goes to a temporary file in the same
    /// directory (created with mode `0600` on Unix, so the secrets are never readable by
    /// others), is flushed to disk and then renamed over `file_path`. A failure at any step
    /// leaves the previous file untouched.
    ///
    /// # Errors
    /// Returns [`Error::InvalidArgument`] if a profile name or value cannot be stored in
    /// the line-based format (empty name, `=` in a name, or a line break anywhere), and
    /// [`Error::Io`] if writing fails.
    pub fn save_to_path(&self, file_path: &Path) -> Result<()> {
        self.validate_storable()?;
        if let Some(parent) = file_path.parent() {
            fs::create_dir_all(parent).map_err(Error::Io)?;
        }

        let mut out = String::new();
        out.push_str("version=2\n");
        out.push_str("kdf_method=uuid_uid_v1\n");
        out.push_str("enc_scheme=aes-256-gcm\n");
        out.push_str("enc_fields=password\n");
        out.push_str(&format!("default={}\n", self.default_name.as_deref().unwrap_or("")));

        for (name, p) in &self.profiles {
            if let Some(ref v) = p.host {
                out.push_str(&format!("profile.{name}.host={v}\n"));
            }
            if let Some(ref v) = p.port {
                out.push_str(&format!("profile.{name}.port={v}\n"));
            }
            if let Some(ref v) = p.server {
                out.push_str(&format!("profile.{name}.server={v}\n"));
            }
            if let Some(ref v) = p.database {
                out.push_str(&format!("profile.{name}.database={v}\n"));
            }
            if let Some(ref v) = p.user {
                out.push_str(&format!("profile.{name}.user={v}\n"));
            }
            if let Some(ref v) = p.password {
                let enc = encrypt_profile_secret(v)?;
                out.push_str(&format!("profile.{name}.password_enc={enc}\n"));
            } else if let Some(ref enc) = p.undecryptable_password_enc {
                out.push_str(&format!("profile.{name}.password_enc={enc}\n"));
            }
            if let Some(ref v) = p.client_locale {
                out.push_str(&format!("profile.{name}.client_locale={v}\n"));
            }
            if let Some(ref v) = p.db_locale {
                out.push_str(&format!("profile.{name}.db_locale={v}\n"));
            }
            if let Some(v) = p.ssl_enable {
                out.push_str(&format!("profile.{name}.ssl_enable={v}\n"));
            }
            if let Some(v) = p.ssl_verify_peer {
                out.push_str(&format!("profile.{name}.ssl_verify_peer={v}\n"));
            }
            if let Some(ref v) = p.ssl_ca_file {
                out.push_str(&format!("profile.{name}.ssl_ca_file={v}\n"));
            }
        }

        let result = write_atomically(file_path, out.as_bytes());
        out.zeroize();
        result
    }

    /// Checks that every profile can be written and read back unchanged: the format is one
    /// `profile.<name>.<field>=<value>` line per field, so names must be non-empty and free
    /// of `=` and line breaks, and values must be free of line breaks.
    fn validate_storable(&self) -> Result<()> {
        fn has_line_break(s: &str) -> bool {
            s.contains(['\n', '\r'])
        }
        if self.default_name.as_deref().is_some_and(has_line_break) {
            return Err(Error::InvalidArgument(
                "default profile name must not contain line breaks".into(),
            ));
        }
        for (name, p) in &self.profiles {
            if name.is_empty() || name.contains('=') || has_line_break(name) {
                return Err(Error::InvalidArgument(format!(
                    "invalid profile name {name:?}: must be non-empty without '=' or line breaks"
                )));
            }
            let values = [
                ("host", p.host.as_deref()),
                ("port", p.port.as_deref()),
                ("server", p.server.as_deref()),
                ("database", p.database.as_deref()),
                ("user", p.user.as_deref()),
                ("password", p.password.as_deref()),
                ("client_locale", p.client_locale.as_deref()),
                ("db_locale", p.db_locale.as_deref()),
                ("ssl_ca_file", p.ssl_ca_file.as_deref()),
            ];
            for (field, value) in values {
                if value.is_some_and(has_line_break) {
                    return Err(Error::InvalidArgument(format!(
                        "profile '{name}': {field} must not contain line breaks"
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&Profile> {
        self.profiles.get(name)
    }

    pub fn get_default_or(&self, name: Option<&str>) -> Option<&Profile> {
        if let Some(n) = name {
            self.get(n)
        } else if let Some(ref def) = self.default_name {
            self.get(def)
        } else {
            None
        }
    }
}
