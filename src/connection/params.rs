//! Connection parameters for Informix database connections.

use std::fmt;
use std::time::Duration;

use zeroize::Zeroize;

/// Placeholder printed instead of a secret in `Debug` output.
pub(crate) const REDACTED: &str = "<redacted>";

/// TLS mode for [`ConnectParams::ssl`]. Replaces two same-typed, easily-transposed `bool`
/// parameters (`enable`, `verify_peer`) with a single value whose meaning is readable at
/// the call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslMode {
    /// No TLS; plain `onsoctcp`.
    Disabled,
    /// TLS without certificate verification (OpenSSL's `SSL_VERIFY_NONE` equivalent).
    Enabled,
    /// TLS with full certificate chain and hostname verification.
    EnabledVerifyPeer,
}

/// Connection settings for one Informix session.
///
/// `Debug` output never contains the password, and the password is wiped from memory when
/// the value is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectParams {
    pub hostname: String,
    pub service: String, // port or service name, e.g. "9088" or "/tmp/ol_informix1210.sock"
    pub server: String,
    pub database: Option<String>,
    pub username: String,
    pub password: String,
    pub client_locale: String,
    pub db_locale: String,
    pub fetch_buf_size: u32,
    /// Enables a TLS session (`informix+onsocssl`) before the SQLI handshake, matching
    /// libsqli's `sqli_tls_connect`. Also enabled by the `SQLI_SSL_ENABLE` environment
    /// variable at connect time, as in libsqli.
    pub ssl_enable: bool,
    /// Verifies the server's certificate chain and hostname (`SSL_VERIFY_PEER`); otherwise
    /// equivalent to OpenSSL's `SSL_VERIFY_NONE`. Also enabled by `SQLI_SSL_VERIFY`.
    pub ssl_verify_peer: bool,
    /// Optional path to a PEM CA bundle; falls back to the platform's native trust store
    /// (and to `SQLI_SSL_CA_FILE`) when unset, matching `SSL_CTX_set_default_verify_paths`.
    pub ssl_ca_file: Option<String>,
    /// Optional timeout applied to the TCP/TLS/Unix connect and SQLI handshake sequence.
    pub connect_timeout: Option<Duration>,
    /// Budget for each individual network operation: address resolution, each connect
    /// attempt, TLS handshake, and every read, write and flush afterwards. `None` uses
    /// `SQLI_IO_TIMEOUT_SEC` (whole seconds, 1..=2147483647) or else 60 s, as in libsqli.
    /// A timed-out connection is unusable afterwards ([`Connection::is_alive`] is `false`).
    ///
    /// [`Connection::is_alive`]: crate::Connection::is_alive
    pub io_timeout: Option<Duration>,
}

impl fmt::Debug for ConnectParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectParams")
            .field("hostname", &self.hostname)
            .field("service", &self.service)
            .field("server", &self.server)
            .field("database", &self.database)
            .field("username", &self.username)
            .field("password", &REDACTED)
            .field("client_locale", &self.client_locale)
            .field("db_locale", &self.db_locale)
            .field("fetch_buf_size", &self.fetch_buf_size)
            .field("ssl_enable", &self.ssl_enable)
            .field("ssl_verify_peer", &self.ssl_verify_peer)
            .field("ssl_ca_file", &self.ssl_ca_file)
            .field("connect_timeout", &self.connect_timeout)
            .field("io_timeout", &self.io_timeout)
            .finish()
    }
}

impl Drop for ConnectParams {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl Default for ConnectParams {
    fn default() -> Self {
        Self {
            hostname: "127.0.0.1".into(),
            service: "9088".into(),
            server: "ol_informix1210".into(),
            database: None,
            username: "informix".into(),
            password: "".into(),
            client_locale: "en_US.utf8".into(),
            db_locale: "en_US.8859-1".into(),
            fetch_buf_size: 4 * 1024 * 1024,
            ssl_enable: false,
            ssl_verify_peer: false,
            ssl_ca_file: None,
            connect_timeout: None,
            io_timeout: None,
        }
    }
}

impl ConnectParams {
    /// Checks the field lengths libsqli's `sqli_connect` accepts before it opens a socket:
    /// at most 255 bytes for hostname, server, database, username, password and both
    /// locales, and 63 for the service.
    ///
    /// # Errors
    /// Returns [`crate::Error::InvalidArgument`] naming the first field that is too long.
    pub(crate) fn check_lengths(&self) -> crate::Result<()> {
        const FIELD_MAX: usize = 255;
        const SERVICE_MAX: usize = 63;
        let database = self.database.as_ref().map_or(0, String::len);
        let fields = [
            ("hostname", self.hostname.len(), FIELD_MAX),
            ("service", self.service.len(), SERVICE_MAX),
            ("server", self.server.len(), FIELD_MAX),
            ("database", database, FIELD_MAX),
            ("username", self.username.len(), FIELD_MAX),
            ("password", self.password.len(), FIELD_MAX),
            ("client_locale", self.client_locale.len(), FIELD_MAX),
            ("db_locale", self.db_locale.len(), FIELD_MAX),
        ];
        match fields.iter().find(|(_, len, max)| len > max) {
            Some((name, _, max)) => Err(crate::Error::InvalidArgument(format!(
                "{name} exceeds the {max}-byte limit"
            ))),
            None => Ok(()),
        }
    }

    pub fn new<H: Into<String>, P: Into<String>, S: Into<String>>(
        hostname: H,
        service: P,
        server: S,
    ) -> Self {
        // Struct-update syntax is unavailable because ConnectParams implements Drop.
        let mut params = Self::default();
        params.hostname = hostname.into();
        params.service = service.into();
        params.server = server.into();
        params
    }

    pub fn database<D: Into<String>>(mut self, db: D) -> Self {
        self.database = Some(db.into());
        self
    }

    pub fn credentials<U: Into<String>, P: Into<String>>(mut self, user: U, pass: P) -> Self {
        self.username = user.into();
        self.password = pass.into();
        self
    }

    pub fn locales<C: Into<String>, D: Into<String>>(mut self, client: C, db: D) -> Self {
        self.client_locale = client.into();
        self.db_locale = db.into();
        self
    }

    /// Sets the timeout for establishing the transport connection and completing the handshake.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// Sets the budget for each individual network I/O operation (see the `io_timeout`
    /// field). Must be greater than zero.
    pub fn io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = Some(timeout);
        self
    }

    /// Enables TLS (`informix+onsocssl`-equivalent) and whether to verify the server's
    /// certificate chain and hostname. Matches libsqli's `ssl_enable`/`ssl_verify_peer`.
    pub fn ssl(mut self, mode: SslMode) -> Self {
        (self.ssl_enable, self.ssl_verify_peer) = match mode {
            SslMode::Disabled => (false, false),
            SslMode::Enabled => (true, false),
            SslMode::EnabledVerifyPeer => (true, true),
        };
        self
    }

    /// Sets a PEM CA bundle path used instead of the platform's native trust store.
    pub fn ssl_ca_file<P: Into<String>>(mut self, path: P) -> Self {
        self.ssl_ca_file = Some(path.into());
        self
    }

    /// Resolves `server_name` via an Informix `sqlhosts` file (see [`crate::connection::sqlhosts`])
    /// and builds `ConnectParams` from the matching entry's `protocol`/`hostname`/`service`
    /// fields. `filepath` is passed straight to [`crate::connection::sqlhosts::parse_sqlhosts`]
    /// (`None` uses `$INFORMIXDIR/etc/sqlhosts` or `/etc/sqlhosts`).
    ///
    /// Unlike libsqli (where sqlhosts parsing is a standalone utility the caller wires up
    /// manually), this is sqlicon-rs's convenience wrapper combining the parse+lookup with
    /// building a usable `ConnectParams` in one call. Returns
    /// [`crate::error::Error::InvalidArgument`] if no entry matches `server_name`.
    pub fn from_sqlhosts(server_name: &str, filepath: Option<&str>) -> crate::error::Result<Self> {
        let entry = crate::connection::sqlhosts::lookup(filepath, server_name)?.ok_or_else(|| {
            crate::error::Error::InvalidArgument(format!(
                "sqlhosts: no entry found for server '{server_name}'"
            ))
        })?;

        let protocol = entry.protocol.to_ascii_lowercase();
        let (hostname, service) = if protocol == "onipcstr" {
            (String::new(), entry.service.clone())
        } else {
            (entry.hostname.clone(), entry.service.clone())
        };

        let mut params = Self::default();
        params.hostname = hostname;
        params.service = service;
        params.server = entry.server_name.clone();
        params.ssl_enable = protocol == "onsocssl";
        Ok(params)
    }

    /// Parse connection parameters from an Informix connection URI:
    /// e.g. `informix+onsoctcp://user:pass@host:port/dbname?INFORMIXSERVER=server&DB_LOCALE=de_DE.1252`
    pub fn from_uri(uri: &str) -> crate::error::Result<Self> {
        let colon_slash = uri.find("://").ok_or_else(|| {
            crate::error::Error::InvalidArgument("Invalid URI: missing '://'".into())
        })?;

        let scheme = &uri[..colon_slash];
        if scheme != "informix+onsoctcp" && scheme != "informix+onsocssl" && scheme != "informix+onipcstr" {
            return Err(crate::error::Error::InvalidArgument(format!(
                "Unsupported URI scheme '{scheme}': must be informix+onsoctcp, informix+onsocssl, or informix+onipcstr"
            )));
        }

        let rest = &uri[colon_slash + 3..];
        let (auth_and_path, query_str) = match rest.find('?') {
            Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
            None => (rest, None),
        };

        let (authority, path) = match auth_and_path.find('/') {
            Some(idx) => (&auth_and_path[..idx], &auth_and_path[idx + 1..]),
            None => (auth_and_path, ""),
        };

        let mut username = String::new();
        let mut password = String::new();
        let host_port = match authority.rfind('@') {
            Some(idx) => {
                let userinfo = &authority[..idx];
                if let Some(c) = userinfo.find(':') {
                    username = percent_decode(&userinfo[..c]);
                    password = percent_decode(&userinfo[c + 1..]);
                } else {
                    username = percent_decode(userinfo);
                }
                &authority[idx + 1..]
            }
            None => authority,
        };

        let (hostname, service) = if scheme == "informix+onipcstr" {
            ("".to_string(), "".to_string())
        } else {
            let missing_port = || {
                crate::error::Error::InvalidArgument(
                    "Port is required for onsoctcp/onsocssl URI".into(),
                )
            };
            // An IPv6 address is written in brackets, `[::1]:9089` (libsqli `sqli_uri.c`).
            let (h, s) = if let Some(bracketed) = host_port.strip_prefix('[') {
                let (h, after) = bracketed.split_once(']').ok_or_else(|| {
                    crate::error::Error::InvalidArgument("Unterminated '[' in URI host".into())
                })?;
                (h, after.strip_prefix(':').ok_or_else(missing_port)?)
            } else {
                host_port.split_once(':').ok_or_else(missing_port)?
            };
            if h.is_empty() {
                return Err(crate::error::Error::InvalidArgument(
                    "Hostname is required for onsoctcp/onsocssl URI".into(),
                ));
            }
            (h.to_string(), s.to_string())
        };

        let mut server = String::new();
        let mut client_locale = "en_US.utf8".to_string();
        let mut db_locale = "en_US.8859-1".to_string();
        let mut socket_path = String::new();
        // Peer verification is on unless the URI explicitly disables it, as in libsqli's
        // `sqli_connect_uri`; an empty `SSL_VERIFY_PEER=` keeps the default.
        let mut ssl_verify_peer = true;
        let mut ssl_ca_file: Option<String> = None;

        if let Some(q) = query_str {
            for pair in q.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = match pair.find('=') {
                    Some(idx) => (&pair[..idx], percent_decode(&pair[idx + 1..])),
                    None => (pair, String::new()),
                };
                match k.to_ascii_uppercase().as_str() {
                    "INFORMIXSERVER" | "SERVER" => server = v,
                    "CLIENT_LOCALE" => client_locale = v,
                    "DB_LOCALE" => db_locale = v,
                    "SOCKET_PATH" => socket_path = v,
                    "SSL_VERIFY_PEER" if !v.is_empty() => {
                        ssl_verify_peer = matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
                    }
                    "SSL_CA_FILE" => ssl_ca_file = Some(v),
                    _ => {}
                }
            }
        }

        if server.is_empty() {
            return Err(crate::error::Error::InvalidArgument(
                "INFORMIXSERVER query parameter is mandatory in connection URI".into(),
            ));
        }

        let database = if path.is_empty() {
            Some("informix".to_string())
        } else {
            Some(path.to_string())
        };

        let service = if scheme == "informix+onipcstr" {
            if !socket_path.is_empty() {
                socket_path
            } else if let Ok(tmp) = std::env::var("INFORMIXTMP") {
                format!("{tmp}/{server}.str")
            } else if std::path::Path::new("/INFORMIXTMP").exists() {
                format!("/INFORMIXTMP/{server}.str")
            } else {
                format!("/tmp/.infosock.{server}")
            }
        } else {
            service
        };

        let username = if scheme == "informix+onipcstr" && username.is_empty() {
            #[cfg(unix)]
            {
                // SAFETY: getuid has no preconditions and cannot fail.
                let uid = unsafe { libc::getuid() };
                // SAFETY: getpwuid takes any uid; it returns NULL or a pointer to a static
                // passwd record, which is checked before use.
                let pw = unsafe { libc::getpwuid(uid) };
                if !pw.is_null() {
                    // SAFETY: `pw` is non-NULL and points to the passwd record just returned;
                    // its pw_name is a NUL-terminated C string, copied out at once.
                    let c_str = unsafe { std::ffi::CStr::from_ptr((*pw).pw_name) };
                    c_str.to_string_lossy().to_string()
                } else {
                    username
                }
            }
            #[cfg(not(unix))]
            {
                username
            }
        } else {
            username
        };

        Ok(ConnectParams {
            hostname,
            service,
            server,
            database,
            username,
            password,
            client_locale,
            db_locale,
            fetch_buf_size: 4 * 1024 * 1024,
            ssl_enable: scheme == "informix+onsocssl",
            ssl_verify_peer,
            ssl_ca_file,
            connect_timeout: None,
            io_timeout: None,
        })
    }
}

fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let h1 = bytes.next();
            let h2 = bytes.next();
            if let (Some(c1), Some(c2)) = (h1, h2) {
                let hex_str = [c1, c2];
                if let Ok(hex_s) = std::str::from_utf8(&hex_str)
                    && let Ok(val) = u8::from_str_radix(hex_s, 16)
                {
                    out.push(val);
                    continue;
                }
            }
            out.push(b'%');
        } else if b == b'+' {
            out.push(b' ');
        } else {
            out.push(b);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
