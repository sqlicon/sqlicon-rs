//! Asynchronous Tokio Transport Stream wrapper for Informix SQLI communication.
//! Supports both TCP (`onsoctcp`) and Unix domain sockets (`onipcstr`).

use crate::connection::params::ConnectParams;
use crate::error::{Error, Result};
use crate::protocol::sl_header::SlHeader;
use bytes::BytesMut;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

enum InnerStream {
    Tcp(TcpStream),
    /// Boxed: `TlsStream` carries the whole rustls session state and would otherwise bloat
    /// every `InnerStream` (including the much smaller Tcp/Unix variants) by its size.
    Tls(Box<TlsStream<TcpStream>>),
    #[cfg(unix)]
    Unix(UnixStream),
}

/// Default per-operation I/O budget, matching libsqli's `IO_TIMEOUT_SEC`.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(60);
/// Default connect budget for every resolved address except the last one, matching
/// libsqli's `MULTI_ADDR_TIMEOUT_SEC`, so a dead first address does not stall for minutes.
const DEFAULT_MULTI_ADDR_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT_ENV: &str = "SQLI_IO_TIMEOUT_SEC";
const MULTI_ADDR_TIMEOUT_ENV: &str = "SQLI_MULTI_ADDR_TIMEOUT_SEC";
/// Largest accepted environment value in seconds (libsqli: `INT_MAX`).
const MAX_TIMEOUT_ENV_SECS: u64 = 2_147_483_647;

/// Parses a timeout in whole seconds with libsqli's `read_timeout_from_env` rules:
/// unset, empty, malformed or out-of-range (`< 1` or above [`MAX_TIMEOUT_ENV_SECS`]) values
/// yield `fallback`.
fn parse_timeout_secs(value: Option<&str>, fallback: Duration) -> Duration {
    let Some(text) = value else {
        return fallback;
    };
    match text.parse::<u64>() {
        Ok(secs) if (1..=MAX_TIMEOUT_ENV_SECS).contains(&secs) => Duration::from_secs(secs),
        _ => fallback,
    }
}

fn timeout_from_env(name: &str, fallback: Duration) -> Duration {
    let value = std::env::var(name).ok();
    parse_timeout_secs(value.as_deref(), fallback)
}

/// Resolves the per-operation I/O budget: an explicit `ConnectParams::io_timeout` wins,
/// then `SQLI_IO_TIMEOUT_SEC`, then [`DEFAULT_IO_TIMEOUT`].
///
/// # Errors
/// Returns [`Error::InvalidArgument`] for an explicit zero timeout, which would fail every
/// operation immediately.
pub(crate) fn resolve_io_timeout(explicit: Option<Duration>) -> Result<Duration> {
    match explicit {
        Some(limit) if limit.is_zero() => Err(Error::InvalidArgument(
            "io_timeout must be greater than zero".into(),
        )),
        Some(limit) => Ok(limit),
        None => Ok(timeout_from_env(IO_TIMEOUT_ENV, DEFAULT_IO_TIMEOUT)),
    }
}

/// Connect budget for one resolved address: the shorter multi-address budget for every
/// candidate but the last, the full I/O budget for the last one (libsqli `sqli_tcp_connect`).
fn connect_budget(is_last: bool, io_timeout: Duration, multi_addr_timeout: Duration) -> Duration {
    if !is_last && multi_addr_timeout < io_timeout {
        multi_addr_timeout
    } else {
        io_timeout
    }
}

fn timed_out(operation: &str, limit: Duration) -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("{operation} timed out after {} ms", limit.as_millis()),
    ))
}

/// Runs `op` with a time budget, mapping expiry to an `ErrorKind::TimedOut` I/O error.
async fn bounded<T>(
    limit: Duration,
    operation: &str,
    op: impl std::future::Future<Output = std::io::Result<T>>,
) -> Result<T> {
    match tokio::time::timeout(limit, op).await {
        Ok(result) => result.map_err(Error::Io),
        Err(_) => Err(timed_out(operation, limit)),
    }
}

/// Resolves `host:port` and connects to the first reachable address, giving each candidate
/// its own budget (see [`connect_budget`]).
async fn connect_tcp(host: &str, port: u16, io_timeout: Duration) -> Result<TcpStream> {
    let addrs: Vec<std::net::SocketAddr> = bounded(
        io_timeout,
        "address resolution",
        tokio::net::lookup_host((host, port)),
    )
    .await?
    .collect();
    let multi_addr_timeout = timeout_from_env(MULTI_ADDR_TIMEOUT_ENV, DEFAULT_MULTI_ADDR_TIMEOUT);

    let mut last_err = Error::Io(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("no addresses resolved for {host}:{port}"),
    ));
    let count = addrs.len();
    for (index, addr) in addrs.into_iter().enumerate() {
        let is_last = index.saturating_add(1) == count;
        let limit = connect_budget(is_last, io_timeout, multi_addr_timeout);
        match bounded(limit, "TCP connect", TcpStream::connect(addr)).await {
            Ok(stream) => {
                // Nagle only adds latency to the small request/response SQLI exchange; a
                // failure to disable it is not worth failing the connection for.
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

/// The `n` bytes a read reported into `chunk`, or `InvalidData` if a reader reported more
/// than the buffer holds (which would break the `Read` contract).
fn filled(chunk: &[u8], n: usize) -> std::io::Result<&[u8]> {
    chunk.get(..n).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "read reported more bytes than its buffer holds",
        )
    })
}

async fn read_chunk(stream: &mut InnerStream, chunk: &mut [u8]) -> std::io::Result<usize> {
    match stream {
        InnerStream::Tcp(s) => s.read(chunk).await,
        InnerStream::Tls(s) => s.read(chunk).await,
        #[cfg(unix)]
        InnerStream::Unix(s) => s.read(chunk).await,
    }
}

async fn write_all_to(stream: &mut InnerStream, buf: &[u8]) -> std::io::Result<()> {
    match stream {
        InnerStream::Tcp(s) => s.write_all(buf).await,
        InnerStream::Tls(s) => s.write_all(buf).await,
        #[cfg(unix)]
        InnerStream::Unix(s) => s.write_all(buf).await,
    }
}

async fn flush_stream(stream: &mut InnerStream) -> std::io::Result<()> {
    match stream {
        InnerStream::Tcp(s) => s.flush().await,
        InnerStream::Tls(s) => s.flush().await,
        #[cfg(unix)]
        InnerStream::Unix(s) => s.flush().await,
    }
}

async fn shutdown_stream(stream: &mut InnerStream) -> std::io::Result<()> {
    match stream {
        InnerStream::Tcp(s) => s.shutdown().await,
        InnerStream::Tls(s) => s.shutdown().await,
        #[cfg(unix)]
        InnerStream::Unix(s) => s.shutdown().await,
    }
}

/// Resolves an `sqlhosts`/URI service to a TCP port: a decimal port number, or a service
/// name looked up in the system `services` file (`/etc/services`, on Windows
/// `%SystemRoot%\System32\drivers\etc\services`), as libsqli gets via `getaddrinfo`.
/// Other name-service sources (NIS, LDAP) are not consulted.
///
/// # Errors
/// Returns [`Error::InvalidArgument`] if `service` is neither a valid port nor a known TCP
/// service name.
pub(crate) fn resolve_service_port(service: &str) -> Result<u16> {
    if let Ok(port) = service.parse::<u16>() {
        return Ok(port);
    }
    let unknown = || Error::InvalidArgument(format!("Invalid port or service: {service}"));
    if service.is_empty() || service.bytes().all(|b| b.is_ascii_digit()) {
        return Err(unknown());
    }
    let content = std::fs::read_to_string(services_file_path()).map_err(|_| unknown())?;
    tcp_port_from_services(&content, service).ok_or_else(unknown)
}

fn services_file_path() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        std::path::Path::new(&root).join("System32\\drivers\\etc\\services")
    }
    #[cfg(not(windows))]
    {
        std::path::PathBuf::from("/etc/services")
    }
}

/// Finds the TCP port of `name` (service name or alias) in `services`-file content.
fn tcp_port_from_services(content: &str, name: &str) -> Option<u16> {
    content.lines().find_map(|line| {
        let line = line.split('#').next().unwrap_or_default();
        let mut fields = line.split_whitespace();
        let service = fields.next()?;
        let (port, proto) = fields.next()?.split_once('/')?;
        let matches = service == name || fields.any(|alias| alias == name);
        (matches && proto.eq_ignore_ascii_case("tcp"))
            .then(|| port.parse::<u16>().ok())
            .flatten()
    })
}

/// Reads a boolean environment variable the way libsqli's `parse_bool_env` does:
/// `1`, `true`, `yes` or `on` (case-insensitive) are true, anything else is false.
pub(crate) fn env_bool(name: &str) -> bool {
    std::env::var(name)
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

/// Permissive verifier used when `ssl_verify_peer` is false, matching OpenSSL's
/// `SSL_VERIFY_NONE`: the handshake's cryptographic signatures are still checked (so the
/// session remains protected against passive eavesdropping), but the certificate chain and
/// hostname are not validated against any trust store -- the connection is not protected
/// against an active man-in-the-middle presenting any certificate.
#[derive(Debug)]
struct NoCertVerification(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Builds a rustls client config mirroring libsqli's `sqli_tls_connect`: verified mode loads
/// `ssl_ca_file` if given, else the platform's native trust store (matching
/// `SSL_CTX_set_default_verify_paths`); unverified mode installs [`NoCertVerification`]
/// (matching `SSL_VERIFY_NONE`).
fn build_tls_config(verify_peer: bool, ca_file: Option<&str>) -> Result<rustls::ClientConfig> {
    let builder = rustls::ClientConfig::builder();
    let config = if verify_peer {
        let mut roots = rustls::RootCertStore::empty();
        if let Some(path) = ca_file {
            let pem = std::fs::read(path).map_err(Error::Io)?;
            let mut reader = std::io::BufReader::new(&pem[..]);
            for cert in rustls_pemfile::certs(&mut reader) {
                let cert = cert.map_err(Error::Io)?;
                roots.add(cert).map_err(|e| {
                    Error::Configuration(format!("invalid TLS CA certificate in {path}: {e}"))
                })?;
            }
            if roots.is_empty() {
                return Err(Error::Configuration(format!(
                    "no certificates found in TLS CA file {path}"
                )));
            }
        } else {
            let result = rustls_native_certs::load_native_certs();
            for cert in result.certs {
                let _ = roots.add(cert);
            }
            if roots.is_empty() {
                return Err(Error::Configuration(
                    "failed to load any certificates from the platform's native trust store"
                        .into(),
                ));
            }
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        let provider = rustls::crypto::ring::default_provider();
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerification(Arc::new(provider))))
            .with_no_client_auth()
    };
    Ok(config)
}

pub struct SqliStream {
    stream: InnerStream,
    buf: BytesMut,
    /// Budget for every individual read, write and flush.
    io_timeout: Duration,
    /// Set once an operation timed out: the SQLI exchange may then be cut mid-message, so
    /// the stream can no longer be used safely.
    poisoned: bool,
}

impl SqliStream {
    fn new(stream: InnerStream, io_timeout: Duration) -> Self {
        Self {
            stream,
            buf: BytesMut::with_capacity(8192),
            io_timeout,
            poisoned: false,
        }
    }

    /// Connects over TCP with the default I/O budget (`SQLI_IO_TIMEOUT_SEC`, else 60 s).
    ///
    /// # Errors
    /// Returns an I/O error if resolution or every connect attempt fails or times out.
    pub async fn connect(host: &str, port: u16) -> Result<Self> {
        Self::connect_with_timeout(host, port, resolve_io_timeout(None)?).await
    }

    /// Connects over TCP, bounding resolution, each connect attempt and all later I/O by
    /// `io_timeout`.
    pub(crate) async fn connect_with_timeout(
        host: &str,
        port: u16,
        io_timeout: Duration,
    ) -> Result<Self> {
        let stream = connect_tcp(host, port, io_timeout).await?;
        Ok(Self::new(InnerStream::Tcp(stream), io_timeout))
    }

    /// Connects over TCP and establishes a TLS session before any SQLI bytes are exchanged,
    /// matching libsqli's `sqli_tls_connect` (which wraps the socket in OpenSSL prior to the
    /// CONREQ handshake). `SQLI_SSL_VERIFY`/`SQLI_SSL_CA_FILE` environment variables are
    /// consulted as a fallback, as in libsqli.
    pub async fn connect_tls(host: &str, port: u16, params: &ConnectParams) -> Result<Self> {
        let io_timeout = resolve_io_timeout(params.io_timeout)?;
        let tcp = connect_tcp(host, port, io_timeout).await?;

        let verify_peer = params.ssl_verify_peer || env_bool("SQLI_SSL_VERIFY");
        let ca_file = params
            .ssl_ca_file
            .clone()
            .or_else(|| std::env::var("SQLI_SSL_CA_FILE").ok())
            .filter(|s| !s.is_empty());

        let config = build_tls_config(verify_peer, ca_file.as_deref())?;
        let connector = TlsConnector::from(Arc::new(config));

        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| Error::InvalidArgument(format!("invalid TLS server name: {host}")))?;

        let tls = bounded(
            io_timeout,
            "TLS handshake",
            connector.connect(server_name, tcp),
        )
        .await?;
        Ok(Self::new(InnerStream::Tls(Box::new(tls)), io_timeout))
    }

    /// Connects to a local Unix domain socket with the default I/O budget.
    ///
    /// # Errors
    /// Returns an I/O error if the connect fails or times out.
    #[cfg(unix)]
    pub async fn connect_unix<P: AsRef<std::path::Path>>(path: P) -> Result<Self> {
        Self::connect_unix_with_timeout(path, resolve_io_timeout(None)?).await
    }

    /// Connects to a local Unix domain socket, bounding the connect and all later I/O by
    /// `io_timeout`.
    #[cfg(unix)]
    pub(crate) async fn connect_unix_with_timeout<P: AsRef<std::path::Path>>(
        path: P,
        io_timeout: Duration,
    ) -> Result<Self> {
        let stream = bounded(io_timeout, "Unix socket connect", UnixStream::connect(path)).await?;
        Ok(Self::new(InnerStream::Unix(stream), io_timeout))
    }

    /// Returns the budget applied to each individual read, write and flush.
    pub fn io_timeout(&self) -> Duration {
        self.io_timeout
    }

    /// Returns `true` once an I/O operation has timed out; the stream is then unusable.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    fn ensure_usable(&self) -> Result<()> {
        if self.poisoned {
            return Err(Error::InvalidState(
                "connection stream is unusable after an I/O timeout".into(),
            ));
        }
        Ok(())
    }

    /// Poisons the stream if `result` is an I/O timeout, then returns `result` unchanged.
    fn note_timeout<T>(&mut self, result: Result<T>) -> Result<T> {
        let timed_out =
            matches!(&result, Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::TimedOut);
        if timed_out {
            self.poisoned = true;
        }
        result
    }

    pub fn has_buffered_data(&self) -> bool {
        !self.buf.is_empty()
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Non-blocking attempt to read any immediately available socket data into `self.buf`.
    /// No-op on a TLS stream: `tokio_rustls::TlsStream` has no non-blocking `try_read`
    /// equivalent (it isn't a raw socket read -- it would need to drive the TLS record layer),
    /// so callers always fall through to the timeout-bounded read in [`Self::peek_array`].
    pub fn try_fill_buf(&mut self) {
        let mut chunk = [0u8; 4096];
        loop {
            let res = match &mut self.stream {
                InnerStream::Tcp(s) => s.try_read(&mut chunk),
                InnerStream::Tls(_) => break,
                #[cfg(unix)]
                InnerStream::Unix(s) => s.try_read(&mut chunk),
            };
            match res {
                Ok(0) => break,
                Ok(n) => match filled(&chunk, n) {
                    Ok(data) => self.buf.extend_from_slice(data),
                    Err(_) => break,
                },
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    /// Ensures that `self.buf` contains at least `needed` bytes.
    ///
    /// # Errors
    /// Returns an I/O error if the peer closes the connection, a read fails or a read does
    /// not complete within the I/O budget (which also poisons the stream).
    pub async fn ensure_buffered(&mut self, needed: usize) -> Result<()> {
        self.ensure_usable()?;
        while self.buf.len() < needed {
            let mut chunk = [0u8; 4096];
            let limit = self.io_timeout;
            let read = bounded(limit, "read", read_chunk(&mut self.stream, &mut chunk)).await;
            let n = self.note_timeout(read)?;
            if n == 0 {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "Connection closed by server while waiting for data",
                )));
            }
            self.buf.extend_from_slice(filled(&chunk, n)?);
        }
        Ok(())
    }

    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<()> {
        self.ensure_buffered(buf.len()).await?;
        let bytes = self.buf.split_to(buf.len());
        buf.copy_from_slice(&bytes);
        Ok(())
    }

    pub async fn read_u16(&mut self) -> Result<u16> {
        let mut buf = [0u8; 2];
        self.read_exact(&mut buf).await?;
        Ok(u16::from_be_bytes(buf))
    }

    pub async fn read_u32(&mut self) -> Result<u32> {
        let mut buf = [0u8; 4];
        self.read_exact(&mut buf).await?;
        Ok(u32::from_be_bytes(buf))
    }

    pub async fn read_bytes(&mut self, count: usize) -> Result<BytesMut> {
        self.ensure_buffered(count).await?;
        Ok(self.buf.split_to(count))
    }

    pub async fn drain(&mut self, count: usize) -> Result<()> {
        let _ = self.read_bytes(count).await?;
        Ok(())
    }

    /// Peeks `N` bytes from the buffer, attempting to read from socket within `timeout_ms` if not enough bytes.
    pub async fn peek_array<const N: usize>(&mut self, timeout_ms: u64) -> Result<Option<[u8; N]>> {
        self.ensure_usable()?;
        self.try_fill_buf();
        if let Some(out) = self.buf.first_chunk::<N>() {
            return Ok(Some(*out));
        }
        if timeout_ms > 0 {
            let fut = async {
                while self.buf.len() < N {
                    let mut chunk = [0u8; 4096];
                    let n = match &mut self.stream {
                        InnerStream::Tcp(s) => s.read(&mut chunk).await?,
                        InnerStream::Tls(s) => s.read(&mut chunk).await?,
                        #[cfg(unix)]
                        InnerStream::Unix(s) => s.read(&mut chunk).await?,
                    };
                    if n == 0 {
                        break;
                    }
                    self.buf.extend_from_slice(filled(&chunk, n)?);
                }
                std::io::Result::Ok(())
            };
            let _ = tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await;
        }
        Ok(self.buf.first_chunk::<N>().copied())
    }

    pub async fn peek_u16(&mut self, timeout_ms: u64) -> Result<Option<u16>> {
        let arr = self.peek_array::<2>(timeout_ms).await?;
        Ok(arr.map(u16::from_be_bytes))
    }

    /// Writes all of `buf` within the I/O budget.
    ///
    /// # Errors
    /// Returns an I/O error if the write fails or times out (which also poisons the stream).
    pub async fn write_all(&mut self, buf: &[u8]) -> Result<()> {
        self.ensure_usable()?;
        let limit = self.io_timeout;
        let written = bounded(limit, "write", write_all_to(&mut self.stream, buf)).await;
        self.note_timeout(written)
    }

    /// Flushes buffered output within the I/O budget.
    ///
    /// # Errors
    /// Returns an I/O error if the flush fails or times out (which also poisons the stream).
    pub async fn flush(&mut self) -> Result<()> {
        self.ensure_usable()?;
        let limit = self.io_timeout;
        let flushed = bounded(limit, "flush", flush_stream(&mut self.stream)).await;
        self.note_timeout(flushed)
    }

    /// Shuts the connection down within the I/O budget: TLS sends `close_notify`, TCP and
    /// Unix sockets close their write side. Also allowed on a poisoned stream.
    ///
    /// # Errors
    /// Returns an I/O error if the shutdown fails or times out.
    pub async fn shutdown(&mut self) -> Result<()> {
        let limit = self.io_timeout;
        let done = bounded(limit, "shutdown", shutdown_stream(&mut self.stream)).await;
        self.note_timeout(done)
    }

    /// Reads an SL-framed packet: reads 6-byte header, then the body of (pdu_size - 6) bytes.
    pub async fn read_sl_pdu(&mut self) -> Result<(SlHeader, BytesMut)> {
        let mut hdr_bytes = [0u8; SlHeader::SIZE];
        self.read_exact(&mut hdr_bytes).await?;
        let header = SlHeader::decode_from_slice(&hdr_bytes)?;

        if (header.pdu_size as usize) < SlHeader::SIZE {
            return Err(Error::Protocol(format!(
                "Invalid SL pdu_size: {} (less than header size)",
                header.pdu_size
            )));
        }

        let body_len = (header.pdu_size as usize) - SlHeader::SIZE;
        let body = if body_len > 0 {
            self.read_bytes(body_len).await?
        } else {
            BytesMut::new()
        };

        Ok((header, body))
    }

    /// Returns `true` if this stream is a TCP socket (as opposed to a Unix domain socket).
    /// Out-of-band `MSG_OOB` cancellation is only meaningful on TCP, matching libsqli's
    /// `is_tcp_connection()` check in `sqli_cancel_posix.c`.
    pub fn is_tcp(&self) -> bool {
        match &self.stream {
            InnerStream::Tcp(_) | InnerStream::Tls(_) => true,
            #[cfg(unix)]
            InnerStream::Unix(_) => false,
        }
    }

    #[cfg(unix)]
    pub fn raw_fd(&self) -> std::os::unix::io::RawFd {
        use std::os::unix::io::AsRawFd;
        match &self.stream {
            InnerStream::Tcp(s) => s.as_raw_fd(),
            InnerStream::Tls(s) => s.as_raw_fd(),
            InnerStream::Unix(s) => s.as_raw_fd(),
        }
    }

    #[cfg(windows)]
    pub fn raw_socket(&self) -> std::os::windows::io::RawSocket {
        use std::os::windows::io::AsRawSocket;
        match &self.stream {
            InnerStream::Tcp(s) => s.as_raw_socket(),
            InnerStream::Tls(s) => s.as_raw_socket(),
        }
    }

    #[cfg(all(test, unix))]
    pub(crate) fn from_unix_stream(stream: UnixStream) -> Self {
        Self::new(InnerStream::Unix(stream), DEFAULT_IO_TIMEOUT)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn from_tcp_stream(stream: TcpStream) -> Self {
        Self::new(InnerStream::Tcp(stream), DEFAULT_IO_TIMEOUT)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn set_io_timeout_for_test(&mut self, io_timeout: Duration) {
        self.io_timeout = io_timeout;
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn timeout_env_parsing_matches_libsqli_rules() {
        let fallback = Duration::from_secs(60);
        assert_eq!(parse_timeout_secs(None, fallback), fallback);
        assert_eq!(parse_timeout_secs(Some(""), fallback), fallback);
        assert_eq!(parse_timeout_secs(Some("abc"), fallback), fallback);
        assert_eq!(parse_timeout_secs(Some("0"), fallback), fallback);
        assert_eq!(parse_timeout_secs(Some("-5"), fallback), fallback);
        assert_eq!(parse_timeout_secs(Some("2147483648"), fallback), fallback);
        assert_eq!(
            parse_timeout_secs(Some("1"), fallback),
            Duration::from_secs(1)
        );
        assert_eq!(
            parse_timeout_secs(Some("2147483647"), fallback),
            Duration::from_secs(MAX_TIMEOUT_ENV_SECS)
        );
    }

    #[test]
    fn explicit_io_timeout_wins_and_zero_is_rejected() {
        let explicit = Duration::from_millis(1500);
        assert_eq!(resolve_io_timeout(Some(explicit)).unwrap(), explicit);
        assert!(matches!(
            resolve_io_timeout(Some(Duration::ZERO)),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn only_non_final_addresses_get_the_short_connect_budget() {
        let io = Duration::from_secs(60);
        let multi = Duration::from_secs(5);
        assert_eq!(connect_budget(false, io, multi), multi);
        assert_eq!(connect_budget(true, io, multi), io);
        // A multi-address budget above the I/O budget never extends the attempt.
        assert_eq!(connect_budget(false, multi, io), multi);
    }

    #[tokio::test(start_paused = true)]
    async fn read_from_silent_peer_times_out_and_poisons_the_stream() {
        // The peer stays connected but never sends anything. The clock is paused, so the
        // full default budget elapses virtually and the test does not wait for it.
        let (client_io, _silent_peer) = UnixStream::pair().unwrap();
        let mut stream = SqliStream::from_unix_stream(client_io);
        assert_eq!(stream.io_timeout(), DEFAULT_IO_TIMEOUT);

        let started = tokio::time::Instant::now();
        let err = stream.read_u16().await.unwrap_err();
        assert_eq!(started.elapsed(), DEFAULT_IO_TIMEOUT);
        assert!(
            matches!(&err, Error::Io(io) if io.kind() == std::io::ErrorKind::TimedOut),
            "got {err:?}"
        );
        assert!(stream.is_poisoned());

        // Every later operation fails fast instead of continuing mid-message.
        assert!(matches!(
            stream.write_all(&[0, 12]).await,
            Err(Error::InvalidState(_))
        ));
        assert!(matches!(
            stream.read_u16().await,
            Err(Error::InvalidState(_))
        ));
        assert!(matches!(
            stream.peek_u16(0).await,
            Err(Error::InvalidState(_))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn data_arriving_within_the_budget_is_read_normally() {
        let (client_io, mut peer) = UnixStream::pair().unwrap();
        let mut stream = SqliStream::from_unix_stream(client_io);
        stream.set_io_timeout_for_test(Duration::from_secs(5));

        peer.write_all(&[0, 12]).await.unwrap();
        assert_eq!(stream.read_u16().await.unwrap(), 12);
        assert!(!stream.is_poisoned());
    }
}

#[cfg(test)]
mod service_tests {
    use super::*;

    const SERVICES: &str = "\
# comment line
ssh             22/tcp
sqlexec         9088/udp
sqlexec         9088/tcp        ifx_tcp   # Informix
sqlexec-ssl     9089/tcp
";

    #[test]
    fn service_names_and_aliases_resolve_to_tcp_ports() {
        assert_eq!(tcp_port_from_services(SERVICES, "sqlexec"), Some(9088));
        assert_eq!(tcp_port_from_services(SERVICES, "ifx_tcp"), Some(9088));
        assert_eq!(tcp_port_from_services(SERVICES, "sqlexec-ssl"), Some(9089));
        assert_eq!(tcp_port_from_services(SERVICES, "Informix"), None);
        assert_eq!(tcp_port_from_services(SERVICES, "nope"), None);
    }

    #[test]
    fn numeric_services_parse_directly() {
        assert_eq!(resolve_service_port("9089").unwrap(), 9089);
        assert!(matches!(
            resolve_service_port("99999"),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            resolve_service_port(""),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn system_services_file_is_consulted() {
        // "ssh" is listed in every common /etc/services.
        if std::path::Path::new("/etc/services").exists() {
            assert_eq!(resolve_service_port("ssh").unwrap(), 22);
        }
    }
}
