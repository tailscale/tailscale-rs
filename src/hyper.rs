//! Support for Hyper legacy client wrapping a [`crate::netstack::TcpStream`].
//!
//! Provides a [`TsHttpConnector`] which can be used to build a Hyper client, and a [`TcpStream`]
//! wrapper to implement hyper-util's `Connection` trait.
//!
//! Example of creating a Hyper legacy client:
//!
//! ```rust,no_run
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn core::error::Error>> {
//! use tailscale::{Config, Device, hyper::TsHttpConnector};
//! use hyper_util::{client::legacy::Client, rt::TokioExecutor};
//!
//! let device = Device::new(
//!     &Config::default_with_key_file("tsrs_keys.json").await?,
//!     Some("YOUR_AUTH_KEY".to_owned()),
//! ).await?;
//!
//! let client: Client<_, String> =
//!     Client::builder(TokioExecutor::new()).build(TsHttpConnector::from(device));
//! let response = client.get("http://my-peer/".parse()?).await?;
//! #   Ok(())
//! # }
//! ```

use std::{
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    pin::{Pin, pin},
    task::{Context, Poll},
    time::Duration,
};

use http::uri::{Scheme, Uri};
use hyper_util::{
    client::legacy::connect::{Connected, Connection},
    rt::TokioIo,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tower_service::Service;

// Covers name resolution and the TCP handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

// hyper-util's default.
const DEFAULT_HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(300);

/// A connector for creating Hyper HTTP clients based on a tailscale-rs TCP connection.
///
/// Create from a [`crate::Device`] using `into()`.
///
/// Use [`hyper_util::client::legacy::Buider::build`](https://docs.rs/hyper-util/latest/hyper_util/client/legacy/struct.Builder.html#method.build)
/// to create a Hyper legacy client from a `TsHttpConnector`.
#[derive(Clone)]
pub struct TsHttpConnector {
    device: crate::Device,
    enforce_http: bool,
    // TODO(nrc), future work: could be an option to turn off happy eyeballs algorithm (following Hyper).
    happy_eyeballs_delay: Duration,
}

impl TsHttpConnector {
    /// Set whether to reject URIs with a scheme other than `http`.
    ///
    /// `true` by default.
    ///
    /// This connector does not support TLS. Only disable this when wrapping it in a connector which
    /// does, otherwise requests to `https` URIs are sent in plaintext.
    pub fn enforce_http(&mut self, enforce: bool) {
        self.enforce_http = enforce;
    }

    /// Set how long to wait for a connection to the preferred IP family before trying the other
    /// family.
    ///
    /// 300ms by default.
    pub fn happy_eyeballs_delay(&mut self, delay: Duration) {
        self.happy_eyeballs_delay = delay;
    }
}

impl From<crate::Device> for TsHttpConnector {
    fn from(device: crate::Device) -> TsHttpConnector {
        TsHttpConnector {
            device,
            enforce_http: true,
            happy_eyeballs_delay: DEFAULT_HAPPY_EYEBALLS_DELAY,
        }
    }
}

impl Service<Uri> for TsHttpConnector {
    type Response = TokioIo<TcpStream>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            // TODO(nrc): Claude says timed-out connects leak a socket due to a netstack bug.
            tokio::time::timeout(CONNECT_TIMEOUT, this.connect(dst))
                .await
                .map_err(|_| crate::Error::Timeout)?
        })
    }
}

impl TsHttpConnector {
    /// Connect to `dst` creating a TCP stream.
    ///
    /// Use `Service::call` for public access.
    async fn connect(&self, dst: Uri) -> Result<TokioIo<TcpStream>, Error> {
        if self.enforce_http && dst.scheme() != Some(&Scheme::HTTP) {
            return Err(Error::NotHttp);
        }

        if let crate::AuthState::NotAuthorized(auth_url) = self.device.is_authorized().await? {
            return Err(Error::NotAuthorized(auth_url));
        }

        let addrs = self.resolve(dst).await?;
        let stream = self.connect_happy_eyeballs(addrs).await?;

        Ok(TokioIo::new(TcpStream { inner: stream }))
    }

    /// Like hyper-util's `HttpConnector`: tries addresses of the same IP family as the first in
    /// order, racing them against the other family after `happy_eyeballs_delay`.
    ///
    /// pre-condition: `!addrs.is_empty()`
    async fn connect_happy_eyeballs(
        &self,
        addrs: Vec<SocketAddr>,
    ) -> Result<crate::netstack::TcpStream, Error> {
        let prefer_v6 = addrs.first().is_some_and(SocketAddr::is_ipv6);
        let (preferred, fallback): (Vec<_>, Vec<_>) = addrs
            .into_iter()
            .partition(|addr| addr.is_ipv6() == prefer_v6);
        if fallback.is_empty() {
            return self.connect_in_order(preferred).await;
        }

        let mut preferred = pin!(self.connect_in_order(preferred));
        let mut fallback = pin!(self.connect_in_order(fallback));

        tokio::select! {
            result = &mut preferred => if result.is_ok() { result } else { fallback.await },
            _ = tokio::time::sleep(self.happy_eyeballs_delay) => tokio::select! {
                result = &mut preferred => if result.is_ok() { result } else { fallback.await },
                result = &mut fallback => if result.is_ok() { result } else { preferred.await },
            },
        }
    }

    /// Try connecting (using TCP) to a list of addresses in order.
    ///
    /// Returns the first error if every address fails.
    ///
    /// pre-condition: `!addrs.is_empty()`
    async fn connect_in_order(
        &self,
        addrs: Vec<SocketAddr>,
    ) -> Result<crate::netstack::TcpStream, Error> {
        let mut first_err = Ok(());
        for addr in addrs {
            match self.device.tcp_connect(addr).await {
                Ok(stream) => return Ok(stream),
                Err(e) if first_err.is_ok() => {
                    first_err = Err(e);
                }
                _ => {}
            }
        }
        first_err?;

        // Because `!addrs.is_empty()`.
        unreachable!();
    }

    /// Resolve `dst` to list of IP addresses.
    ///
    /// Tries the following on the host of `dst` (in order):
    /// - parsing as an IP address,
    /// - looking up as a peer name on the tailnet,
    /// - using the system resolver.
    ///
    /// Postcondition: won't return an empty Vec, will always return an error in that case.
    async fn resolve(&self, dst: Uri) -> Result<Vec<SocketAddr>, Error> {
        let (host, port) = get_host_port(&dst)?;

        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![(ip, port).into()]);
        }

        if let Some(peer) = self.device.peer_by_name(host).await? {
            let addrs = peer.tailnet_address;
            return Ok(vec![
                (addrs.ipv4.addr(), port).into(),
                (addrs.ipv6.addr(), port).into(),
            ]);
        }

        // Use system dns resolution in a background thread
        let host = host.to_owned();
        let addrs = tokio::task::spawn_blocking(move || {
            Ok::<_, std::io::Error>((host, 0).to_socket_addrs()?.collect::<Vec<_>>())
        })
        .await?
        .map_err(Error::Dns)?;

        if addrs.is_empty() {
            Err(Error::Dns(std::io::ErrorKind::NotFound.into()))
        } else {
            Ok(addrs)
        }
    }
}

/// A Tailscale TcpStream.
///
/// A wrapper around `crate::netstack::TcpStream` so that we can implement `hyper_util::client::legacy::connect::Connection`.
pub struct TcpStream {
    inner: crate::netstack::TcpStream,
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<tokio::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Connection for TcpStream {
    fn connected(&self) -> Connected {
        Connected::new().extra(HttpInfo {
            remote_addr: self.inner.remote_addr(),
            local_addr: self.inner.local_addr(),
        })
    }
}

/// Information about a TcpStream which is relevant for HTTP.
///
/// `hyper_util`'s `HttpInfo` doesn't have a public ctor so we can't use it here. This is a direct
/// copy.
///
/// Access using [`Response::extensions().get::<HttpInfo>()`](https://docs.rs/http/latest/http/response/struct.Response.html#method.extensions).
#[derive(Clone, Debug)]
pub struct HttpInfo {
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
}

impl HttpInfo {
    /// Get the remote address of the transport used.
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    /// Get the local address of the transport used.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

/// HTTP-client specific errors.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An error from the underlying tailscale-rs TCP stack
    #[error("TCP error: {0}")]
    Tcp(crate::Error),
    /// An error during DNS resolution.
    #[error("DNS error: {0}")]
    Dns(std::io::Error),
    /// The requested URI could not be resolved.
    #[error("Address not found")]
    AddressNotFound,
    /// An error parsing or processing a URI.
    #[error("Bad URI ({0})")]
    Uri(String),
    /// A URI's scheme is not http (but is required to be by `enforce_http`).
    #[error("URI scheme is not http")]
    NotHttp,
    /// A background task failed.
    #[error("background task failed")]
    TaskFailed,
    /// The tailnet node is not authorized.
    #[error("node must be authorized with tailnet at `{0}`")]
    NotAuthorized(url::Url),
}

impl From<crate::Error> for Error {
    fn from(e: crate::Error) -> Self {
        Error::Tcp(e)
    }
}

impl From<tokio::task::JoinError> for Error {
    fn from(e: tokio::task::JoinError) -> Self {
        if e.is_cancelled() {
            Error::Dns(std::io::Error::new(std::io::ErrorKind::Interrupted, e))
        } else {
            Error::TaskFailed
        }
    }
}

/// Extract the host address and port from a URI.
fn get_host_port(dst: &Uri) -> Result<(&str, u16), Error> {
    let scheme = dst
        .scheme()
        .ok_or_else(|| Error::Uri("No scheme".to_owned()))?;
    let host = dst.host().ok_or_else(|| Error::Uri("No host".to_owned()))?;
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let port = dst
        .port()
        .map(|p| p.as_u16())
        .unwrap_or_else(|| if scheme == &Scheme::HTTPS { 443 } else { 80 });

    Ok((host, port))
}
