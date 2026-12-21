//! A work-in-progress [Tailscale](https://tailscale.com/blog/how-tailscale-works) library.
//!
//! `tailscale` allows Rust programs to connect to a tailnet and exchange traffic with peers over
//! TCP and UDP. It can communicate with other `tailscale`-based peers, `tailscaled` (the Tailscale
//! Go client), `tsnet`, and `libtailscale` via public DERP servers.
//!
//! <div class="warning">
//! `tailscale` is unstable and insecure.
//!
//! We welcome enthusiasm and interest, but please **do not** build production software using these
//! libraries or rely on it for data privacy until we have a chance to batten down some hatches and
//! complete a third-party audit.
//!
//! See the [Caveats section](#caveats) for more details.
//! </div>
//!
//! For language bindings, see the following crates:
//!
//! - C: [ts_ffi](https://docs.rs/ts_ffi)
//! - Python: [ts_python](https://docs.rs/ts_python)
//! - Elixir: [ts_elixir](https://docs.rs/ts_elixir)
//!
//! For instructions on how to run tests, lints, etc., see [CONTRIBUTING.md]. For the high-level
//! architecture and repository layout, see [ARCHITECTURE.md].
//!
//! ## Code Sample
//!
//! A simple UDP client that periodically sends messages to a tailnet peer at `100.64.0.1:5678`:
//!
//! ```no_run
//! # use std::{
//! #     time::Duration,
//! #     net::Ipv4Addr,
//! #     error::Error,
//! # };
//! #
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn Error>> {
//! // Open a new connection to the tailnet
//! let dev = tailscale::Device::new(
//!     &tailscale::Config::default_with_key_file("tsrs_keys.json").await?,
//!     Some("YOUR_AUTH_KEY_HERE".to_owned()),
//! ).await?;
//!
//! // Bind a UDP socket on our tailnet IP, port 1234
//! let sock = dev.udp_bind((dev.ipv4_addr().await?, 1234).into()).await?;
//!
//! // Send a packet containing "hello, world!" to 100.64.0.1:5678 once per second
//! loop {
//!     sock.send_to((Ipv4Addr::new(100, 64, 0, 1), 5678).into(), b"hello, world!").await?;
//!     tokio::time::sleep(Duration::from_secs(1)).await;
//! }
//! # }
//! ```
//!
//! Additional examples of using the `tailscale` crate can be found in the [`examples/`] directory.
//!
//! ## Using `tailscale`
//!
//! Under the hood, we use Tokio for our async runtime. You must also use Tokio, any kind and most
//! configurations of Tokio runtimes should work, but there must be one available when you call any
//! async API functions. The easiest way to do this is to use `#[tokio::main]`, see the
//! [Tokio docs](https://docs.rs/tokio) for more information. In the future, we would like to limit
//! our reliance on Tokio so that there are alternatives for users of other async runtimes.
//!
//! ## Caveats
//!
//! This software is still a work-in-progress! We are providing it in the open at this stage out of
//! a belief in open-source and to see where the community runs with it, but please be aware of a
//! few important considerations:
//!
//! - This implementation contains unaudited cryptography and hasn't undergone a comprehensive
//!   security analysis. Conservatively, assume there could be a critical security hole meaning
//!   anything you send or receive could be in the clear on the public Internet.
//! - There are no compatibility guarantees at the moment. This is early-days software - we may
//!   break dependent code in order to get things right.
//! - We currently rely on DERP relays for all communication. Direct connections via NAT
//!   holepunching will be a seamless upgrade in the future, but for now, this puts a cap on data
//!   throughput.
//!
//! ## Feature Flags
//!
//! - `axum`: enables the [`axum`] module, which enables you to run an [`axum` HTTP server] on top
//!   of a [`netstack::TcpListener`].
//! - `hyper`: enables the [`hyper`] module, which enables running a [Hyper legacy client] using
//!   [`netstack::TcpStream`]s.
//!
//! ## Platform Support
//!
//! `tailscale` currently supports the following platforms:
//!
//! - Linux (x86_64 and ARM64)
//! - macOS (ARM64)
//!
//! ## Component crates
//!
//! The following crates are part of the tailscale-rs project and are dependencies of this one. For
//! many tasks, just this crate should be sufficient and these other crates are an implementation detail.
//! There are other crates too, see [ARCHITECTURE.md]
//! or the [GitHub repo](https://github.com/tailscale/tailscale-rs).
//!
//! - [ts_runtime](https://docs.rs/ts_runtime): for each API-level `Device`, the runtime uses an actor
//!   architecture to manage the lifecycle of the control client, data plane components, netstack, etc.
//!   A message bus passes updates and communications between these top-level actors.
//! - [ts_netcheck](https://docs.rs/ts_netcheck): checks network availability and reports latency to
//!   DERP servers in different regions.
//! - [ts_netstack_smoltcp](https://docs.rs/ts_netstack_smoltcp): a [smoltcp](https://docs.rs/smoltcp)-based
//!   network stack that processes Layer 3+ packets to/from the overlay network.
//! - [ts_control](https://docs.rs/ts_control): control plane client that handles registration,
//!   authorization/authentication, configuration, and streaming updates.
//! - [ts_dataplane](https://docs.rs/ts_dataplane): wires all the individual data plane functions together,
//!   flowing inbound and outbound packets through the components in the correct order.
//! - [ts_tunnel](https://docs.rs/ts_tunnel): a partial implementation of the WireGuard specification
//!   that protects all data plane traffic, and is interoperable with other WireGuard clients, including Tailscale clients.
//! - [ts_cli_util](https://docs.rs/ts_cli_util): helpers for writing command line tools and initializing
//!   logging, used in examples.
//! - [ts_disco_protocol](https://docs.rs/ts_disco_protocol): incomplete implementation of Tailscale's
//!   discovery protocol (disco).
//!
//! [ARCHITECTURE.md]: https://github.com/tailscale/tailscale-rs/blob/main/ARCHITECTURE.md
//! [CONTRIBUTING.md]: https://github.com/tailscale/tailscale-rs/blob/main/CONTRIBUTING.md
//! [`examples/`]: https://github.com/tailscale/tailscale-rs/blob/main/examples/README.md
//! [open an issue]: https://github.com/tailscale/tailscale-rs/issues
//! [`axum` HTTP server]: https://docs.rs/axum/latest/axum/
//! [Hyper legacy client]: https://docs.rs/hyper-util/latest/hyper_util/client/legacy/index.html

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[doc(inline)]
pub use config::Config;
#[doc(inline)]
pub use error::{Error, InternalErrorKind};
#[doc(inline)]
pub use ts_control::Node as NodeInfo;
use ts_netstack_smoltcp::{CreateSocket, netcore::Channel};
use ts_runtime::{Spawn, control_runner::AuthResponse};

#[cfg(feature = "axum")]
pub mod axum;
pub mod config;
mod error;
#[cfg(feature = "hyper")]
pub mod hyper;
#[cfg(feature = "ssh")]
pub mod ssh;

/// How a program connects to a tailnet and communicates with peers.
///
/// The `Device` connects to the control plane, registers itself with the tailnet, and communicates
/// with tailnet peers. Its tailnet identity is determined by the key state provided at
/// construction-time.
///
/// Cloning a `Device` creates another handle to one logical device rather than creating a new
/// runtime.
///
/// If all clones of a `Device` (including the original instance) are dropped then the underlying
/// tailscale runtime is shutdown. That means any sockets, streams, or listeners will stop working.
/// You must hold at least one `Device` instance for the lifetime of any sockets, etc. that you
/// want to keep alive.
///
/// [`Device::shutdown`] and [`Device::force_shutdown`] operate in the same way, the only difference
/// being whether other `Device`s will keep the runtime alive. That shutdown process is different to
/// the shutdown process on drop: the explicit shutdown methods first attempt a graceful shut down, then
/// if a timeout is specified, after the timeout expires, the runtime is shut down abruptly (no
/// timeout means trying graceful shutdown forever). Implicit shutdown on drop never tries to abruptly
/// shut down the runtime and does not wait for shutdown to succeed. Furthermore, there are some
/// subtle differences in the semantics of message handling. Both shutdown mechanisms allow the actor
/// to finish processing the current message and any messages received by the actor before shutdown.
/// However, the explicit shutdown allows for messages to continue to be sent to the actor (without
/// being processed) until shutdown is complete (i.e., all messages before shutdown are processed).
/// Abrupt shutdown will stop processing messages at the next `await` point, i.e., not even the
/// current message may be fully processed.
///
/// All forms of shutdown are memory-safe and should not cause internal errors. However, abrupt
/// shutdown could leave data in unexpected states. Explicit, graceful shutdown is most likely to
/// leave the system in good condition.
#[derive(Clone)]
pub struct Device {
    runtime: ts_runtime::ActorRef<ts_runtime::Runtime>,
    channel: Channel,
    shutting_down: Arc<AtomicBool>,
}

/// Whether this node is authorized to join the tailnet.
pub enum AuthState {
    /// The node has successfully registered with the control server.
    Authorized,

    /// The node has contacted the control server but was not authorized to register. The user
    /// should visit the contained URL in a browser to interactively authorize the machine.
    ///
    /// Authorization failure occurs when the control server doesn't recognize the node's keys
    /// and no valid auth token was provided. This can happen in a previously-working configuration
    /// if the node's authorization has expired, or if it was registered as ephemeral and has been
    /// offline long enough to be deleted.
    NotAuthorized(url::Url),
}

impl TryFrom<AuthResponse> for AuthState {
    type Error = Error;

    fn try_from(value: AuthResponse) -> Result<Self, Error> {
        match value {
            AuthResponse::InteractiveAuthRequired(url) => Ok(AuthState::NotAuthorized(url)),
            AuthResponse::Authorized => Ok(AuthState::Authorized),
            AuthResponse::KeyRejected => Err(Error::AuthKeyRejected),
        }
    }
}

impl Device {
    /// Create a device from the given [`Config`] and auth key.
    ///
    /// Internally, this will spawn multiple asynchronous actors onto a Tokio runtime.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # use tailscale::*;
    /// let dev = Device::new(
    ///     &Config::default_with_key_file("tsrs_keys.json").await?,
    ///     Some("MY_AUTH_KEY".to_string()),
    /// ).await?;
    /// # Ok(()) }
    /// ```
    pub async fn new(config: &Config, auth_key: Option<String>) -> Result<Self, Error> {
        tracing::warn!(
            "tailscale-rs is early software in active development, expect more bugs and missing features than usual."
        );

        let keys = (&config.key_state).into();
        let rt = ts_runtime::Runtime::spawn(ts_runtime::Config {
            control_config: config.into(),
            auth_key,
            keys,
        });

        rt.wait_for_startup_result()
            .await
            .map_err(ts_runtime::Error::from)?;

        let (channel,) = rt
            .ask(ts_runtime::GetChannel)
            .await
            .map_err(ts_runtime::Error::from)?;

        Ok(Self {
            runtime: rt,
            channel,
            shutting_down: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Report whether this node has been authorized to join the tailnet.
    ///
    /// If the node is not authorized, the returned [`AuthState::NotAuthorized`] contains a URL the
    /// user can visit in the browser to interactively authorize the node.
    ///
    /// The future waits until the control server has been successfully contacted before returning,
    /// i.e. it will remain pending in a network-down scenario.
    pub async fn is_authorized(&self) -> Result<AuthState, Error> {
        self.runtime()?
            .ask(ts_runtime::control_runner::AuthUrl)
            .await
            .map_err(ts_runtime::Error::from)?
            .try_into()
    }

    /// Get this [`Device`]'s IPv4 tailnet address.
    pub async fn ipv4_addr(&self) -> Result<Ipv4Addr, Error> {
        self.runtime()?
            .ask(ts_runtime::Ipv4)
            .await
            .map_err(ts_runtime::Error::from)?
            .ok_or(Error::Internal(InternalErrorKind::Actor))
    }

    /// Get this [`Device`]'s IPv6 tailnet address.
    pub async fn ipv6_addr(&self) -> Result<Ipv6Addr, Error> {
        self.runtime()?
            .ask(ts_runtime::Ipv6)
            .await
            .map_err(ts_runtime::Error::from)?
            .ok_or(Error::Internal(InternalErrorKind::Actor))
    }

    /// Bind a UDP socket to the specified [`SocketAddr`].
    pub async fn udp_bind(&self, socket_addr: SocketAddr) -> Result<netstack::UdpSocket, Error> {
        self.channel()?
            .udp_bind(socket_addr)
            .await
            .map_err(Into::into)
    }

    /// Bind a TCP listener to the specified [`SocketAddr`].
    pub async fn tcp_listen(
        &self,
        socket_addr: SocketAddr,
    ) -> Result<netstack::TcpListener, Error> {
        self.channel()?
            .tcp_listen(socket_addr)
            .await
            .map_err(Into::into)
    }

    /// Connect to a TCP socket at the remote address.
    pub async fn tcp_connect(&self, remote: SocketAddr) -> Result<netstack::TcpStream, Error> {
        let ip: IpAddr = match remote.is_ipv4() {
            true => self.ipv4_addr().await?.into(),
            false => self.ipv6_addr().await?.into(),
        };

        // TODO(npry): collision checking
        let ephemeral_port = rand::random_range(49152..=u16::MAX);

        self.channel()?
            .tcp_connect((ip, ephemeral_port).into(), remote)
            .await
            .map_err(Into::into)
    }

    /// Get our node info.
    pub async fn self_node(&self) -> Result<NodeInfo, Error> {
        self.runtime()?
            .ask(ts_runtime::SelfNode)
            .await
            .map_err(ts_runtime::Error::from)?
            .ok_or(Error::Internal(InternalErrorKind::Actor))
    }

    /// Look up a peer by name.
    pub async fn peer_by_name(&self, name: &str) -> Result<Option<NodeInfo>, Error> {
        self.runtime()?
            .ask(ts_runtime::peer_tracker::PeerByName {
                name: name.to_string(),
            })
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Look up a peer by ip.
    pub async fn peer_by_tailnet_ip(&self, ip: IpAddr) -> Result<Option<NodeInfo>, Error> {
        self.runtime()?
            .ask(ts_runtime::peer_tracker::PeerByTailnetIp { ip })
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Look up the peer(s) with the most-specific route matches for `ip`.
    pub async fn peers_with_route(&self, ip: IpAddr) -> Result<Vec<NodeInfo>, Error> {
        self.runtime()?
            .ask(ts_runtime::peer_tracker::PeerByAcceptedRoute { ip })
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Attempt to gracefully shut down this device's runtime.
    ///
    /// If this device is unique, the device will be shut down. If there are other references
    /// to this device, then the ref count is decremented but the device is not shut down, and the
    /// method returns [`ShutdownStatus::InUse`].
    ///
    /// Reports whether the device was fully shut down before the timeout. It is still shut
    /// down if it timed out, just more violently and with potential resource leaks.
    ///
    /// If `timeout` is `None`, then shutdown will never time-out (and this function will never return
    /// [`ShutdownStatus::TimedOut`]).
    pub async fn shutdown(self, timeout: Option<Duration>) -> ShutdownStatus {
        if Arc::into_inner(self.shutting_down).is_some() {
            stop_runtime(&self.runtime, timeout).await
        } else {
            ShutdownStatus::InUse
        }
    }

    /// Attempt to gracefully shut down this device's runtime, even if there are other live references
    /// to this device.
    ///
    /// Reports whether the device was fully shut down before the timeout. It is still shut
    /// down if it timed out, just more violently and with potential resource leaks.
    ///
    /// If `timeout` is `None`, then shutdown will never time-out (and this function will never return
    /// [`ShutdownStatus::TimedOut`]).
    ///
    /// Will never return [`ShutdownStatus::InUse`].
    pub async fn force_shutdown(&self, timeout: Option<Duration>) -> ShutdownStatus {
        self.shutting_down.store(true, Ordering::Relaxed);
        stop_runtime(&self.runtime, timeout).await
    }

    /// Get the runtime, or [`Error::DeviceShutdown`] if this device has been shut down.
    fn runtime(&self) -> Result<&ts_runtime::ActorRef<ts_runtime::Runtime>, Error> {
        self.check_shutdown()?;
        Ok(&self.runtime)
    }

    /// Get the netstack channel, or [`Error::DeviceShutdown`] if this device has been shut down.
    fn channel(&self) -> Result<&Channel, Error> {
        self.check_shutdown()?;
        Ok(&self.channel)
    }

    /// Prefer using [`Device::runtime`] and [`Device::channel`] to calling this directly.
    ///
    /// This is only to give the caller a better error; the device may still be shut down after the
    /// check.
    fn check_shutdown(&self) -> Result<(), Error> {
        if self.shutting_down.load(Ordering::Relaxed) {
            Err(Error::DeviceShutdown)
        } else {
            Ok(())
        }
    }
}

/// Shutdown a runtime.
async fn stop_runtime(
    runtime: &ts_runtime::ActorRef<ts_runtime::Runtime>,
    timeout: Option<Duration>,
) -> ShutdownStatus {
    match timeout {
        Some(timeout) => {
            if tokio::time::timeout(timeout, async {
                let _ = runtime.stop_gracefully().await;
                runtime.wait_for_shutdown().await;
            })
            .await
            .is_err()
            {
                runtime.kill();

                return ShutdownStatus::TimedOut;
            }

            ShutdownStatus::Success
        }
        None => {
            let _ = runtime.stop_gracefully().await;
            runtime.wait_for_shutdown().await;

            ShutdownStatus::Success
        }
    }
}

/// The effect of trying to shut down.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ShutdownStatus {
    /// The device was shut down successfully.
    Success,
    /// Shutdown timed out and was forced.
    TimedOut,
    /// The ref count of the device was decremented, but since there are other references, it was not shut down.
    InUse,
}

/// Command-channel-driven userspace network stack.
///
/// This is an opinionated wrapper around [smoltcp](https://docs.rs/smoltcp) that provides an
/// easier-to-integrate, more-portable API.
pub mod netstack {
    #[doc(inline)]
    pub use ts_netstack_smoltcp::netcore::Error;
    #[doc(inline)]
    pub use ts_netstack_smoltcp::netcore::InternalErrorKind;
    #[doc(inline)]
    pub use ts_netstack_smoltcp::netsock::{TcpListener, TcpStream, UdpSocket};
}

/// Tailscale cryptographic key types.
pub mod keys {
    #[doc(inline)]
    pub use ts_keys::{
        DiscoKeyPair, DiscoPrivateKey, DiscoPublicKey, Export, MachineKeyPair, MachinePrivateKey,
        MachinePublicKey, NetworkLockKeyPair, NetworkLockPrivateKey, NetworkLockPublicKey,
        NodeKeyPair, NodePrivateKey, NodePublicKey, NodeState, PersistState,
    };
}
