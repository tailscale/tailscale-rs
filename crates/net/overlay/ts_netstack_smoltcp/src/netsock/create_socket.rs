use core::net::{IpAddr, SocketAddr};

use smoltcp::wire;

use crate::{
    netcore,
    netcore::{Command, HasChannel, raw, tcp, udp},
    netsock::{RawSocket, TcpListener, TcpStream, UdpSocket},
    try_response_as,
};

/// API for creating sockets over a [`HasChannel`].
pub trait CreateSocket {
    /// Create and bind a new [`UdpSocket`] to the given local endpoint.
    fn udp_bind_blocking(&self, endpoint: SocketAddr) -> Result<UdpSocket, netcore::Error>;
    /// Asynchronously create and bind a new [`UdpSocket`] to the given local endpoint.
    fn udp_bind(
        &self,
        endpoint: SocketAddr,
    ) -> impl Future<Output = Result<UdpSocket, netcore::Error>> + Send;

    /// Create a new [`TcpListener`] on the given endpoint.
    fn tcp_listen_blocking(
        &self,
        local_endpoint: SocketAddr,
    ) -> Result<TcpListener, netcore::Error>;
    /// Asynchronously create a new [`TcpListener`] on the given endpoint.
    fn tcp_listen(
        &self,
        local_endpoint: SocketAddr,
    ) -> impl Future<Output = Result<TcpListener, netcore::Error>> + Send;

    /// Create a new [`TcpStream`] from `local_ip` and connected to the given `remote`.
    ///
    /// With `local_port: None`, the netstack picks an ephemeral port that no other TCP socket on
    /// `local_ip` is using. With `Some`, that port is used, or the connect fails with
    /// [`BadRequestReason::AddrInUse`] if it's already in use.
    ///
    /// Waits for the handshake to complete before returning.
    ///
    /// [`BadRequestReason::AddrInUse`]: netcore::BadRequestReason::AddrInUse
    fn tcp_connect_blocking(
        &self,
        local_ip: IpAddr,
        local_port: Option<u16>,
        remote_endpoint: SocketAddr,
    ) -> Result<TcpStream, netcore::Error>;
    /// Asynchronously create a new [`TcpStream`]; see [`Self::tcp_connect_blocking`].
    fn tcp_connect(
        &self,
        local_ip: IpAddr,
        local_port: Option<u16>,
        remote_endpoint: SocketAddr,
    ) -> impl Future<Output = Result<TcpStream, netcore::Error>> + Send;

    /// Create a new [`RawSocket`] on the selected ip version and protocol.
    ///
    /// NB: this will intercept _all_ matching traffic, even if you have other sockets open.
    fn raw_open_blocking(
        &self,
        ipv4: bool,
        ip_protocol: wire::IpProtocol,
    ) -> Result<RawSocket, netcore::Error>;
    /// Asynchronously create a new [`RawSocket`] on the selected ip version and protocol.
    ///
    /// NB: this will intercept _all_ matching traffic, even if you have other sockets open.
    fn raw_open(
        &self,
        ipv4: bool,
        ip_protocol: wire::IpProtocol,
    ) -> impl Future<Output = Result<RawSocket, netcore::Error>> + Send;
}

impl<T> CreateSocket for T
where
    T: HasChannel + Sync,
{
    fn udp_bind_blocking(&self, endpoint: SocketAddr) -> Result<UdpSocket, netcore::Error> {
        let resp = self.request_blocking(None, udp::Command::Bind { endpoint })?;

        try_response_as!(resp, udp::Response::Bound { local, handle });

        Ok(UdpSocket {
            sender: self.command_channel(),
            local,
            handle,
        })
    }

    async fn udp_bind(&self, endpoint: SocketAddr) -> Result<UdpSocket, netcore::Error> {
        let resp = self.request(None, udp::Command::Bind { endpoint }).await?;

        try_response_as!(resp, udp::Response::Bound { local, handle });

        Ok(UdpSocket {
            sender: self.command_channel(),
            local,
            handle,
        })
    }

    fn tcp_listen_blocking(
        &self,
        local_endpoint: SocketAddr,
    ) -> Result<TcpListener, netcore::Error> {
        let resp = self.request_blocking(None, tcp::listen::Command::Listen { local_endpoint })?;

        try_response_as!(resp, tcp::listen::Response::Listening { handle });

        Ok(TcpListener {
            sender: self.command_channel(),
            handle,
            endpoint: local_endpoint,
        })
    }

    async fn tcp_listen(&self, local_endpoint: SocketAddr) -> Result<TcpListener, netcore::Error> {
        let resp = self
            .request(None, tcp::listen::Command::Listen { local_endpoint })
            .await?;

        try_response_as!(resp, tcp::listen::Response::Listening { handle });

        Ok(TcpListener {
            sender: self.command_channel(),
            handle,
            endpoint: local_endpoint,
        })
    }

    fn tcp_connect_blocking(
        &self,
        local_ip: IpAddr,
        local_port: Option<u16>,
        remote_endpoint: SocketAddr,
    ) -> Result<TcpStream, netcore::Error> {
        let resp = self.request_blocking(
            None,
            tcp::stream::Command::Connect {
                remote_endpoint,
                local_ip,
                local_port,
            },
        )?;

        try_response_as!(
            resp,
            tcp::stream::Response::Connected {
                handle,
                local_endpoint
            }
        );

        Ok(TcpStream::new(
            self.command_channel(),
            handle,
            remote_endpoint,
            local_endpoint,
        ))
    }

    async fn tcp_connect(
        &self,
        local_ip: IpAddr,
        local_port: Option<u16>,
        remote_endpoint: SocketAddr,
    ) -> Result<TcpStream, netcore::Error> {
        let resp = self
            .request(
                None,
                tcp::stream::Command::Connect {
                    remote_endpoint,
                    local_ip,
                    local_port,
                },
            )
            .await?;

        try_response_as!(
            resp,
            tcp::stream::Response::Connected {
                handle,
                local_endpoint
            }
        );

        Ok(TcpStream::new(
            self.command_channel(),
            handle,
            remote_endpoint,
            local_endpoint,
        ))
    }

    fn raw_open_blocking(
        &self,
        ipv4: bool,
        ip_protocol: wire::IpProtocol,
    ) -> Result<RawSocket, netcore::Error> {
        let ip_version = if ipv4 {
            wire::IpVersion::Ipv4
        } else {
            wire::IpVersion::Ipv6
        };

        let resp = self.request_blocking(
            None,
            Command::Raw(raw::Command::Open {
                ip_version,
                protocol: ip_protocol,
            }),
        )?;

        try_response_as!(resp, raw::Response::Opened { handle });

        Ok(RawSocket::new(
            self.command_channel(),
            handle,
            ip_protocol,
            ip_version,
        ))
    }

    async fn raw_open(
        &self,
        ipv4: bool,
        ip_protocol: wire::IpProtocol,
    ) -> Result<RawSocket, netcore::Error> {
        let ip_version = if ipv4 {
            wire::IpVersion::Ipv4
        } else {
            wire::IpVersion::Ipv6
        };

        let resp = self
            .request(
                None,
                Command::Raw(raw::Command::Open {
                    ip_version,
                    protocol: ip_protocol,
                }),
            )
            .await?;

        try_response_as!(resp, raw::Response::Opened { handle });

        Ok(RawSocket::new(
            self.command_channel(),
            handle,
            ip_protocol,
            ip_version,
        ))
    }
}
