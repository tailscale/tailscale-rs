//! Control protocol between the `tsperf` client and server.
//!
//! Every message is a big-endian `u32` length followed by that many bytes of JSON. Each new TCP
//! connection to the server starts with a [`Hello`] saying whether it's the control connection or
//! a data stream.

use std::{collections::BTreeMap, io, net::IpAddr};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::cpu::CpuUsage;

/// Largest frame we accept; control messages are small.
const MAX_FRAME: u32 = 16 << 20;

/// First message on every connection to the server.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Hello {
    /// The control connection for a new test.
    Control,
    /// A TCP data stream belonging to the test identified by `cookie`.
    Data {
        cookie: u64,
        stream: u32,
        /// `true` if the server sends on this stream, `false` if the client does.
        reverse: bool,
    },
}

/// What kind of traffic a test sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// TCP streams, through the netstack (or the kernel with `--kernel`).
    Tcp,
    /// UDP datagrams, through the netstack (or the kernel with `--kernel`).
    Udp,
    /// IPv6/UDP packets injected straight into the dataplane, skipping the netstack.
    Raw,
}

impl Mode {
    /// Whether this mode sends datagrams (and so reports packets and loss).
    pub fn is_datagram(self) -> bool {
        matches!(self, Mode::Udp | Mode::Raw)
    }

    /// The iperf3-style protocol name.
    pub fn protocol_name(self) -> &'static str {
        match self {
            Mode::Tcp => "TCP",
            Mode::Udp => "UDP",
            Mode::Raw => "RAW",
        }
    }
}

/// Test parameters, sent by the client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Params {
    /// Identifies this test's data streams and datagrams.
    pub cookie: u64,
    pub mode: Mode,
    /// Streams in each active direction.
    pub streams: u32,
    pub duration_secs: f64,
    /// TCP write size, or UDP payload size.
    pub len: usize,
    /// Target rate per direction, in bits per second of payload. 0 means unlimited.
    pub rate_bps: u64,
    /// Client sends to server.
    pub forward: bool,
    /// Server sends to client.
    pub reverse: bool,
    /// Raw mode: packets per batch handed to the dataplane.
    pub batch: usize,
    /// Limit on packets queued inside the runtime but not yet sent to the network.
    pub max_inflight: u64,
    /// UDP mode: the client's receive ports for reverse streams, one per stream.
    pub client_udp_ports: Vec<u16>,
    /// Raw mode: the client's address that reverse packets are sent to.
    pub client_raw_addr: Option<IpAddr>,
}

/// Per-stream counters for one side of one stream.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct StreamStats {
    pub id: u32,
    /// Payload bytes.
    pub bytes: u64,
    /// Datagrams (UDP and raw modes only).
    pub packets: u64,
    /// Send errors.
    pub errors: u64,
    /// From the start of the test to the last byte sent or received.
    pub seconds: f64,
    /// Datagrams that arrived after the deadline plus [`crate::load::DRAIN`]. They aren't in
    /// `packets` or `bytes`, and count as lost.
    #[serde(default)]
    pub late_packets: u64,
}

/// End-of-test results, sent by the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Results {
    /// What the server received on forward streams.
    pub received: Vec<StreamStats>,
    /// What the server sent on reverse streams.
    pub sent: Vec<StreamStats>,
    /// Server metrics delta over the test (tailscale-rs mode only).
    pub metrics: Option<BTreeMap<String, u64>>,
    /// Server metrics delta from the start to the deadline plus [`crate::load::DRAIN`]. Unlike
    /// `metrics`, this excludes anything still queued at the end of the test.
    #[serde(default)]
    pub metrics_cutoff: Option<BTreeMap<String, u64>>,
    pub cpu: Option<CpuUsage>,
    /// The server's benchmark settings; see [`crate::settings`].
    #[serde(default)]
    pub settings: BTreeMap<String, String>,
    /// Set if the server's side of the test didn't finish cleanly; the rest is what it has.
    #[serde(default)]
    pub error: Option<String>,
    /// Periodic samples of the server's TCP sockets for the test streams (TCP mode over
    /// tailscale-rs only).
    #[serde(default)]
    pub tcp_samples: Option<Vec<crate::tcpinfo::TcpSample>>,
    /// Periodic samples of the server's queue depth gauges (tailscale-rs only).
    #[serde(default)]
    pub pipeline_samples: Option<Vec<crate::pipeline::PipelineSample>>,
}

/// Messages on the control connection, after the [`Hello`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Msg {
    Ping,
    Pong,
    Params(Params),
    Ready {
        /// UDP mode: the server's receive ports for forward streams, one per stream.
        server_udp_ports: Vec<u16>,
        /// Raw mode: the server's address that forward packets are sent to.
        server_raw_addr: Option<IpAddr>,
    },
    Start,
    /// Sent by the client once it has finished sending and receiving.
    Done {
        /// What the client sent on forward streams.
        sent: Vec<StreamStats>,
    },
    Results(Results),
    Error {
        message: String,
    },
}

/// Write one length-prefixed JSON frame.
pub async fn write_frame<W, T>(w: &mut W, msg: &T) -> io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
    T: Serialize,
{
    let body = serde_json::to_vec(msg)?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(
        &u32::try_from(body.len())
            .map_err(io::Error::other)?
            .to_be_bytes(),
    );
    frame.extend_from_slice(&body);
    w.write_all(&frame).await?;
    w.flush().await
}

/// Read one length-prefixed JSON frame.
pub async fn read_frame<R, T>(r: &mut R) -> io::Result<T>
where
    R: AsyncRead + Unpin + ?Sized,
    T: DeserializeOwned,
{
    let len = r.read_u32().await?;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("control frame too large ({len} bytes)"),
        ));
    }

    let mut body = vec![0; len as usize];
    r.read_exact(&mut body).await?;
    serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Read a control message, turning [`Msg::Error`] into an error.
pub async fn read_msg<R>(r: &mut R) -> io::Result<Msg>
where
    R: AsyncRead + Unpin + ?Sized,
{
    match read_frame(r).await? {
        Msg::Error { message } => Err(io::Error::other(format!("peer reported: {message}"))),
        msg => Ok(msg),
    }
}

/// Error for a control message that arrived out of order.
pub fn unexpected(msg: &Msg, wanted: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("expected {wanted}, got {msg:?}"),
    )
}
