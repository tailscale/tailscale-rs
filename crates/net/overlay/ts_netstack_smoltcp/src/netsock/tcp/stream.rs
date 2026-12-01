use core::{
    fmt::{Debug, Formatter},
    net::SocketAddr,
};

use bytes::Bytes;
use smoltcp::iface::SocketHandle;

use crate::{
    netcore,
    netcore::{DisplayExt, HasChannel, Response, tcp},
    try_response_as,
};

#[cfg(any(feature = "tokio", feature = "futures-io"))]
type PinBoxFut<T> = core::pin::Pin<alloc::boxed::Box<dyn Future<Output = T> + Send>>;

#[cfg(any(feature = "tokio", feature = "futures-io"))]
#[derive(Default)]
struct StreamFutures {
    read: Option<PinBoxFut<Result<Bytes, netcore::Error>>>,
    write: Option<PinBoxFut<Result<usize, netcore::Error>>>,
    shutdown: Option<PinBoxFut<Result<(), netcore::Error>>>,
}

/// A TCP stream.
pub struct TcpStream {
    sender: netcore::Channel,
    handle: SocketHandle,

    local: SocketAddr,
    remote: SocketAddr,

    /// Indicates if a `TcpStream` should gracefully close (`FIN`) or abort (`RST`) the connection
    /// on `drop()`.
    ///
    /// On drop, a `TcpStream` may be established/communicating with their peer, half-closed,
    /// already fully closed, or in the process of gracefully closing (`CLOSING`/`TIME_WAIT`/etc.)
    /// or aborting (sending a `RST`). By default, the netstack takes ownership of a dropped
    /// `TcpStream`'s underlying `SocketHandle` and gracefully closes the underlying connection, as
    /// if `close()/close_blocking()` had been called and completed before the `drop()` call. See
    /// [`Netstack::pending_tcp_closes`][1] and [`Netstack::drain_tcp_closes()`][2] for details.
    ///
    /// This works for every case except when [`TcpStream::abort()`] is canceled before the netstack
    /// processes the [`Command::Abort`][3]. To ensure the abort is honored (we send `RST` instead
    /// of `FIN`), `abort()` sets this flag to `true` when called, so the subsequent `drop()` of the
    /// stream knows to abort rather than close gracefully. See the related comment in
    /// [`TcpStream::abort()`] for details.
    ///
    /// [1]: netcore::Netstack::pending_tcp_closes
    /// [2]: netcore::Netstack::drain_tcp_closes
    /// [3]: tcp::stream::Command::Abort
    abort_on_drop: bool,

    /// Holds the futures of in-flight commands (if any) on this `TcpStream`, such as reads, writes,
    /// and shutdowns.
    ///
    /// Boxed so `TcpStream` can be used as/in an `Err`-variant, such as `Result<(), TcpStream>`.
    /// Without boxing, `TcpStream` exceeds 128 bytes in size, which takes up a lot of space on the
    /// stack and has knock-on performance impacts related to copying and embedding errors in
    /// higher-level error variants. For details, see the
    /// [clippy's `result_large_err` lint.](https://clippy.rust-lang.org/stable/index.html#result_large_err)
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    futures: alloc::boxed::Box<StreamFutures>,
}

impl TcpStream {
    pub(crate) fn new(
        sender: netcore::Channel,
        handle: SocketHandle,
        remote: SocketAddr,
        local: SocketAddr,
    ) -> Self {
        Self {
            sender,
            handle,
            remote,
            local,
            abort_on_drop: false,

            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            futures: alloc::boxed::Box::new(StreamFutures::default()),
        }
    }
}

// SAFETY: unsafe because of the contained futures which are not necessarily Sync. We know
// however that they're guaranteed to only be accessed or mutated via a &mut ref
// (in the Async{Read,Write} impls), implying no simultaneous cross-thread access is possible.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
unsafe impl Sync for TcpStream {}

impl Debug for TcpStream {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TcpStream")
            .field("handle", &self.handle.as_display_debug())
            .field("local_endpoint", &self.local)
            .field("remote_endpoint", &self.remote)
            .field("abort_on_drop", &self.abort_on_drop)
            .finish()
    }
}

impl TcpStream {
    /// Report the local endpoint to which this stream is connected.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Report the remote endpoint to which this stream is connected.
    pub const fn remote_addr(&self) -> SocketAddr {
        self.remote
    }

    /// Send bytes to the remote.
    ///
    /// Blocks until at least one byte can be queued. The return value is the number of
    /// bytes actually sent.
    pub fn send_blocking(&self, b: &[u8]) -> Result<usize, netcore::Error> {
        let resp = self.request_blocking(tcp::stream::Command::Send {
            buf: Bytes::copy_from_slice(b),
        })?;

        self._send(resp)
    }

    /// Send bytes to the remote.
    ///
    /// Blocks until at least one byte can be queued. The return value is the number of
    /// bytes actually sent.
    pub async fn send(&self, b: &[u8]) -> Result<usize, netcore::Error> {
        let resp = self
            .request(tcp::stream::Command::Send {
                buf: Bytes::copy_from_slice(b),
            })
            .await?;

        self._send(resp)
    }

    fn _send(&self, resp: Response) -> Result<usize, netcore::Error> {
        try_response_as!(resp, tcp::stream::Response::Sent { n });
        Ok(n)
    }

    /// Receive bytes from the remote.
    ///
    /// Returns the number of bytes actually received (blocks until there is at least one).
    pub fn recv_blocking(&self, b: &mut [u8]) -> Result<usize, netcore::Error> {
        let resp = self.request_blocking(tcp::stream::Command::Recv {
            max_len: Some(b.len()),
        })?;

        self._recv(resp, b)
    }

    /// Receive bytes from the remote into the supplied buffer.
    ///
    /// Returns the number of bytes actually received (blocks until there is at least one).
    pub async fn recv(&self, b: &mut [u8]) -> Result<usize, netcore::Error> {
        let resp = self
            .request(tcp::stream::Command::Recv {
                max_len: Some(b.len()),
            })
            .await?;

        self._recv(resp, b)
    }

    /// Receive bytes from the remote.
    ///
    /// Returns the number of bytes actually received (blocks until there is at least one).
    pub fn recv_bytes_blocking(&self) -> Result<Bytes, netcore::Error> {
        let resp = self.request_blocking(tcp::stream::Command::Recv { max_len: None })?;

        self._recv_bytes(resp)
    }

    /// Receive bytes from the remote.
    pub async fn recv_bytes(&self) -> Result<Bytes, netcore::Error> {
        let resp = self
            .request(tcp::stream::Command::Recv { max_len: None })
            .await?;

        self._recv_bytes(resp)
    }

    fn _recv(&self, resp: Response, b: &mut [u8]) -> Result<usize, netcore::Error> {
        let buf = self._recv_bytes(resp)?;

        let n = buf.len().min(b.len());
        b[..n].copy_from_slice(&buf[..n]);

        Ok(n)
    }

    fn _recv_bytes(&self, resp: Response) -> Result<Bytes, netcore::Error> {
        if matches!(resp, Response::TcpStream(tcp::stream::Response::Finished)) {
            return Ok(Bytes::new());
        }

        try_response_as!(resp, tcp::stream::Response::Recv { buf });
        Ok(buf)
    }

    /// Closes the write-half of the stream. Bytes can still be received from the remote, but cannot
    /// be sent to the remote.
    ///
    /// This is also known as a "half-closed" connection. After calling this method, subsequent
    /// calls to [`TcpStream::send`] and [`TcpStream::send_blocking`] will always fail with an
    /// error.
    pub fn shutdown_blocking(&self) -> Result<(), netcore::Error> {
        self.request_blocking(tcp::stream::Command::Shutdown)?
            .to_ok()
    }

    /// Closes the write-half of the stream. Bytes can still be received from the remote, but cannot
    /// be sent to the remote.
    ///
    /// This is also known as a "half-closed" connection. After calling this method, subsequent
    /// calls to [`TcpStream::send`] and [`TcpStream::send_blocking`] will always fail with an
    /// error.
    pub async fn shutdown(&self) -> Result<(), netcore::Error> {
        self.request(tcp::stream::Command::Shutdown).await?.to_ok()
    }

    /// Gracefully closes the stream. Any queued bytes are sent to the remote, followed by sending a
    /// `FIN` and stepping through the closing states.
    ///
    /// You don't have to call this method to gracefully close the stream; simply dropping this
    /// `TcpStream` will also gracefully close streams that are still established. This method
    /// exists to explicitly state the intent to close the stream.
    pub fn close_blocking(self) -> Result<(), netcore::Error> {
        self.request_blocking(tcp::stream::Command::Shutdown)?
            .to_ok()
    }

    /// Gracefully closes the stream. Any queued bytes are sent to the remote, followed by sending a
    /// `FIN` and stepping through the closing states.
    ///
    /// You don't have to call this method to gracefully close the stream; simply dropping this
    /// `TcpStream` will also gracefully close streams that are still established. This method
    /// exists to explicitly state the intent to close the stream.
    pub async fn close(self) -> Result<(), netcore::Error> {
        self.request(tcp::stream::Command::Shutdown).await?.to_ok()
    }

    /// Aborts the stream. Sends a `RST` and discards any data queued in either direction.
    pub fn abort_blocking(mut self) -> Result<(), netcore::Error> {
        self.abort_on_drop = true;
        self.request_blocking(tcp::stream::Command::Abort)?.to_ok()
    }

    /// Aborts the stream. Sends a `RST` and discards any data queued in either direction.
    pub fn abort(mut self) -> impl Future<Output = Result<(), netcore::Error>> {
        // Implementing this as a sync method that returns an async block ensures abort_on_drop is
        // always set before this method returns. If abort() were implemented as an async method,
        // abort_on_drop is set on the first poll of the future, which never happens if the future
        // that owns the TcpStream is dropped before the executor polls it. In that case,
        // TcpStream's drop implementation would see abort_on_drop as false and initiate a graceful
        // close, despite abort() having been called before the owning future was dropped.
        self.abort_on_drop = true;
        async move { self.request(tcp::stream::Command::Abort).await?.to_ok() }
    }

    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    fn poll_read(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context,
        buf: &mut [u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        use netcore::HasChannel;

        let handle = self.handle;
        let cap = buf.len();

        loop {
            match self.futures.read.as_mut() {
                None => {
                    let sender = self.sender.clone();

                    let _ret = self.futures.read.insert(alloc::boxed::Box::pin(async move {
                        let resp = sender
                            .request(
                                Some(handle),
                                tcp::stream::Command::Recv { max_len: Some(cap) },
                            )
                            .await?;

                        match resp.try_into()? {
                            tcp::stream::Response::Recv { buf } => Ok(buf),
                            tcp::stream::Response::Finished => Ok(Bytes::new()),
                            _ => Err(netcore::Error::wrong_type()),
                        }
                    }));
                }

                Some(x) => {
                    let poll_result = x.as_mut().poll(cx);
                    let ret = core::task::ready!(poll_result);

                    self.futures.read.take();

                    let ret = ret?;
                    buf[..ret.len()].copy_from_slice(&ret);

                    break core::task::Poll::Ready(Ok(ret.len()));
                }
            }
        }
    }

    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    fn poll_write(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &[u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        use netcore::HasChannel;

        let handle = self.handle;

        loop {
            match &mut self.futures.write {
                None => {
                    let b = Bytes::copy_from_slice(buf);
                    let sender = self.sender.clone();

                    let _ret = self
                        .futures
                        .write
                        .insert(alloc::boxed::Box::pin(async move {
                            let resp = sender
                                .request(Some(handle), tcp::stream::Command::Send { buf: b })
                                .await?;

                            try_response_as!(resp, tcp::stream::Response::Sent { n });
                            Ok(n)
                        }));
                }

                Some(x) => {
                    let poll_result = x.as_mut().poll(cx);
                    let ret = core::task::ready!(poll_result);

                    self.futures.write.take();

                    let ret = ret?;

                    break core::task::Poll::Ready(Ok(ret));
                }
            }
        }
    }

    /// Half-closes the stream (the `AsyncWrite` notion of shutdown): sends `FIN` after any
    /// queued data. Reads stay open.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    fn poll_shutdown(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        use netcore::HasChannel;

        let handle = self.handle;

        loop {
            match &mut self.futures.shutdown {
                None => {
                    let sender = self.sender.clone();

                    let _ret = self
                        .futures
                        .shutdown
                        .insert(alloc::boxed::Box::pin(async move {
                            sender
                                .request(Some(handle), tcp::stream::Command::Shutdown)
                                .await?
                                .to_ok()
                        }));
                }

                Some(x) => {
                    let poll_result = x.as_mut().poll(cx);
                    let ret = core::task::ready!(poll_result);

                    self.futures.shutdown.take();

                    ret?;

                    break core::task::Poll::Ready(Ok(()));
                }
            }
        }
    }

    socket_requestor_impl!();
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        if let Err(e) = self.sender.request_nonblocking(
            Some(self.handle),
            tcp::stream::Command::Drop {
                abort: self.abort_on_drop,
            },
        ) {
            tracing::warn!(err = %e, "possible socket leak");
        }
    }
}

#[cfg(feature = "std")]
impl std::io::Read for TcpStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.recv_blocking(buf).map_err(netcore::Error::into)
    }
}

#[cfg(feature = "std")]
impl std::io::Write for TcpStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.send_blocking(buf).map_err(netcore::Error::into)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }

    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        let mut buf = Bytes::copy_from_slice(buf);

        while !buf.is_empty() {
            let resp = self.request_blocking(tcp::stream::Command::Send { buf: buf.clone() })?;
            try_response_as!(resp, tcp::stream::Response::Sent { n });

            let _consumed = buf.split_to(n);
        }

        Ok(())
    }
}

#[cfg(feature = "tokio")]
impl tokio::io::AsyncRead for TcpStream {
    fn poll_read(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> core::task::Poll<tokio::io::Result<()>> {
        let n = core::task::ready!(self.poll_read(cx, buf.initialize_unfilled()))?;
        buf.advance(n);

        core::task::Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "tokio")]
impl tokio::io::AsyncWrite for TcpStream {
    fn poll_write(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &[u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        self.poll_write(cx, buf)
    }

    fn poll_flush(
        self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        core::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        self.poll_shutdown(cx)
    }
}

#[cfg(feature = "futures-io")]
impl futures_io::AsyncRead for TcpStream {
    fn poll_read(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &mut [u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        self.poll_read(cx, buf)
    }
}

#[cfg(feature = "futures-io")]
impl futures_io::AsyncWrite for TcpStream {
    fn poll_write(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &[u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        self.poll_write(cx, buf)
    }

    fn poll_flush(
        self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        core::task::Poll::Ready(Ok(()))
    }

    fn poll_close(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        // NOTE (dylan): tokio's AsyncWrite has a poll_shutdown(), futures_io's AsyncWrite has a
        //      poll_close(). I'm interpreting both as a half-close of the stream (as in, closed for
        //      writes but still able to read), considering these trait methods are only present on
        //      AsyncWrite, and tokio-util::compat forwards futures_io::AsyncWrite::poll_close()
        //      directly to tokio::io::AsyncWrite::poll_shutdown().
        //      See: https://github.com/tokio-rs/tokio/blob/d64421a1fcd56d17b6a6347935246fbd22052b74/tokio-util/src/compat.rs#L344
        self.poll_shutdown(cx)
    }
}
