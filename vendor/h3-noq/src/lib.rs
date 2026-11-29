//! QUIC Transport implementation with noq
//!
//! This module implements the `h3::quic` traits over
//! [noq](https://github.com/n0-computer/noq), a multipath-capable fork of
//! quinn. It is a direct port of the upstream `h3-quinn` 0.0.10 crate, with
//! three noq-specific adjustments where noq's stream API diverges from
//! quinn's (documented inline):
//!   - noq's ordered `RecvStream::read_chunk(max_len)` returns `Bytes`
//!     directly (no `ordered: bool` argument, no `Chunk` wrapper).
//!   - noq's `ReadError` has no `IllegalOrderedRead` variant.
//! Everything else is a mechanical `quinn::` -> `noq::` type swap; the two
//! crates share identical names/shapes for `Connection`, `SendStream`,
//! `RecvStream`, `OpenBi`/`OpenUni`/`AcceptBi`/`AcceptUni`, `VarInt`,
//! `ConnectionError`, and `WriteError`.
#![deny(missing_docs)]

use std::{
    convert::TryInto,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{self, Poll},
};

use bytes::{Buf, Bytes};

use futures::{
    ready,
    stream::{self},
    Stream, StreamExt,
};

use noq::ReadError;
pub use noq::{self, AcceptBi, AcceptUni, Endpoint, OpenBi, OpenUni, VarInt};

use h3::{
    error::Code,
    quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf},
};
use tokio_util::sync::ReusableBoxFuture;

#[cfg(feature = "tracing")]
use tracing::instrument;

/// BoxStream with Sync trait
type BoxStreamSync<'a, T> = Pin<Box<dyn Stream<Item = T> + Sync + Send + 'a>>;

/// A QUIC connection backed by noq
///
/// Implements a [`quic::Connection`] backed by a [`noq::Connection`].
pub struct Connection {
    conn: noq::Connection,
    incoming_bi: BoxStreamSync<'static, <AcceptBi<'static> as Future>::Output>,
    opening_bi: Option<BoxStreamSync<'static, <OpenBi<'static> as Future>::Output>>,
    incoming_uni: BoxStreamSync<'static, <AcceptUni<'static> as Future>::Output>,
    opening_uni: Option<BoxStreamSync<'static, <OpenUni<'static> as Future>::Output>>,
}

impl Connection {
    /// Create a [`Connection`] from a [`noq::Connection`]
    pub fn new(conn: noq::Connection) -> Self {
        Self {
            conn: conn.clone(),
            incoming_bi: Box::pin(stream::unfold(conn.clone(), |conn| async {
                Some((conn.accept_bi().await, conn))
            })),
            opening_bi: None,
            incoming_uni: Box::pin(stream::unfold(conn.clone(), |conn| async {
                Some((conn.accept_uni().await, conn))
            })),
            opening_uni: None,
        }
    }
}

impl<B> quic::Connection<B> for Connection
where
    B: Buf,
{
    type RecvStream = RecvStream;
    type OpenStreams = OpenStreams;

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn poll_accept_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let (send, recv) = ready!(self.incoming_bi.poll_next_unpin(cx))
            .expect("self.incoming_bi BoxStream never returns None")
            .map_err(convert_connection_error)?;
        Poll::Ready(Ok(Self::BidiStream {
            send: Self::SendStream::new(send),
            recv: Self::RecvStream::new(recv),
        }))
    }

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn poll_accept_recv(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let recv = ready!(self.incoming_uni.poll_next_unpin(cx))
            .expect("self.incoming_uni BoxStream never returns None")
            .map_err(convert_connection_error)?;
        Poll::Ready(Ok(Self::RecvStream::new(recv)))
    }

    fn opener(&self) -> Self::OpenStreams {
        OpenStreams {
            conn: self.conn.clone(),
            opening_bi: None,
            opening_uni: None,
        }
    }
}

fn convert_connection_error(e: noq::ConnectionError) -> h3::quic::ConnectionErrorIncoming {
    match e {
        noq::ConnectionError::ApplicationClosed(application_close) => {
            ConnectionErrorIncoming::ApplicationClose {
                error_code: application_close.error_code.into(),
            }
        }
        noq::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,

        error @ noq::ConnectionError::VersionMismatch
        | error @ noq::ConnectionError::Reset
        | error @ noq::ConnectionError::LocallyClosed
        | error @ noq::ConnectionError::CidsExhausted
        | error @ noq::ConnectionError::TransportError(_)
        | error @ noq::ConnectionError::ConnectionClosed(_) => {
            ConnectionErrorIncoming::Undefined(Arc::new(error))
        }
    }
}

impl<B> quic::OpenStreams<B> for Connection
where
    B: Buf,
{
    type SendStream = SendStream<B>;
    type BidiStream = BidiStream<B>;

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn poll_open_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let bi = self.opening_bi.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async {
                Some((conn.open_bi().await, conn))
            }))
        });
        let (send, recv) = ready!(bi.poll_next_unpin(cx))
            .expect("BoxStream does not return None")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(Self::BidiStream {
            send: Self::SendStream::new(send),
            recv: RecvStream::new(recv),
        }))
    }

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn poll_open_send(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let uni = self.opening_uni.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async {
                Some((conn.open_uni().await, conn))
            }))
        });

        let send = ready!(uni.poll_next_unpin(cx))
            .expect("BoxStream does not return None")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(Self::SendStream::new(send)))
    }

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(
            VarInt::from_u64(code.value()).expect("error code VarInt"),
            reason,
        );
    }
}

/// Stream opener backed by a noq connection
///
/// Implements [`quic::OpenStreams`] using [`noq::Connection`],
/// [`noq::OpenBi`], [`noq::OpenUni`].
pub struct OpenStreams {
    conn: noq::Connection,
    opening_bi: Option<BoxStreamSync<'static, <OpenBi<'static> as Future>::Output>>,
    opening_uni: Option<BoxStreamSync<'static, <OpenUni<'static> as Future>::Output>>,
}

impl<B> quic::OpenStreams<B> for OpenStreams
where
    B: Buf,
{
    type SendStream = SendStream<B>;
    type BidiStream = BidiStream<B>;

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn poll_open_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let bi = self.opening_bi.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async {
                Some((conn.open_bi().await, conn))
            }))
        });

        let (send, recv) = ready!(bi.poll_next_unpin(cx))
            .expect("BoxStream does not return None")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(Self::BidiStream {
            send: Self::SendStream::new(send),
            recv: RecvStream::new(recv),
        }))
    }

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn poll_open_send(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let uni = self.opening_uni.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async {
                Some((conn.open_uni().await, conn))
            }))
        });

        let send = ready!(uni.poll_next_unpin(cx))
            .expect("BoxStream does not return None")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(Self::SendStream::new(send)))
    }

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(
            VarInt::from_u64(code.value()).expect("error code VarInt"),
            reason,
        );
    }
}

impl Clone for OpenStreams {
    fn clone(&self) -> Self {
        Self {
            conn: self.conn.clone(),
            opening_bi: None,
            opening_uni: None,
        }
    }
}

/// noq-backed bidirectional stream
///
/// Implements [`quic::BidiStream`] which allows the stream to be split
/// into two structs each implementing one direction.
pub struct BidiStream<B>
where
    B: Buf,
{
    send: SendStream<B>,
    recv: RecvStream,
}

impl<B> quic::BidiStream<B> for BidiStream<B>
where
    B: Buf,
{
    type SendStream = SendStream<B>;
    type RecvStream = RecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

impl<B: Buf> quic::RecvStream for BidiStream<B> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code)
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }

    fn is_0rtt(&self) -> bool {
        self.recv.is_0rtt()
    }
}

impl<B> quic::SendStream<B> for BidiStream<B>
where
    B: Buf,
{
    fn poll_ready(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn poll_finish(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code)
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }

    fn set_urgency(&mut self, urgency: u8, incremental: bool) {
        self.send.set_urgency(urgency, incremental);
    }
}
impl<B> quic::SendStreamUnframed<B> for BidiStream<B>
where
    B: Buf,
{
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut task::Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        self.send.poll_send(cx, buf)
    }
}

/// noq-backed receive stream
///
/// Implements a [`quic::RecvStream`] backed by a [`noq::RecvStream`].
pub struct RecvStream {
    stream: Option<noq::RecvStream>,
    read_chunk_fut: ReadChunkFuture,
    /// A STOP_SENDING asked for while a read held the stream, sent when the
    /// read gives it back
    stop: Option<VarInt>,
    /// Read from the stream when it is wrapped: `stream` is moved into the
    /// read future while a read is pending, and the answer never changes.
    is_0rtt: bool,
}

impl RecvStream {
    /// The noq stream, unless a read of it is still pending (nothing has been
    /// read past what the caller was given).
    pub fn into_inner(self) -> Option<noq::RecvStream> {
        self.stream
    }

    /// The noq stream, or the read still pending on it, which gives the
    /// stream back with what it read once it completes.
    ///
    /// A read is pending when the caller has read past what arrived: h3
    /// parsing a WebTransport stream's header asks for more and gets nothing
    /// yet, where the peer sent the header and its first data apart. Taking
    /// the stream with [`Self::into_inner`] then gave `None`, and the caller
    /// dropped a stream whose data was on its way (2026-11-24: a browser's
    /// MoQ SETUP, written right after the stream was opened, never reached
    /// the relay).
    pub fn into_inner_or_pending(self) -> Result<noq::RecvStream, PendingRead> {
        match self.stream {
            Some(stream) => Ok(stream),
            None => Err(PendingRead(self.read_chunk_fut, self.stop)),
        }
    }
}

/// A read still pending on a stream ([`RecvStream::into_inner_or_pending`]):
/// the stream and what the read gave, once it completes.
pub struct PendingRead(ReadChunkFuture, Option<VarInt>);

impl Future for PendingRead {
    type Output = (noq::RecvStream, Result<Option<Bytes>, noq::ReadError>);

    fn poll(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Self::Output> {
        let (mut stream, read) = ready!(self.0.poll(cx));
        if let Some(code) = self.1.take() {
            stream.stop(code).ok();
        }
        Poll::Ready((stream, read))
    }
}

// noq's ordered `RecvStream::read_chunk(max_len)` returns `Bytes` directly
// (unlike quinn's `read_chunk(max_len, ordered) -> Chunk`), so the future's
// output carries `Option<Bytes>` rather than `Option<Chunk>`.
type ReadChunkFuture =
    ReusableBoxFuture<'static, (noq::RecvStream, Result<Option<Bytes>, noq::ReadError>)>;

/// A noq stream read as h3 reads one (`poll_data`), for a caller that holds
/// the stream itself.
impl From<noq::RecvStream> for RecvStream {
    fn from(stream: noq::RecvStream) -> Self {
        Self::new(stream)
    }
}

impl RecvStream {
    fn new(stream: noq::RecvStream) -> Self {
        Self {
            is_0rtt: stream.is_0rtt(),
            stream: Some(stream),
            // Should only allocate once the first time it's used
            read_chunk_fut: ReusableBoxFuture::new(async { unreachable!() }),
            stop: None,
        }
    }
}

impl quic::RecvStream for RecvStream {
    type Buf = Bytes;

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn poll_data(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        if let Some(mut stream) = self.stream.take() {
            self.read_chunk_fut.set(async move {
                // noq: ordered read; returns Option<Bytes> directly.
                let chunk = stream.read_chunk(usize::MAX).await;
                (stream, chunk)
            })
        };

        let (mut stream, chunk) = ready!(self.read_chunk_fut.poll(cx));
        if let Some(code) = self.stop.take() {
            stream.stop(code).ok();
        }
        self.stream = Some(stream);
        Poll::Ready(Ok(chunk.map_err(convert_read_error_to_stream_error)?))
    }

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn stop_sending(&mut self, error_code: u64) {
        let code = VarInt::from_u64(error_code).expect("invalid error_code");
        // A pending read holds the stream: the stop waits for it, where
        // unwrapping the absent stream panicked the caller's task
        match self.stream.as_mut() {
            Some(stream) => {
                stream.stop(code).ok();
            }
            None => self.stop = Some(code),
        }
    }

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn recv_id(&self) -> StreamId {
        let num: u64 = self.stream.as_ref().unwrap().id().into();

        num.try_into().expect("invalid stream id")
    }

    fn is_0rtt(&self) -> bool {
        self.is_0rtt
    }
}

fn convert_read_error_to_stream_error(error: ReadError) -> StreamErrorIncoming {
    match error {
        ReadError::Reset(var_int) => StreamErrorIncoming::StreamTerminated {
            error_code: var_int.into_inner(),
        },
        ReadError::ConnectionLost(connection_error) => {
            StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(connection_error),
            }
        }
        error @ ReadError::ClosedStream => StreamErrorIncoming::Unknown(Box::new(error)),
        // noq has no `IllegalOrderedRead` variant (we only ever do ordered
        // reads here anyway).
        error @ ReadError::ZeroRttRejected => StreamErrorIncoming::Unknown(Box::new(error)),
    }
}

fn convert_write_error_to_stream_error(error: noq::WriteError) -> StreamErrorIncoming {
    match error {
        noq::WriteError::Stopped(var_int) => StreamErrorIncoming::StreamTerminated {
            error_code: var_int.into_inner(),
        },
        noq::WriteError::ConnectionLost(connection_error) => {
            StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(connection_error),
            }
        }
        error @ noq::WriteError::ClosedStream | error @ noq::WriteError::ZeroRttRejected => {
            StreamErrorIncoming::Unknown(Box::new(error))
        }
    }
}

/// noq-backed send stream
///
/// Implements a [`quic::SendStream`] backed by a [`noq::SendStream`].
pub struct SendStream<B: Buf> {
    stream: noq::SendStream,
    writing: Option<WriteBuf<B>>,
}

impl<B: Buf> SendStream<B> {
    /// The noq stream, unless data handed to it is still being written.
    pub fn into_inner(self) -> Option<noq::SendStream> {
        self.writing.is_none().then_some(self.stream)
    }
}

impl<B> SendStream<B>
where
    B: Buf,
{
    fn new(stream: noq::SendStream) -> SendStream<B> {
        Self {
            stream,
            writing: None,
        }
    }
}

impl<B> quic::SendStream<B> for SendStream<B>
where
    B: Buf,
{
    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn poll_ready(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(ref mut data) = self.writing {
            while data.has_remaining() {
                let stream = Pin::new(&mut self.stream);
                let written = ready!(stream.poll_write(cx, data.chunk()))
                    .map_err(convert_write_error_to_stream_error)?;
                data.advance(written);
            }
        }
        // all data is written
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn poll_finish(
        &mut self,
        _cx: &mut task::Context<'_>,
    ) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(
            self.stream
                .finish()
                .map_err(|e| StreamErrorIncoming::Unknown(Box::new(e))),
        )
    }

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn reset(&mut self, reset_code: u64) {
        let _ = self
            .stream
            .reset(VarInt::from_u64(reset_code).unwrap_or(VarInt::MAX));
    }

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            // This can only happen if the traits are misused by h3 itself
            // If this happens log an error and close the connection with H3_INTERNAL_ERROR

            #[cfg(feature = "tracing")]
            tracing::error!("send_data called while send stream is not ready");
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "internal error in the http stack".to_string(),
                ),
            });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn send_id(&self) -> StreamId {
        let num: u64 = self.stream.id().into();
        num.try_into().expect("invalid stream id")
    }

    fn set_urgency(&mut self, urgency: u8, incremental: bool) {
        let index: u64 = u64::from(self.stream.id()) >> 2;
        let _ = self
            .stream
            .set_priority(stream_priority(urgency, incremental, index));
    }
}

/// The noq send priority (higher is sent first) for an RFC 9218 signal.
///
/// Urgency orders everything: a more urgent stream's data always goes before
/// a less urgent one's. Within one urgency, non-incremental streams go first
/// and one at a time, in the order they were opened (their data is useful
/// only whole, RFC 9218 section 10); incremental streams then share what is
/// left, noq serving equal priorities in turn.
fn stream_priority(urgency: u8, incremental: bool, index: u64) -> i32 {
    const SPAN: i32 = 1 << 24;
    let level = 7 - i32::from(urgency.min(7));
    let within = if incremental {
        0
    } else {
        // Earlier streams higher; the window wraps after 2^24 streams
        SPAN + (SPAN - 1 - i32::try_from(index % (1 << 24)).unwrap_or(SPAN - 1))
    };
    level * (2 * SPAN) + within
}

#[cfg(test)]
mod priority_tests {
    use super::stream_priority;

    #[test]
    fn urgency_then_whole_responses_in_order_then_shared() {
        // More urgent first, whatever else
        assert!(stream_priority(0, true, 9) > stream_priority(1, false, 0));
        // Within an urgency: non-incremental before incremental
        assert!(stream_priority(3, false, 1000) > stream_priority(3, true, 0));
        // Non-incremental in the order opened
        assert!(stream_priority(3, false, 4) > stream_priority(3, false, 5));
        // Incremental streams of one urgency are equal: served in turn
        assert_eq!(stream_priority(3, true, 4), stream_priority(3, true, 5));
        // Out-of-range urgency is the least urgent, and every value fits
        assert_eq!(stream_priority(9, true, 0), stream_priority(7, true, 0));
        assert!(stream_priority(0, false, 0) > 0);
    }
}

impl<B> quic::SendStreamUnframed<B> for SendStream<B>
where
    B: Buf,
{
    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut task::Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        if self.writing.is_some() {
            // This signifies a bug in implementation
            panic!("poll_send called while send stream is not ready")
        }

        let s = Pin::new(&mut self.stream);

        let res = ready!(s.poll_write(cx, buf.chunk()));
        match res {
            Ok(written) => {
                buf.advance(written);
                Poll::Ready(Ok(written))
            }
            Err(err) => Poll::Ready(Err(convert_write_error_to_stream_error(err))),
        }
    }
}
