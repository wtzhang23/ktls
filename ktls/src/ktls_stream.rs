use std::io::{self, IoSliceMut};
use std::os::unix::prelude::AsRawFd;
use std::pin::Pin;
use std::task;

use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags, SockaddrIn, TlsGetRecordType};
use num_enum::FromPrimitive;
use rustls::kernel::KernelConnection;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::ffi::{send_close_notify, send_key_update, setup_tls_info, Direction};
use crate::{AsyncReadReady, AsyncWriteReady, CryptoInfo};

pin_project_lite::pin_project! {
    /// High-level interface for data and control messages received from the kernel.
    pub struct KtlsInterface<IO>
    where
        IO: AsRawFd
    {
        #[pin]
        inner: IO,
        write_closed: bool,
        read_closed: bool,
        drained: Option<(usize, Vec<u8>)>,
        control_data: Vec<u8>,
    }
}

impl<IO> KtlsInterface<IO>
where
    IO: AsRawFd,
{
    pub fn new(inner: IO, drained: Option<Vec<u8>>) -> Self {
        Self {
            inner,
            write_closed: false,
            read_closed: false,
            drained: drained.map(|drained| (0, drained)),
            control_data: Vec::new(),
        }
    }

    /// Return the drained data + the original I/O
    pub fn into_raw(self) -> (Option<Vec<u8>>, IO) {
        (self.drained.map(|(_, drained)| drained), self.inner)
    }

    /// Returns a reference to the original I/O
    pub fn get_ref(&self) -> &IO {
        &self.inner
    }

    /// Returns a mut reference to the original I/O
    pub fn get_mut(&mut self) -> &mut IO {
        &mut self.inner
    }

    /// Sends a close_notify to the peer
    pub fn notify_closed(self: Pin<&mut Self>) -> io::Result<()> {
        let this = self.project();
        *this.read_closed = true;
        *this.write_closed = true;
        send_close_notify(this.inner.as_raw_fd())
    }

    /// Polls for the next read or returns a TLS control message
    pub fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> task::Poll<io::Result<Option<KtlsControlRecord>>>
    where
        IO: AsyncRead,
    {
        tracing::trace!(buf.remaining = %buf.remaining(), "KtlsStream::poll_read");

        if self.read_closed {
            return task::Poll::Ready(Ok(None));
        }

        if buf.remaining() == 0 {
            return task::Poll::Ready(Ok(None));
        }

        let mut this = self.project();

        if let Some((drain_index, drained)) = this.drained.as_mut() {
            let drained = &drained[*drain_index..];
            let len = std::cmp::min(buf.remaining(), drained.len());

            tracing::trace!(%len, "KtlsStream::poll_read, can take from drain");
            buf.put_slice(&drained[..len]);

            *drain_index += len;
            if *drain_index >= drained.len() {
                tracing::trace!("KtlsStream::poll_read, done draining");
                *this.drained = None;
            }
            cx.waker().wake_by_ref();

            tracing::trace!("KtlsStream::poll_read, returning after drain");
            return task::Poll::Ready(Ok(None));
        }

        let filled_before = buf.filled().len();
        let read_res = this.inner.as_mut().poll_read(cx, buf);
        if let task::Poll::Ready(Err(e)) = &read_res {
            // A plain read returns EIO when kTLS has a control record queued.
            if e.raw_os_error() == Some(libc::EIO) {
                return task::Poll::Ready(
                    read_control_record(this.inner.as_raw_fd(), this.control_data).map(Some),
                );
            }
        }

        if let task::Poll::Ready(Ok(())) = &read_res {
            if buf.filled().len() == filled_before {
                // A transport EOF before the peer's close_notify means the stream was
                // truncated--possibly by an attacker, since a TCP FIN is not
                // authenticated. Report it as an error.
                return task::Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed connection without sending TLS close_notify",
                )));
            }
        }

        read_res.map(|res| res.map(|_| None))
    }
}

// RFC 8446 §5.1 limits a plaintext record to 2^14 bytes.
const MAX_TLS_PLAINTEXT_RECORD_SIZE: usize = 1 << 14;

fn read_control_record(
    fd: std::os::fd::RawFd,
    control_data: &mut Vec<u8>,
) -> io::Result<KtlsControlRecord> {
    // Keep control bytes private. Alerts, KeyUpdates and small tickets fit
    // on the stack without allocating a payload buffer.
    let mut small = [0; 256];
    let mut cmsg = nix::cmsg_space!(u8);
    let (kind, mut filled, complete) = recv_control(fd, &mut small, &mut cmsg)?;
    if complete {
        return parse_control_record(kind, &small[..filled]);
    }

    // kTLS has already decrypted the whole record. Grow only as needed and
    // reuse the high-water mark for subsequent large records.
    if control_data.is_empty() {
        control_data.resize(small.len() * 2, 0);
    }
    control_data[..filled].copy_from_slice(&small[..filled]);
    loop {
        if filled == MAX_TLS_PLAINTEXT_RECORD_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized TLS control record",
            ));
        }
        if filled == control_data.len() {
            control_data.resize((filled * 2).min(MAX_TLS_PLAINTEXT_RECORD_SIZE), 0);
        }
        let (next, count, end) = recv_control(fd, &mut control_data[filled..], &mut cmsg)?;
        if next != kind {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS record type changed mid-record",
            ));
        }
        filled += count;
        if end {
            return parse_control_record(kind, &control_data[..filled]);
        }
    }
}

fn recv_control(
    fd: std::os::fd::RawFd,
    data: &mut [u8],
    cmsg: &mut Vec<u8>,
) -> io::Result<(TlsGetRecordType, usize, bool)> {
    let mut iov = [IoSliceMut::new(data)];
    let msg = loop {
        match recvmsg::<SockaddrIn>(fd, &mut iov, Some(cmsg), MsgFlags::empty()) {
            Err(nix::errno::Errno::EINTR) => continue,
            result => break result?,
        }
    };
    if msg.bytes == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let Some(ControlMessageOwned::TlsGetRecordType(kind)) = msg.cmsgs()?.next() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing TLS record type",
        ));
    };
    Ok((kind, msg.bytes, msg.flags.contains(MsgFlags::MSG_EOR)))
}

impl<IO> AsyncWrite for KtlsInterface<IO>
where
    IO: AsRawFd + AsyncWrite + AsyncWriteReady,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> task::Poll<io::Result<usize>> {
        if self.write_closed {
            return task::Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }

        self.project().inner.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> task::Poll<io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> task::Poll<io::Result<()>> {
        let this = self.project();

        while !*this.write_closed {
            // they didn't hang up on us, we're nicely being asked to shut down,
            // let's send a close_notify (and not wait for them to send it back)
            task::ready!(this.inner.poll_write_ready(cx))?;

            let fd = this.inner.as_raw_fd();
            let res = this
                .inner
                .try_write_io(|| send_close_notify(fd));
            match res {
                Ok(()) => *this.write_closed = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => {
                    *this.write_closed = true;
                    return Err(e).into();
                }
            }
        }

        // this ends up closing the inner file descriptor no matter what
        this.inner.poll_shutdown(cx)
    }
}

impl<IO> AsRawFd for KtlsInterface<IO>
where
    IO: AsRawFd,
{
    fn as_raw_fd(&self) -> std::os::unix::prelude::RawFd {
        self.inner.as_raw_fd()
    }
}

#[derive(Debug, PartialEq, Clone, Copy, num_enum::FromPrimitive)]
#[repr(u8)]
pub enum TlsAlertLevel {
    Warning = 1,
    Fatal = 2,
    #[num_enum(catch_all)]
    Other(u8),
}

#[derive(Debug, PartialEq, Clone, Copy, num_enum::FromPrimitive)]
#[repr(u8)]
pub enum TlsAlertDescription {
    CloseNotify = 0,
    #[num_enum(catch_all)]
    Other(u8),
}

/// Whether a peer requests a reciprocal TLS 1.3 key update.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum TlsKeyUpdateRequest {
    UpdateNotRequested,
    UpdateRequested,
}

fn parse_control_record(
    record_type: TlsGetRecordType,
    data: &[u8],
) -> io::Result<KtlsControlRecord> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid TLS control record");
    match record_type {
        TlsGetRecordType::Alert => match data {
            &[level, description] => Ok(KtlsControlRecord::Alert(
                TlsAlertLevel::from_primitive(level),
                TlsAlertDescription::from_primitive(description),
            )),
            _ => Err(invalid()),
        },
        TlsGetRecordType::Handshake => {
            // KeyUpdate must end at a record boundary and contain exactly one byte.
            // Other post-handshake messages retain the existing ignore behavior.
            if data.first() != Some(&24) {
                return Ok(KtlsControlRecord::Unknown);
            }
            let request = match data {
                [24, 0, 0, 1, 0] => TlsKeyUpdateRequest::UpdateNotRequested,
                [24, 0, 0, 1, 1] => TlsKeyUpdateRequest::UpdateRequested,
                _ => return Err(invalid()),
            };
            Ok(KtlsControlRecord::KeyUpdate(request))
        }
        _ => Ok(KtlsControlRecord::Unknown),
    }
}

#[derive(Debug, PartialEq, Clone)]
pub enum KtlsControlRecord {
    /// TLS 1.3 traffic key update.
    KeyUpdate(TlsKeyUpdateRequest),
    /// TLS alert
    Alert(TlsAlertLevel, TlsAlertDescription),
    /// Catch-all for unknown or unsupported records
    Unknown,
}

enum KernelState {
    Client(KernelConnection<rustls::client::ClientConnectionData>),
    Server(KernelConnection<rustls::server::ServerConnectionData>),
}

impl KernelState {
    fn update(&mut self, fd: std::os::fd::RawFd, direction: Direction) -> io::Result<()> {
        let (suite, secrets) = match self {
            Self::Client(conn) => (
                conn.negotiated_cipher_suite(),
                match direction {
                    Direction::Rx => conn.update_rx_secret(),
                    Direction::Tx => conn.update_tx_secret(),
                },
            ),
            Self::Server(conn) => (
                conn.negotiated_cipher_suite(),
                match direction {
                    Direction::Rx => conn.update_rx_secret(),
                    Direction::Tx => conn.update_tx_secret(),
                },
            ),
        };
        let secrets = secrets.map_err(io::Error::other)?;
        let crypto = CryptoInfo::from_rustls(suite, secrets).map_err(io::Error::other)?;
        setup_tls_info(fd, direction, crypto).map_err(io::Error::other)
    }
}

pin_project_lite::pin_project! {
pub struct KtlsStream<IO: AsRawFd> {
    #[pin]
    interface: KtlsInterface<IO>,
    kernel: Option<KernelState>,
    pending_key_update: bool,
    failed: bool,
}
}

impl<IO: AsRawFd> KtlsStream<IO> {
    /// Wrap an already configured socket without retaining rekeying state.
    /// Use the unbuffered constructors to support TLS 1.3 key updates.
    pub fn new(inner: IO, drained: Option<Vec<u8>>) -> Self {
        Self {
            interface: KtlsInterface::new(inner, drained),
            kernel: None,
            pending_key_update: false,
            failed: false,
        }
    }

    /// Configure kTLS from a completed unbuffered client handshake.
    ///
    /// Drive the connection to `ConnectionState::WriteTraffic`, transmit all
    /// pending handshake output, and enable secret extraction in its config.
    /// Any received TLS bytes must have been processed before calling this.
    /// On failure the connection and socket are consumed.
    pub fn from_unbuffered_client(
        inner: IO,
        conn: rustls::client::UnbufferedClientConnection,
    ) -> Result<Self, crate::Error> {
        let (secrets, kernel) = conn
            .dangerous_into_kernel_connection()
            .map_err(crate::Error::ExportSecrets)?;
        Self::with_kernel(
            inner,
            secrets,
            kernel.negotiated_cipher_suite(),
            KernelState::Client(kernel),
        )
    }

    /// Configure kTLS from a completed unbuffered server handshake.
    ///
    /// Has the same prerequisites as [`Self::from_unbuffered_client`].
    pub fn from_unbuffered_server(
        inner: IO,
        conn: rustls::server::UnbufferedServerConnection,
    ) -> Result<Self, crate::Error> {
        let (secrets, kernel) = conn
            .dangerous_into_kernel_connection()
            .map_err(crate::Error::ExportSecrets)?;
        Self::with_kernel(
            inner,
            secrets,
            kernel.negotiated_cipher_suite(),
            KernelState::Server(kernel),
        )
    }

    fn with_kernel(
        inner: IO,
        secrets: rustls::ExtractedSecrets,
        suite: rustls::SupportedCipherSuite,
        kernel: KernelState,
    ) -> Result<Self, crate::Error> {
        let tx = CryptoInfo::from_rustls(suite, secrets.tx)?;
        let rx = CryptoInfo::from_rustls(suite, secrets.rx)?;
        crate::ffi::setup_ulp(inner.as_raw_fd()).map_err(crate::Error::UlpError)?;
        setup_tls_info(inner.as_raw_fd(), Direction::Tx, tx)?;
        setup_tls_info(inner.as_raw_fd(), Direction::Rx, rx)?;
        let mut stream = Self::new(inner, None);
        stream.kernel = Some(kernel);
        Ok(stream)
    }

    // The flag lives in the stream so dropping a pending read cannot drop a
    // required response. Writes, flushes, and shutdown drive it as well.
    fn poll_key_update(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> task::Poll<io::Result<()>>
    where
        IO: AsyncWriteReady,
    {
        let this = self.project();
        if *this.failed {
            return task::Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        while *this.pending_key_update {
            match task::ready!(this
                .interface
                .get_ref()
                .poll_write_ready(cx))
            {
                Ok(()) => (),
                Err(e) => {
                    *this.failed = true;
                    return task::Poll::Ready(Err(e));
                }
            }
            let fd = this.interface.as_raw_fd();
            match this
                .interface
                .get_ref()
                .try_write_io(|| send_key_update(fd))
            {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => {
                    *this.failed = true;
                    return task::Poll::Ready(Err(e));
                }
                Ok(()) => (),
            }
            // The response was encrypted with the old TX key. Install the new
            // key before any more application data can be written.
            let result = this
                .kernel
                .as_mut()
                .expect("pending update requires kernel state")
                .update(fd, Direction::Tx);
            if let Err(e) = result {
                *this.failed = true;
                return task::Poll::Ready(Err(e));
            }
            *this.pending_key_update = false;
        }
        task::Poll::Ready(Ok(()))
    }

    /// Return the underlying interface, discarding rustls key-management state.
    /// The caller becomes responsible for processing future key updates.
    pub fn into_interface(self) -> KtlsInterface<IO> {
        self.interface
    }

    /// Return the drained data + the original I/O
    pub fn into_raw(self) -> (Option<Vec<u8>>, IO) {
        self.interface.into_raw()
    }

    /// Returns a reference to the original I/O
    pub fn get_ref(&self) -> &IO {
        self.interface.get_ref()
    }

    /// Returns a mut reference to the original I/O
    pub fn get_mut(&mut self) -> &mut IO {
        self.interface.get_mut()
    }
}

impl<IO: AsRawFd> AsRef<KtlsInterface<IO>> for KtlsStream<IO> {
    fn as_ref(&self) -> &KtlsInterface<IO> {
        &self.interface
    }
}

impl<IO: AsRawFd> AsMut<KtlsInterface<IO>> for KtlsStream<IO> {
    fn as_mut(&mut self) -> &mut KtlsInterface<IO> {
        &mut self.interface
    }
}

impl<IO> AsyncRead for KtlsStream<IO>
where
    IO: AsRawFd + AsyncRead + AsyncReadReady + AsyncWriteReady,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> task::Poll<io::Result<()>> {
        let mut this = self;
        loop {
            task::ready!(this.as_mut().poll_key_update(cx))?;
            let mut projected = this.as_mut().project();
            let res = match projected
                .interface
                .as_mut()
                .poll_read(cx, buf)
            {
                task::Poll::Ready(Err(e)) => {
                    *projected.failed = true;
                    return task::Poll::Ready(Err(e));
                }
                result => result.map(|r| r.expect("errors handled above")),
            };
            let task::Poll::Ready(Some(record)) = res else {
                return res.map(|_| Ok(()));
            };
            match record {
                KtlsControlRecord::Alert(level, description) => {
                    match (level, description) {
                        // https://datatracker.ietf.org/doc/html/rfc5246#section-7.2
                        // alerts we should handle are ones with fatal level or a
                        // close_notify
                        (_, TlsAlertDescription::CloseNotify) | (TlsAlertLevel::Fatal, _) => {
                            tracing::trace!(?level, ?description, "got TLS alert");
                            if let Err(e) = projected
                                .interface
                                .as_mut()
                                .notify_closed()
                            {
                                // This can fail in case of a full send buffer (EAGAIN),
                                // or a dead socket. Ignore the error, as replying with
                                // close_notify is best-effort.
                                tracing::trace!("failed to reply with close_notify: {e}");
                            }

                            // the file descriptor will be closed when the stream is dropped,
                            // we already protect against writes-after-close_notify through
                            // the write_closed flag
                            return task::Poll::Ready(Ok(()));
                        }
                        _ => {
                            // we got something we probably can't handle
                        }
                    }
                }
                KtlsControlRecord::KeyUpdate(request) => {
                    let Some(kernel) = projected.kernel.as_mut() else {
                        *projected.failed = true;
                        return task::Poll::Ready(Err(io::Error::new(io::ErrorKind::Unsupported,
                            "peer sent a TLS 1.3 KeyUpdate; construct KtlsStream from an unbuffered connection to enable rekeying")));
                    };
                    if let Err(e) = kernel.update(projected.interface.as_raw_fd(), Direction::Rx) {
                        *projected.failed = true;
                        return task::Poll::Ready(Err(e));
                    }
                    *projected.pending_key_update = request == TlsKeyUpdateRequest::UpdateRequested;
                }
                KtlsControlRecord::Unknown => {} // ignore record and continue looping
            }
        }
    }
}

impl<IO> AsyncWrite for KtlsStream<IO>
where
    IO: AsRawFd + AsyncWrite + AsyncWriteReady,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> task::Poll<Result<usize, io::Error>> {
        task::ready!(self.as_mut().poll_key_update(cx))?;
        let this = self.project();
        this.interface.poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> task::Poll<Result<(), io::Error>> {
        task::ready!(self.as_mut().poll_key_update(cx))?;
        let this = self.project();
        this.interface.poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> task::Poll<Result<(), io::Error>> {
        task::ready!(self.as_mut().poll_key_update(cx))?;
        let this = self.project();
        this.interface.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll};

    use futures_util::task::noop_waker;

    use super::*;

    #[derive(Default)]
    struct TestIo {
        reads: usize,
        writes: Vec<u8>,
        eof: bool,
        pending: bool,
    }

    impl AsRawFd for TestIo {
        fn as_raw_fd(&self) -> std::os::fd::RawFd {
            -1
        }
    }

    impl AsyncRead for TestIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.reads += 1;
            if self.pending {
                return Poll::Pending;
            }
            if !self.eof {
                buf.put_slice(b"x");
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWriteReady for TestIo {
        fn poll_write_ready(&self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn try_write_io<R>(&self, f: impl FnOnce() -> io::Result<R>) -> io::Result<R> {
            f()
        }
    }

    impl AsyncWrite for TestIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn interface_preserves_prefilled_and_empty_read_buffers() {
        let mut interface = KtlsInterface::new(TestIo::default(), Some(b"ab".to_vec()));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut storage = [0; 3];
        let mut buf = ReadBuf::new(&mut storage);
        buf.put_slice(b"!");
        assert_eq!(
            Pin::new(&mut interface)
                .poll_read(&mut cx, &mut buf)
                .map(|r| r.unwrap()),
            Poll::Ready(None)
        );
        assert_eq!(buf.filled(), b"!ab");
        assert_eq!(
            Pin::new(&mut interface)
                .poll_read(&mut cx, &mut buf)
                .map(|r| r.unwrap()),
            Poll::Ready(None)
        );
        assert_eq!(interface.get_ref().reads, 0);
    }

    #[test]
    fn interface_distinguishes_pending_from_truncated_eof() {
        let mut interface = KtlsInterface::new(
            TestIo {
                pending: true,
                ..TestIo::default()
            },
            None,
        );
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut storage = [0; 2];
        let mut buf = ReadBuf::new(&mut storage);
        assert!(Pin::new(&mut interface)
            .poll_read(&mut cx, &mut buf)
            .is_pending());
        interface.get_mut().pending = false;
        interface.get_mut().eof = true;
        let Poll::Ready(Err(error)) = Pin::new(&mut interface).poll_read(&mut cx, &mut buf) else {
            panic!("expected truncation error")
        };
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn interface_closure_is_terminal_even_when_alert_send_fails() {
        let mut interface = KtlsInterface::new(TestIo::default(), None);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert_eq!(
            Pin::new(&mut interface)
                .poll_write(&mut cx, b"hello")
                .map(|r| r.unwrap()),
            Poll::Ready(5)
        );
        assert_eq!(interface.get_ref().writes, b"hello");
        assert!(Pin::new(&mut interface)
            .notify_closed()
            .is_err());
        let Poll::Ready(Err(error)) = Pin::new(&mut interface).poll_write(&mut cx, b"later") else {
            panic!("expected closed writer")
        };
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        let mut storage = [0; 2];
        let mut buf = ReadBuf::new(&mut storage);
        assert_eq!(
            Pin::new(&mut interface)
                .poll_read(&mut cx, &mut buf)
                .map(|r| r.unwrap()),
            Poll::Ready(None)
        );
        assert!(buf.filled().is_empty());
        assert_eq!(interface.get_ref().reads, 0);
    }

    #[test]
    fn stream_exposes_original_interface_and_io() {
        let mut stream = KtlsStream::new(TestIo::default(), Some(b"drained".to_vec()));
        stream.as_mut().get_mut().eof = true;
        assert!(stream.as_ref().get_ref().eof);
        assert_eq!(stream.as_ref().as_raw_fd(), -1);
        let (drained, io) = stream.into_interface().into_raw();
        assert_eq!(drained.unwrap(), b"drained");
        assert!(io.eof);
    }
    #[test]
    fn parses_both_key_update_requests() {
        for (value, expected) in [
            (0, TlsKeyUpdateRequest::UpdateNotRequested),
            (1, TlsKeyUpdateRequest::UpdateRequested),
        ] {
            assert_eq!(
                parse_control_record(TlsGetRecordType::Handshake, &[24, 0, 0, 1, value]).unwrap(),
                KtlsControlRecord::KeyUpdate(expected)
            );
        }
    }

    #[test]
    fn rejects_malformed_key_updates() {
        let valid = [24, 0, 0, 1, 0];
        for len in 1..valid.len() {
            assert_eq!(
                parse_control_record(TlsGetRecordType::Handshake, &valid[..len])
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        for data in [
            &[24, 0, 0, 0, 0][..],
            &[24, 0, 0, 2, 0],
            &[24, 1, 0, 1, 0],
            &[24, 0, 0, 1, 2],
            &[24, 0, 0, 1, 255],
            &[24, 0, 0, 1, 0, 0],
        ] {
            assert_eq!(
                parse_control_record(TlsGetRecordType::Handshake, data)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn parses_alerts_and_ignores_other_handshakes() {
        assert_eq!(
            parse_control_record(TlsGetRecordType::Alert, &[2, 99]).unwrap(),
            KtlsControlRecord::Alert(TlsAlertLevel::Fatal, TlsAlertDescription::Other(99))
        );
        for data in [&[][..], &[1], &[1, 0, 0]] {
            assert!(parse_control_record(TlsGetRecordType::Alert, data).is_err());
        }
        for data in [&[][..], &[4, 0, 0, 0], &[99]] {
            assert_eq!(
                parse_control_record(TlsGetRecordType::Handshake, data).unwrap(),
                KtlsControlRecord::Unknown
            );
        }
    }
}
