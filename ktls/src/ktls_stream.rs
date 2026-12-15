use std::io::{self, IoSliceMut};
use std::os::unix::prelude::AsRawFd;
use std::pin::Pin;
use std::task;

use nix::errno::Errno;
use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags, SockaddrIn, TlsGetRecordType};
use num_enum::FromPrimitive;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::ffi::send_close_notify;
use crate::{AsyncReadReady, AsyncWriteReady};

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
            // 5 is a generic "input/output error", it happens when
            // using poll_read on a kTLS socket that just received
            // a control message
            if let Some(5) = e.raw_os_error() {
                // could be a control message, let's check
                let fd = this.inner.as_raw_fd();

                // XXX: recvmsg wants a `&mut Vec<u8>` so it's able to resize it
                // I guess? Or so there's a clear separation between uninitialized
                // and initialized? We could probably get read of that heap alloc, idk.

                // let mut cmsgspace =
                //     [0u8; unsafe { libc::CMSG_SPACE(std::mem::size_of::<u8>() as _) as _ }];
                let mut cmsgspace = Vec::with_capacity(unsafe {
                    libc::CMSG_SPACE(std::mem::size_of::<u8>() as _) as _
                });

                let mut iov = [IoSliceMut::new(buf.initialize_unfilled())];
                let flags = MsgFlags::empty();

                let r = recvmsg::<SockaddrIn>(fd, &mut iov, Some(&mut cmsgspace), flags);
                let r = match r {
                    Ok(r) => r,
                    Err(Errno::EAGAIN) => {
                        unreachable!("expected a control message, got EAGAIN")
                    }
                    Err(e) => {
                        // ok I guess it really failed then
                        tracing::trace!(?e, "recvmsg failed");
                        return Err(e.into()).into();
                    }
                };
                let cmsg = r
                    .cmsgs()?
                    .next()
                    .expect("we should've received exactly one control message");

                let record_type = match cmsg {
                    ControlMessageOwned::TlsGetRecordType(t) => t,
                    _ => panic!("unexpected cmsg type: {cmsg:#?}"),
                };

                let ctrl_msg = match record_type {
                    TlsGetRecordType::ChangeCipherSpec => {
                        panic!("change_cipher_spec isn't supported by the ktls crate")
                    }
                    TlsGetRecordType::Alert => {
                        // the alert level and description are in iovs
                        let iov = r
                            .iovs()
                            .next()
                            .expect("expected data in iovs");

                        match iov {
                            [] => {
                                // we have an early return case for that
                                unreachable!();
                            }
                            &[level] => {
                                // https://github.com/facebookincubator/fizz/blob/fff6d9d49d3c554ab66b58822d1e1fe93e8d80f2/fizz/experimental/ktls/AsyncKTLSSocket.cpp#L144
                                //
                                // Since all alerts (even warning-level alerts)
                                // signal the abort of a TLS session, we do not
                                // need to worry about additional application
                                // data.
                                //
                                // If we only have half the alert (because the
                                // user passed a buffer of size 1), just assume
                                // it's a close_notify
                                KtlsControlRecord::Alert(
                                    TlsAlertLevel::from_primitive(level),
                                    TlsAlertDescription::CloseNotify,
                                )
                            }
                            &[level, description] => KtlsControlRecord::Alert(
                                TlsAlertLevel::from_primitive(level),
                                TlsAlertDescription::from_primitive(description),
                            ),
                            _ => {
                                unreachable!(
                                    "TLS alerts are exactly 2 bytes, your kTLS is misbehaving"
                                );
                            }
                        }
                    }
                    TlsGetRecordType::Handshake => {
                        // https://www.rfc-editor.org/info/rfc9846/#appendix-B.3
                        const MSG_NEW_SESSION_TICKET: u8 = 4;
                        const MSG_KEY_UPDATE: u8 = 24;
                        let message_type = r
                            .iovs()
                            .next()
                            .and_then(|iov| iov.first());
                        match message_type {
                            Some(&MSG_KEY_UPDATE) => {
                                // KeyUpdate is fatal: This crate cannot switch traffic
                                // keys, so every read after the peer rekeys would fail
                                // to decrypt. Recent kernels (6.14+) support rekeying,
                                // but it's not implemented here.
                                return task::Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::Unsupported,
                                    "peer sent a TLS 1.3 KeyUpdate, which is currently unsupported by the ktls crate",
                                )));
                            }
                            Some(&MSG_NEW_SESSION_TICKET) => {
                                // NewSessionTicket is safe to ignore: A ticket only
                                // matters if you want to resume later. Dropping it
                                // doesn't affect the current connection.
                                tracing::trace!("ignoring NewSessionTicket")
                            }
                            other => {
                                tracing::trace!(?other, "ignoring unexpected handshake message");
                            }
                        }
                        KtlsControlRecord::Unknown
                    }
                    TlsGetRecordType::ApplicationData => {
                        unreachable!(
                            "received TLS application in recvmsg, this is supposed to happen in the poll_read codepath"
                        )
                    }
                    TlsGetRecordType::Unknown(t) => {
                        // just ignore the record?
                        tracing::trace!("received record_type {t:#?}");
                        KtlsControlRecord::Unknown
                    }
                    _ => {
                        tracing::trace!("received unsupported record type");
                        KtlsControlRecord::Unknown
                    }
                };
                return task::Poll::Ready(Ok(Some(ctrl_msg)));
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

#[derive(Debug, PartialEq, Clone)]
pub enum KtlsControlRecord {
    /// TLS alert
    Alert(TlsAlertLevel, TlsAlertDescription),
    /// Catch-all for unknown or unsupported records
    Unknown,
}

pin_project_lite::pin_project! {
pub struct KtlsStream<IO: AsRawFd> {
    #[pin]
    interface: KtlsInterface<IO>,
}
}

impl<IO: AsRawFd> KtlsStream<IO> {
    pub fn new(inner: IO, drained: Option<Vec<u8>>) -> Self {
        Self {
            interface: KtlsInterface::new(inner, drained),
        }
    }

    /// Return the underlying interface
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
    IO: AsRawFd + AsyncRead + AsyncReadReady,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> task::Poll<io::Result<()>> {
        let mut this = self.project();
        loop {
            let res = this
                .interface
                .as_mut()
                .poll_read(cx, buf)?;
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
                            if let Err(e) = this.interface.as_mut().notify_closed() {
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
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> task::Poll<Result<usize, io::Error>> {
        let this = self.project();
        this.interface.poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> task::Poll<Result<(), io::Error>> {
        let this = self.project();
        this.interface.poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> task::Poll<Result<(), io::Error>> {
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
}
