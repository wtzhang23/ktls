use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use ktls::{AsyncReadReady, AsyncWriteReady, KtlsStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Default)]
struct WriteGate {
    inject_would_block: AtomicBool,
    inject_error: AtomicBool,
    blocked: AtomicBool,
    attempts: AtomicUsize,
}

struct GatedIo {
    socket: TcpStream,
    gate: Arc<WriteGate>,
}
impl GatedIo {
    fn new(socket: TcpStream) -> Self {
        Self {
            socket,
            gate: Arc::default(),
        }
    }
}
impl AsRawFd for GatedIo {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}
impl AsyncRead for GatedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}
impl AsyncWrite for GatedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}
impl AsyncReadReady for GatedIo {
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.poll_read_ready(cx)
    }
}
impl AsyncWriteReady for GatedIo {
    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The gate is released only after the pending operation is cancelled.
        // No live future needs waking when the test releases it.
        if self.gate.blocked.load(Ordering::SeqCst) {
            Poll::Pending
        } else {
            self.socket.poll_write_ready(cx)
        }
    }
    fn try_write_io<R>(&self, f: impl FnOnce() -> io::Result<R>) -> io::Result<R> {
        self.gate
            .attempts
            .fetch_add(1, Ordering::SeqCst);
        if self
            .gate
            .inject_error
            .swap(false, Ordering::SeqCst)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if self
            .gate
            .inject_would_block
            .swap(false, Ordering::SeqCst)
        {
            self.gate
                .blocked
                .store(true, Ordering::SeqCst);
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.socket
            .try_io(tokio::io::Interest::WRITABLE, f)
    }
}

use rcgen::generate_simple_self_signed;
use rustls::client::UnbufferedClientConnection;
#[cfg(feature = "aws_lc_rs")]
use rustls::crypto::aws_lc_rs::default_provider;
#[cfg(feature = "ring")]
use rustls::crypto::ring::default_provider;
use rustls::server::UnbufferedServerConnection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// Exercise the public constructors without adding a handshake driver to the library.
macro_rules! handshake_driver {
    ($name:ident, $conn:ty) => {
        async fn $name(socket: &mut TcpStream, conn: &mut $conn) {
            use rustls::unbuffered::ConnectionState;
            let mut incoming = Vec::new();
            let mut outgoing = Vec::new();
            loop {
                let status = conn.process_tls_records(&mut incoming);
                let discard = status.discard;
                let mut read_more = false;
                let mut done = false;
                match status.state.unwrap() {
                    ConnectionState::EncodeTlsData(mut encode) => {
                        let mut buffer = vec![0; 65536];
                        let len = encode.encode(&mut buffer).unwrap();
                        outgoing.extend_from_slice(&buffer[..len]);
                    }
                    ConnectionState::TransmitTlsData(transmit) => {
                        socket
                            .write_all(&outgoing)
                            .await
                            .unwrap();
                        outgoing.clear();
                        transmit.done();
                    }
                    ConnectionState::BlockedHandshake => read_more = true,
                    ConnectionState::WriteTraffic(_) => done = true,
                    other => panic!("unexpected handshake state: {other:?}"),
                }
                incoming.drain(..discard);
                if done {
                    assert!(incoming.is_empty(), "unprocessed TLS input at handoff");
                    return;
                }
                if read_more {
                    let mut buffer = [0; 65536];
                    let count = socket.read(&mut buffer).await.unwrap();
                    assert_ne!(count, 0);
                    incoming.extend_from_slice(&buffer[..count]);
                }
            }
        }
    };
}
handshake_driver!(client_handshake, UnbufferedClientConnection);
handshake_driver!(server_handshake, UnbufferedServerConnection);

async fn endpoints(
    suite: rustls::SupportedCipherSuite,
) -> (
    (TcpStream, Arc<rustls::ClientConfig>),
    (TcpStream, Arc<rustls::ServerConfig>),
) {
    let ckey = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut provider = default_provider();
    provider.cipher_suites = vec![suite];
    let provider = Arc::new(provider);
    let versions = &[suite.version()];
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![ckey.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(ckey.key_pair.serialize_der()).into(),
        )
        .unwrap();
    server.enable_secret_extraction = true;
    server.send_tls13_tickets = 0;
    let server = Arc::new(server);
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(ckey.cert.der().clone())
        .unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.enable_secret_extraction = true;
    let client = Arc::new(client);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap();
    let (client_io, server_io) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    ((client_io.unwrap(), client), (server_io.unwrap().0, server))
}

async fn pair(
    ktls_client: bool,
    suite: rustls::SupportedCipherSuite,
) -> (KtlsStream<GatedIo>, tokio_rustls::TlsStream<TcpStream>) {
    let ((mut client_io, client), (mut server_io, server)) = endpoints(suite).await;
    if ktls_client {
        let offload = async {
            let mut conn =
                UnbufferedClientConnection::new(client, "localhost".try_into().unwrap()).unwrap();
            client_handshake(&mut client_io, &mut conn).await;
            KtlsStream::from_unbuffered_client(GatedIo::new(client_io), conn).unwrap()
        };
        let peer = tokio_rustls::TlsAcceptor::from(server).accept(server_io);
        let (offload, peer) = tokio::join!(offload, peer);
        (offload, peer.unwrap().into())
    } else {
        let offload = async {
            let mut conn = UnbufferedServerConnection::new(server).unwrap();
            server_handshake(&mut server_io, &mut conn).await;
            KtlsStream::from_unbuffered_server(GatedIo::new(server_io), conn).unwrap()
        };
        let peer = tokio_rustls::TlsConnector::from(client)
            .connect("localhost".try_into().unwrap(), client_io);
        let (offload, peer) = tokio::join!(offload, peer);
        (offload, peer.unwrap().into())
    }
}

fn refresh(peer: &mut tokio_rustls::TlsStream<TcpStream>) {
    match peer {
        tokio_rustls::TlsStream::Client(peer) => peer
            .get_mut()
            .1
            .refresh_traffic_keys()
            .unwrap(),
        tokio_rustls::TlsStream::Server(peer) => peer
            .get_mut()
            .1
            .refresh_traffic_keys()
            .unwrap(),
    }
}

#[test_case::test_matrix([false, true], [0, 1, 2])]
#[tokio::test]
async fn peer_key_updates_preserve_bidirectional_traffic(client: bool, cipher: usize) {
    tokio::time::timeout(Duration::from_secs(10), async {
        let suite = default_provider()
            .cipher_suites
            .into_iter()
            .filter(|s| s.tls13().is_some())
            .nth(cipher)
            .unwrap();
        let (mut offload, mut peer) = pair(client, suite).await;
        for _ in 0..3 {
            refresh(&mut peer);
            peer.write_all(b"updated")
                .await
                .unwrap();
            peer.flush().await.unwrap();
            // Small buffers must not truncate the KeyUpdate control record.
            let mut received = [0; 7];
            for byte in &mut received {
                offload
                    .read_exact(std::slice::from_mut(byte))
                    .await
                    .unwrap();
            }
            assert_eq!(&received, b"updated");
            offload
                .write_all(b"reply")
                .await
                .unwrap();
            let mut reply = [0; 5];
            peer.read_exact(&mut reply)
                .await
                .unwrap();
            assert_eq!(&reply, b"reply");
        }
        peer.shutdown().await.unwrap();
        assert_eq!(offload.read(&mut [0; 1]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn constructors_reject_incomplete_handshakes() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap();
    let (socket, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let _accepted = accepted.unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let conn =
        UnbufferedClientConnection::new(Arc::new(config), "localhost".try_into().unwrap()).unwrap();
    assert!(matches!(
        KtlsStream::from_unbuffered_client(socket.unwrap(), conn),
        Err(ktls::Error::ExportSecrets(_))
    ));
}

#[test_case::test_matrix(["write", "flush", "shutdown"])]
#[tokio::test]
async fn cancelled_reads_preserve_blocked_key_update_responses(operation: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        let suite = default_provider()
            .cipher_suites
            .into_iter()
            .find(|s| s.tls13().is_some())
            .unwrap();
        let (mut offload, mut peer) = pair(false, suite).await;
        let gate = offload.get_ref().gate.clone();
        gate.inject_would_block
            .store(true, Ordering::SeqCst);
        refresh(&mut peer);
        peer.write_all(b"x").await.unwrap();
        peer.flush().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), offload.read(&mut [0; 1]))
                .await
                .is_err()
        );
        assert_eq!(gate.attempts.load(Ordering::SeqCst), 1);
        assert!(gate.blocked.load(Ordering::SeqCst));
        gate.blocked
            .store(false, Ordering::SeqCst);
        match operation {
            "write" => offload
                .write_all(b"reply")
                .await
                .unwrap(),
            "flush" => {
                offload.flush().await.unwrap();
                offload
                    .write_all(b"reply")
                    .await
                    .unwrap();
            }
            "shutdown" => offload.shutdown().await.unwrap(),
            _ => unreachable!(),
        }
        // Exactly one retry sent the response; application I/O cannot send a
        // duplicate notification or advance TX secrets twice.
        assert_eq!(
            gate.attempts.load(Ordering::SeqCst),
            if operation == "shutdown" { 3 } else { 2 }
        );
        if operation == "shutdown" {
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        } else {
            let mut reply = [0; 5];
            peer.read_exact(&mut reply)
                .await
                .unwrap();
            assert_eq!(&reply, b"reply");
            let mut input = [0; 1];
            offload
                .read_exact(&mut input)
                .await
                .unwrap();
            assert_eq!(&input, b"x");
        }
    })
    .await
    .unwrap();
}

// Ask the rustls peer for an update without rotating this test endpoint's TX
// key. This endpoint only receives data afterward; its RX update must work
// without sending a response to the peer's UpdateNotRequested notification.
fn request_peer_update(socket: &GatedIo) {
    send_handshake(socket, &mut [24, 0, 0, 1, 1]);
}

fn send_handshake(socket: &impl AsRawFd, payload: &mut [u8]) {
    let mut control = [0usize; 3];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(1) } as usize;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    // SAFETY: control is aligned and large enough for one ancillary byte.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&msg);
        (*header).cmsg_level = 282; // SOL_TLS
        (*header).cmsg_type = 1; // TLS_SET_RECORD_TYPE
        (*header).cmsg_len = libc::CMSG_LEN(1) as usize;
        *libc::CMSG_DATA(header) = 22; // Handshake
        assert_eq!(
            libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL),
            payload.len() as isize
        );
    }
}

#[test_case::test_matrix([false, true])]
#[tokio::test]
async fn update_not_requested_rotates_rx_without_reply(client: bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        let suite = default_provider()
            .cipher_suites
            .into_iter()
            .find(|s| s.tls13().is_some())
            .unwrap();
        let (mut offload, mut peer) = pair(client, suite).await;
        request_peer_update(offload.get_ref());
        // Drive rustls until it has processed the request. It has no
        // application data to return, so the read remains pending.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), peer.read(&mut [0; 1]))
                .await
                .is_err()
        );
        peer.write_all(b"new key")
            .await
            .unwrap();
        peer.flush().await.unwrap();
        let mut received = [0; 7];
        offload
            .read_exact(&mut received)
            .await
            .unwrap();
        assert_eq!(&received, b"new key");
        assert_eq!(
            offload
                .get_ref()
                .gate
                .attempts
                .load(Ordering::SeqCst),
            0
        );
    })
    .await
    .unwrap();
}

#[cfg(feature = "tls12")]
#[test_case::test_matrix([false, true])]
#[tokio::test]
async fn kernel_connections_preserve_tls12_traffic(client: bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        let suite = default_provider()
            .cipher_suites
            .into_iter()
            .find(|s| s.tls13().is_none())
            .unwrap();
        let (mut offload, mut peer) = pair(client, suite).await;
        peer.write_all(b"hello").await.unwrap();
        let mut received = [0; 5];
        offload
            .read_exact(&mut received)
            .await
            .unwrap();
        assert_eq!(&received, b"hello");
        offload
            .write_all(b"reply")
            .await
            .unwrap();
        peer.read_exact(&mut received)
            .await
            .unwrap();
        assert_eq!(&received, b"reply");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_key_update_response_is_terminal() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let suite = default_provider()
            .cipher_suites
            .into_iter()
            .find(|s| s.tls13().is_some())
            .unwrap();
        let (mut offload, mut peer) = pair(false, suite).await;
        offload
            .get_ref()
            .gate
            .inject_error
            .store(true, Ordering::SeqCst);
        refresh(&mut peer);
        peer.write_all(b"x").await.unwrap();
        peer.flush().await.unwrap();
        assert_eq!(
            offload
                .read(&mut [0; 1])
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            offload
                .write(b"unsafe")
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            offload
                .read(&mut [0; 1])
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            offload
                .flush()
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            offload
                .shutdown()
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            offload
                .get_ref()
                .gate
                .attempts
                .load(Ordering::SeqCst),
            1
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn control_records_across_stack_buffer_boundary() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let suite = default_provider()
            .cipher_suites
            .into_iter()
            .find(|s| s.tls13().is_some())
            .unwrap();
        let ((mut rx, client), (mut tx, server)) = endpoints(suite).await;
        let mut client =
            UnbufferedClientConnection::new(client, "localhost".try_into().unwrap()).unwrap();
        let mut server = UnbufferedServerConnection::new(server).unwrap();
        tokio::join!(
            client_handshake(&mut rx, &mut client),
            server_handshake(&mut tx, &mut server)
        );
        let mut rx = KtlsStream::from_unbuffered_client(rx, client)
            .unwrap()
            .into_interface();
        let mut tx = KtlsStream::from_unbuffered_server(tx, server).unwrap();

        // Each handshake record must be consumed exactly once, even when
        // consecutive records cross the inline buffer boundary.
        for len in [255, 256, 257, 16384, 513, 256] {
            let mut record = vec![0; len];
            record[0] = 4; // NewSessionTicket
            record[2..4].copy_from_slice(&((len - 4) as u16).to_be_bytes());
            send_handshake(tx.get_ref(), &mut record);
            tx.write_all(b"x").await.unwrap();
            let mut storage = [0xa5];
            let mut buf = ReadBuf::new(&mut storage);
            let control = std::future::poll_fn(|cx| Pin::new(&mut rx).poll_read(cx, &mut buf))
                .await
                .unwrap();
            assert_eq!(control, Some(ktls::KtlsControlRecord::Unknown));
            assert!(buf.filled().is_empty());
            assert_eq!(buf.initialized(), &[0xa5]);
            let next = std::future::poll_fn(|cx| Pin::new(&mut rx).poll_read(cx, &mut buf))
                .await
                .unwrap();
            assert_eq!(next, None);
            assert_eq!(buf.filled(), b"x");
        }
    })
    .await
    .unwrap();
}
