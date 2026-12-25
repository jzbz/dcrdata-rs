//! Async Decred P2P wire connection speaking `dcroxide-wire` protocol v12 (`addrv2`).

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dcrdata_db::DcrNetwork;
use dcroxide_wire::{
    ADDR_V2_VERSION, CurrencyNet, MESSAGE_HEADER_SIZE, Message, MsgHeaders, MsgInitState,
    MsgMiningState, MsgPong, MsgVersion, NetAddress, PROTOCOL_VERSION, SEND_HEADERS_VERSION,
    ServiceFlag, read_message, read_message_header, write_message,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;

use crate::error::{Result, SyncError};

/// Maximum frames exchanged during the initial `version`/`verack` handshake.
const MAX_HANDSHAKE_FRAMES: usize = 32;

/// Object-safe async transport trait supporting both `TcpStream` and Tor/SOCKS5 streams.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Boxed async transport stream.
pub struct BoxedStream(Box<dyn AsyncStream>);

impl BoxedStream {
    /// Wraps any `AsyncRead + AsyncWrite + Unpin + Send + 'static` stream.
    pub fn new<S: AsyncStream + 'static>(stream: S) -> Self {
        Self(Box::new(stream))
    }
}

impl AsyncRead for BoxedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoxedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown(cx)
    }
}

/// Configuration for establishing an outbound Decred P2P [`PeerConnection`].
#[derive(Debug, Clone)]
pub struct PeerConfig {
    /// Target Decred network.
    pub network: DcrNetwork,
    /// User-agent string advertised in `version`.
    pub user_agent: String,
    /// Starting chain height advertised in `version`.
    pub start_height: i32,
    /// Whether to receive transaction relay announcements (`!disable_relay_tx`).
    pub relay: bool,
    /// Whether to send `sendheaders` after handshake when negotiated `pver >= 3`.
    pub send_headers: bool,
    /// Per-operation I/O and handshake timeout.
    pub timeout: Duration,
}

impl PeerConfig {
    /// Creates a default client configuration for `network`.
    pub fn new(network: DcrNetwork) -> Self {
        Self {
            network,
            user_agent: format!("/dcrdata:{}/", env!("CARGO_PKG_VERSION")),
            start_height: 0,
            relay: true,
            send_headers: true,
            timeout: Duration::from_secs(15),
        }
    }
}

/// Read buffer size for coalescing TCP/stream frame reads (`64 KiB`).
const STREAM_READ_BUF_BYTES: usize = 64 * 1024;
/// Initial payload allocation chunk (`64 KiB`) before growing incrementally as wire bytes arrive.
const INITIAL_PAYLOAD_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum retained `rx_buf` capacity across frames (`512 KiB`, covering 2,000-header batches and typical blocks).
const MAX_RETAINED_RX_BUF_BYTES: usize = 512 * 1024;

/// Active Decred P2P peer connection speaking framed `dcroxide_wire::Message`s.
pub struct PeerConnection {
    stream: BufReader<BoxedStream>,
    net: CurrencyNet,
    negotiated_pver: u32,
    timeout: Duration,
    peer_version: MsgVersion,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    rx_target: usize,
    rx_header_parsed: bool,
}

impl PeerConnection {
    /// Connects over clearnet TCP to `addr` and completes the Decred `version`/`verack` handshake.
    pub async fn connect(addr: SocketAddr, cfg: &PeerConfig) -> Result<Self> {
        let tcp = tokio::time::timeout(cfg.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| SyncError::Protocol(format!("TCP connect to {addr} timed out")))??;
        let _ = tcp.set_nodelay(true);
        let addr_you = socket_to_net_addr(addr);
        Self::handshake(BoxedStream::new(tcp), addr_you, cfg).await
    }

    /// Completes the Decred `version`/`verack` handshake over an already-connected async stream
    /// (e.g. a SOCKS5 or embedded Arti Tor stream).
    pub async fn connect_stream<S: AsyncStream + 'static>(
        stream: S,
        remote_addr: Option<SocketAddr>,
        cfg: &PeerConfig,
    ) -> Result<Self> {
        let addr_you = remote_addr.map_or_else(NetAddress::default, socket_to_net_addr);
        Self::handshake(BoxedStream::new(stream), addr_you, cfg).await
    }

    async fn handshake(
        stream: BoxedStream,
        addr_you: NetAddress,
        cfg: &PeerConfig,
    ) -> Result<Self> {
        let net = cfg.network.currency_net();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let nonce = now as u64 ^ (u64::from(cfg.start_height as u32) << 32) ^ 0x6463_7264_7077_0001;

        let local_version = MsgVersion {
            protocol_version: PROTOCOL_VERSION as i32,
            services: ServiceFlag(0),
            timestamp: now,
            addr_you,
            addr_me: NetAddress::default(),
            nonce,
            user_agent: cfg.user_agent.clone(),
            last_block: cfg.start_height,
            disable_relay_tx: !cfg.relay,
        };

        let mut conn = Self {
            stream: BufReader::with_capacity(STREAM_READ_BUF_BYTES, stream),
            net,
            negotiated_pver: PROTOCOL_VERSION,
            timeout: cfg.timeout,
            peer_version: MsgVersion::default(),
            rx_buf: vec![0u8; MESSAGE_HEADER_SIZE],
            rx_pos: 0,
            rx_target: MESSAGE_HEADER_SIZE,
            rx_header_parsed: false,
        };

        conn.send(&Message::Version(local_version)).await?;

        let deadline = Instant::now() + cfg.timeout;
        let mut got_version = false;
        let mut got_verack = false;

        for _ in 0..MAX_HANDSHAKE_FRAMES {
            if got_version && got_verack {
                break;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(SyncError::Protocol("P2P handshake timed out".into()));
            };
            let msg = tokio::time::timeout(remaining, conn.recv_raw())
                .await
                .map_err(|_| SyncError::Protocol("P2P handshake timed out".into()))??;
            match msg {
                Message::Version(v) => {
                    if !got_version {
                        let remote_pver = u32::try_from(v.protocol_version.max(1)).unwrap_or(1);
                        conn.negotiated_pver = remote_pver.min(PROTOCOL_VERSION);
                        conn.peer_version = v;
                        got_version = true;
                        conn.send(&Message::VerAck).await?;
                    }
                }
                Message::VerAck => {
                    got_verack = true;
                }
                Message::Ping(p) => {
                    conn.send(&Message::Pong(MsgPong { nonce: p.nonce }))
                        .await?;
                }
                _ => {}
            }
        }

        if !got_version || !got_verack {
            return Err(SyncError::Protocol(
                "incomplete P2P handshake (missing version or verack)".into(),
            ));
        }

        // Note: In Decred, negotiating protocol_version >= ADDR_V2_VERSION (12)
        // automatically enables `addrv2` without any separate `sendaddrv2` message.
        if cfg.send_headers && conn.negotiated_pver >= SEND_HEADERS_VERSION {
            let _ = conn.send(&Message::SendHeaders).await;
        }

        Ok(conn)
    }

    /// Returns the remote peer's `MsgVersion` received during handshake.
    #[inline]
    pub const fn peer_version(&self) -> &MsgVersion {
        &self.peer_version
    }

    /// Returns the negotiated protocol version (`min(local, remote)`).
    #[inline]
    pub const fn negotiated_pver(&self) -> u32 {
        self.negotiated_pver
    }

    /// Returns whether the negotiated protocol supports `addrv2` (`pver >= 12`).
    #[inline]
    pub const fn supports_addrv2(&self) -> bool {
        self.negotiated_pver >= ADDR_V2_VERSION
    }

    /// Updates the per-operation I/O timeout for subsequent `send` / `recv` calls.
    #[inline]
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Encodes and sends a Decred wire [`Message`] respecting `self.timeout`.
    pub async fn send(&mut self, msg: &Message) -> Result<()> {
        let bytes = write_message(msg, self.negotiated_pver, self.net)?;
        tokio::time::timeout(self.timeout, async {
            self.stream.write_all(&bytes).await?;
            self.stream.flush().await?;
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|_| SyncError::Protocol("P2P write timed out".into()))??;
        Ok(())
    }

    /// Reads and decodes the next Decred wire [`Message`] respecting `self.timeout`.
    pub async fn recv(&mut self) -> Result<Message> {
        tokio::time::timeout(self.timeout, self.recv_raw())
            .await
            .map_err(|_| SyncError::Protocol("P2P read timed out".into()))?
    }

    /// Reads and decodes one message without applying an extra wrapper timeout.
    ///
    /// Cancel-safe: partial header or payload bytes already read from `self.stream` remain
    /// buffered in `self.rx_buf` across `tokio::select!` or `tokio::time::timeout` cancellations.
    pub async fn recv_raw(&mut self) -> Result<Message> {
        let (msg, _) = self.recv_raw_inner(false).await?;
        Ok(msg)
    }

    /// Reads and decodes one message like [`Self::recv_raw`], additionally capturing the raw
    /// wire payload bytes whenever the decoded frame is a `Message::Block` so callers can
    /// compress and persist the block without re-serializing it.
    pub async fn recv_raw_with_block_bytes(&mut self) -> Result<(Message, Option<Vec<u8>>)> {
        self.recv_raw_inner(true).await
    }

    async fn recv_raw_inner(
        &mut self,
        capture_block_bytes: bool,
    ) -> Result<(Message, Option<Vec<u8>>)> {
        loop {
            while self.rx_pos < self.rx_buf.len() {
                let n = self.stream.read(&mut self.rx_buf[self.rx_pos..]).await?;
                if n == 0 {
                    return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
                }
                self.rx_pos += n;
            }

            if !self.rx_header_parsed {
                // Validate network magic, ASCII command, and per-command max payload length
                // BEFORE allocating any payload buffer.
                let hdr = match read_message_header(
                    &self.rx_buf[..MESSAGE_HEADER_SIZE],
                    self.negotiated_pver,
                    self.net,
                ) {
                    Ok(hdr) => hdr,
                    Err(e) => {
                        self.reset_rx_frame();
                        return Err(e.into());
                    }
                };
                let payload_len = hdr.payload_len as usize;
                self.rx_header_parsed = true;
                self.rx_target = MESSAGE_HEADER_SIZE.saturating_add(payload_len);
            }

            if self.rx_pos < self.rx_target {
                // Grow `rx_buf` incrementally as payload bytes actually arrive instead of
                // upfront-allocating multi-megabyte frames from a 24-byte header alone.
                let payload_read = self.rx_pos.saturating_sub(MESSAGE_HEADER_SIZE);
                let step = payload_read.max(INITIAL_PAYLOAD_CHUNK_BYTES);
                let next_end = self.rx_pos.saturating_add(step).min(self.rx_target);
                if next_end == self.rx_target && self.rx_target > MAX_RETAINED_RX_BUF_BYTES {
                    self.rx_buf.reserve_exact(next_end - self.rx_buf.len());
                }
                self.rx_buf.resize(next_end, 0);
                continue;
            }

            let res = read_message(
                &self.rx_buf[..self.rx_target],
                self.negotiated_pver,
                self.net,
            );
            let raw_block = match &res {
                Ok((Message::Block(_), _)) if capture_block_bytes => {
                    Some(self.rx_buf[MESSAGE_HEADER_SIZE..self.rx_target].to_vec())
                }
                _ => None,
            };
            self.reset_rx_frame();
            let (msg, _) = res?;
            return Ok((msg, raw_block));
        }
    }

    fn reset_rx_frame(&mut self) {
        self.rx_pos = 0;
        self.rx_target = MESSAGE_HEADER_SIZE;
        self.rx_header_parsed = false;
        if self.rx_buf.capacity() > MAX_RETAINED_RX_BUF_BYTES {
            self.rx_buf = vec![0u8; MESSAGE_HEADER_SIZE];
        } else {
            self.rx_buf.resize(MESSAGE_HEADER_SIZE, 0);
        }
    }

    /// Answers inbound peer control/state queries (`ping`, `getheaders`, `getinitstate`,
    /// `getminings`) that carry a 30-second stall deadline in `dcrd`, returning `Ok(true)`
    /// when `msg` was handled.
    pub async fn answer_peer_query(&mut self, msg: &Message) -> Result<bool> {
        match msg {
            Message::Ping(p) => {
                self.send(&Message::Pong(MsgPong { nonce: p.nonce }))
                    .await?;
                Ok(true)
            }
            Message::GetHeaders(_) => {
                self.send(&Message::Headers(MsgHeaders {
                    headers: Vec::new(),
                }))
                .await?;
                Ok(true)
            }
            Message::GetInitState(_) => {
                self.send(&Message::InitState(MsgInitState::default()))
                    .await?;
                Ok(true)
            }
            Message::GetMiningState => {
                self.send(&Message::MiningState(MsgMiningState {
                    version: 1,
                    ..MsgMiningState::default()
                }))
                .await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

/// Converts a `SocketAddr` into a wire `NetAddress` (IPv4 mapped into IPv6 `::ffff:a.b.c.d`).
pub fn socket_to_net_addr(addr: SocketAddr) -> NetAddress {
    let ip = match addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    NetAddress {
        timestamp: 0,
        services: ServiceFlag(0),
        ip,
        port: addr.port(),
    }
}

/// Converts a 16-byte wire `NetAddress` IP (IPv4-mapped or native IPv6) into a `SocketAddr`.
pub fn net_addr_to_socket(na: &NetAddress) -> Option<SocketAddr> {
    if na.port == 0 {
        return None;
    }
    let v6 = std::net::Ipv6Addr::from(na.ip);
    let ip = match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    };
    if ip.is_unspecified() {
        return None;
    }
    Some(SocketAddr::new(ip, na.port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcroxide_wire::{MAX_BLOCK_PAYLOAD, MsgBlock, MsgPing, MsgTx, TxOut, TxSerializeType};
    use tokio::io::DuplexStream;

    async fn read_peer_frame(stream: &mut DuplexStream, net: CurrencyNet) -> Message {
        let mut hdr_buf = [0u8; MESSAGE_HEADER_SIZE];
        stream.read_exact(&mut hdr_buf).await.unwrap();
        let hdr = read_message_header(&hdr_buf, PROTOCOL_VERSION, net).unwrap();
        let mut frame = vec![0u8; MESSAGE_HEADER_SIZE + hdr.payload_len as usize];
        frame[..MESSAGE_HEADER_SIZE].copy_from_slice(&hdr_buf);
        stream
            .read_exact(&mut frame[MESSAGE_HEADER_SIZE..])
            .await
            .unwrap();
        let (msg, _) = read_message(&frame, PROTOCOL_VERSION, net).unwrap();
        msg
    }

    async fn connected_pair() -> (PeerConnection, DuplexStream) {
        let net = DcrNetwork::Mainnet.currency_net();
        let (client_stream, mut server_stream) = tokio::io::duplex(256 * 1024);

        let server = tokio::spawn(async move {
            let msg = read_peer_frame(&mut server_stream, net).await;
            assert!(matches!(msg, Message::Version(_)));

            let ver = write_message(
                &Message::Version(MsgVersion {
                    protocol_version: PROTOCOL_VERSION as i32,
                    services: ServiceFlag(0),
                    timestamp: 0,
                    addr_you: NetAddress::default(),
                    addr_me: NetAddress::default(),
                    nonce: 1,
                    user_agent: "/test:0.1.0/".into(),
                    last_block: 0,
                    disable_relay_tx: false,
                }),
                PROTOCOL_VERSION,
                net,
            )
            .unwrap();
            let verack = write_message(&Message::VerAck, PROTOCOL_VERSION, net).unwrap();
            server_stream.write_all(&ver).await.unwrap();
            server_stream.write_all(&verack).await.unwrap();
            server_stream.flush().await.unwrap();

            let ack = read_peer_frame(&mut server_stream, net).await;
            assert!(matches!(ack, Message::VerAck));
            server_stream
        });

        let mut cfg = PeerConfig::new(DcrNetwork::Mainnet);
        cfg.send_headers = false;
        let conn = PeerConnection::connect_stream(client_stream, None, &cfg)
            .await
            .unwrap();
        let server_stream = server.await.unwrap();
        (conn, server_stream)
    }

    fn raw_frame_header(
        net: CurrencyNet,
        command: &str,
        payload_len: u32,
    ) -> [u8; MESSAGE_HEADER_SIZE] {
        let mut hdr = [0u8; MESSAGE_HEADER_SIZE];
        hdr[0..4].copy_from_slice(&net.0.to_le_bytes());
        let cmd = command.as_bytes();
        hdr[4..4 + cmd.len()].copy_from_slice(cmd);
        hdr[16..20].copy_from_slice(&payload_len.to_le_bytes());
        hdr
    }

    #[tokio::test]
    async fn truncated_large_frame_bounds_rx_buf_allocation() {
        let (mut conn, mut server) = connected_pair().await;
        let net = DcrNetwork::Mainnet.currency_net();

        // Advertise a full 1.25 MiB block payload, send only 16 bytes, then close.
        let hdr = raw_frame_header(net, "block", MAX_BLOCK_PAYLOAD);
        server.write_all(&hdr).await.unwrap();
        server.write_all(&[0xABu8; 16]).await.unwrap();
        drop(server);

        let err = conn.recv_raw().await.unwrap_err();
        assert!(
            matches!(&err, SyncError::Io(io_err) if io_err.kind() == std::io::ErrorKind::UnexpectedEof),
            "expected UnexpectedEof, got {err:?}"
        );
        assert_eq!(
            conn.rx_buf.len(),
            MESSAGE_HEADER_SIZE + INITIAL_PAYLOAD_CHUNK_BYTES
        );
        assert!(
            conn.rx_buf.capacity() <= MESSAGE_HEADER_SIZE + INITIAL_PAYLOAD_CHUNK_BYTES * 2,
            "rx_buf capacity grew unexpectedly large: {}",
            conn.rx_buf.capacity()
        );
    }

    #[tokio::test]
    async fn stalled_large_frame_timeout_bounds_rx_buf_allocation() {
        let (mut conn, mut server) = connected_pair().await;
        let net = DcrNetwork::Mainnet.currency_net();

        let hdr = raw_frame_header(net, "block", MAX_BLOCK_PAYLOAD);
        server.write_all(&hdr).await.unwrap();
        server.flush().await.unwrap();

        conn.set_timeout(Duration::from_millis(30));
        let err = conn.recv().await.unwrap_err();
        assert!(matches!(err, SyncError::Protocol(_)));
        assert_eq!(
            conn.rx_buf.len(),
            MESSAGE_HEADER_SIZE + INITIAL_PAYLOAD_CHUNK_BYTES
        );
        assert!(
            conn.rx_buf.capacity() <= MESSAGE_HEADER_SIZE + INITIAL_PAYLOAD_CHUNK_BYTES * 2,
            "rx_buf capacity grew unexpectedly large: {}",
            conn.rx_buf.capacity()
        );
        drop(server);
    }

    #[tokio::test]
    async fn large_block_grows_incrementally_across_cancel_and_sheds_capacity() {
        let (mut conn, mut server) = connected_pair().await;
        let net = DcrNetwork::Mainnet.currency_net();

        // Build a valid >512 KiB MsgBlock (~700 KiB) spanning multiple incremental chunks.
        let tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: Vec::new(),
            tx_out: (0..90)
                .map(|i| TxOut {
                    value: 1_000,
                    version: 0,
                    pk_script: vec![(i & 0xFF) as u8; 8_000],
                })
                .collect(),
            lock_time: 0,
            expiry: 0,
        };
        let block = MsgBlock {
            header: DcrNetwork::Mainnet.params().genesis_block.header,
            transactions: vec![tx],
            stransactions: Vec::new(),
        };
        let frame = write_message(&Message::Block(block.clone()), PROTOCOL_VERSION, net).unwrap();
        let payload_len = frame.len() - MESSAGE_HEADER_SIZE;
        assert!(
            payload_len > MAX_RETAINED_RX_BUF_BYTES,
            "test block payload {payload_len} should exceed MAX_RETAINED_RX_BUF_BYTES"
        );

        let first_split = MESSAGE_HEADER_SIZE + INITIAL_PAYLOAD_CHUNK_BYTES + 12_345;
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel::<()>();
        let frame_for_server = frame.clone();
        let server_task = tokio::spawn(async move {
            server
                .write_all(&frame_for_server[..first_split])
                .await
                .unwrap();
            server.flush().await.unwrap();
            resume_rx.await.unwrap();

            for chunk in frame_for_server[first_split..].chunks(17 * 1024) {
                server.write_all(chunk).await.unwrap();
            }
            let ping = write_message(
                &Message::Ping(MsgPing { nonce: 0xDEAD_BEEF }),
                PROTOCOL_VERSION,
                net,
            )
            .unwrap();
            let verack = write_message(&Message::VerAck, PROTOCOL_VERSION, net).unwrap();
            server.write_all(&ping).await.unwrap();
            server.write_all(&verack).await.unwrap();
            server.flush().await.unwrap();
            server
        });

        // Cancel mid-frame after the first split (>64 KiB, <128 KiB).
        let timed_out =
            tokio::time::timeout(Duration::from_millis(50), conn.recv_raw_with_block_bytes()).await;
        assert!(
            timed_out.is_err(),
            "expected mid-frame timeout cancellation"
        );
        assert!(conn.rx_header_parsed);
        assert_eq!(conn.rx_pos, first_split);
        assert_eq!(
            conn.rx_buf.len(),
            MESSAGE_HEADER_SIZE + INITIAL_PAYLOAD_CHUNK_BYTES * 2
        );
        assert!(conn.rx_buf.len() < frame.len());

        // Resume and verify cancel-safe decoding + exact raw block capture + capacity shedding.
        resume_tx.send(()).unwrap();
        let (msg, raw_block) = conn.recv_raw_with_block_bytes().await.unwrap();
        assert_eq!(msg, Message::Block(block));
        assert_eq!(raw_block.as_deref(), Some(&frame[MESSAGE_HEADER_SIZE..]));
        assert_eq!(conn.rx_buf.len(), MESSAGE_HEADER_SIZE);
        assert!(conn.rx_buf.capacity() <= MAX_RETAINED_RX_BUF_BYTES);

        // Follow-up small and zero-payload frames decode cleanly on the same connection.
        assert_eq!(
            conn.recv_raw().await.unwrap(),
            Message::Ping(MsgPing { nonce: 0xDEAD_BEEF })
        );
        assert_eq!(conn.recv_raw().await.unwrap(), Message::VerAck);

        let _server = server_task.await.unwrap();
    }
}
