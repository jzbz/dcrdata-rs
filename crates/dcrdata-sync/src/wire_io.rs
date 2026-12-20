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
            while self.rx_pos < self.rx_target {
                let n = self
                    .stream
                    .read(&mut self.rx_buf[self.rx_pos..self.rx_target])
                    .await?;
                if n == 0 {
                    return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
                }
                self.rx_pos += n;
            }

            if !self.rx_header_parsed {
                // Validate network magic, ASCII command, and per-command max payload length
                // BEFORE allocating the payload buffer.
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
                self.rx_target = MESSAGE_HEADER_SIZE + payload_len;
                if payload_len > 0 {
                    self.rx_buf.resize(self.rx_target, 0);
                    continue;
                }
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
