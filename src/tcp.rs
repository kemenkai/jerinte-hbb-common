use crate::{bail, bytes_codec::BytesCodec, config::Socks5Server, proxy::Proxy, ResultType};
use anyhow::Context as AnyhowCtx;
use bytes::{BufMut, Bytes, BytesMut};
use futures::{stream::FuturesUnordered, SinkExt, StreamExt};
use protobuf::Message;
use sodiumoxide::crypto::{
    box_, generichash,
    secretbox::{self, Key, Nonce},
};
use std::{
    collections::HashSet,
    io::{self, Error, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::{Deref, DerefMut},
    pin::Pin,
    task::{Context, Poll},
    time::Instant,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{lookup_host, TcpListener, TcpSocket, ToSocketAddrs},
};
use tokio_socks::IntoTargetAddr;
use tokio_util::codec::Framed;

pub trait TcpStreamTrait: AsyncRead + AsyncWrite + Unpin {}
pub struct DynTcpStream(pub Box<dyn TcpStreamTrait + Send + Sync>);

/// The newest key exchange version this build speaks. Version 0 is the original scheme, and
/// what an absent field means: one key for both directions. Version 1 splits the exchanged key
/// into one per direction, the way Noise splits its cipher states after the handshake, binds
/// the handshake transcript into both, and keeps the nonce layout.
pub const KX_VERSION_LATEST: u32 = 1;

/// Prefix of what the server signs as `KxParams`. The same key signs other messages, and a
/// protobuf carries no type of its own, so the prefix is what keeps them apart.
pub const KX_PARAMS_DOMAIN: &[u8] = b"rdkx-params";

/// The version to run against a peer that advertised `advertised`: the highest both sides
/// support.
#[inline]
pub fn kx_version_for(advertised: u32) -> u32 {
    advertised.min(KX_VERSION_LATEST)
}

const KX_SPLIT_CONTEXT: &[u8] = b"rdkx-spl";
const KX_SPLIT_INITIATOR: u8 = 1;
const KX_SPLIT_RESPONDER: u8 = 2;

/// What both sides saw during the key exchange, each from its own side of the wire, mixed
/// into the split keys.
pub struct KxTranscript<'a> {
    /// The ephemeral public key of the side that sent the sealed key.
    pub initiator_pk: &'a [u8],
    /// The ephemeral public key the sealed key was sealed to.
    pub responder_pk: &'a [u8],
    /// The version the responder advertised: what it sent, what the initiator received.
    pub advertised: u32,
    /// The version the initiator picked.
    pub picked: u32,
}

/// The sending key, the send and receive counters, and the receiving key where it differs.
#[derive(Clone)]
pub struct Encrypt(pub Key, pub u64, pub u64, Option<Key>);

pub struct FramedStream(
    pub Framed<DynTcpStream, BytesCodec>,
    pub SocketAddr,
    pub Option<Encrypt>,
    pub u64,
    pub Option<(usize, u64)>,
);

impl Deref for FramedStream {
    type Target = Framed<DynTcpStream, BytesCodec>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for FramedStream {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Deref for DynTcpStream {
    type Target = Box<dyn TcpStreamTrait + Send + Sync>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for DynTcpStream {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

pub(crate) fn new_socket(
    addr: std::net::SocketAddr,
    reuse: bool,
) -> Result<TcpSocket, std::io::Error> {
    let socket = match addr {
        std::net::SocketAddr::V4(..) => TcpSocket::new_v4()?,
        std::net::SocketAddr::V6(..) => TcpSocket::new_v6()?,
    };
    if reuse {
        // windows has no reuse_port, but its reuse_address
        // almost equals to unix's reuse_port + reuse_address,
        // though may introduce nondeterministic behavior
        // illumos has no support for SO_REUSEPORT
        #[cfg(all(unix, not(target_os = "illumos")))]
        socket.set_reuseport(true).ok();
        socket.set_reuseaddr(true).ok();
    }
    socket.bind(addr)?;
    Ok(socket)
}

fn restricted_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_loopback()
        || ip.is_unspecified()
        || (octets[0] == 169 && octets[1] == 254)
        || (octets[0] == 10)
        || (octets[0] == 100 && (octets[1] & 0xc0 == 64))
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
}

fn restricted_race_destination(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => restricted_v4(ip),
        IpAddr::V6(ip) => {
            ip.to_ipv4().map_or(false, restricted_v4)
                || ip == Ipv6Addr::LOCALHOST
                || ip.is_unspecified()
                || {
                    let octets = ip.octets();
                    (octets[0] & 0xfe == 0xfc) || (octets[0] == 0xfe && octets[1] & 0xc0 == 0x80)
                }
        }
    }
}

pub fn effective_race_ways(
    configured: usize,
    local: Option<SocketAddr>,
    remote: SocketAddr,
) -> usize {
    if local.is_some() || restricted_race_destination(remote.ip()) {
        1
    } else {
        configured.clamp(1, 8)
    }
}

pub async fn connect_race(
    remote_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    ways: usize,
    ms_timeout: u64,
) -> ResultType<(tokio::net::TcpStream, (usize, u64))> {
    let local = || {
        local_addr
            .unwrap_or_else(|| crate::config::Config::get_any_listen_addr(remote_addr.is_ipv4()))
    };

    if ways <= 1 {
        let socket = new_socket(local(), true)?;
        let started = Instant::now();
        let stream = super::timeout(ms_timeout, socket.connect(remote_addr)).await??;
        stream.set_nodelay(true).ok();
        return Ok((stream, (1, started.elapsed().as_millis() as u64)));
    }

    let mut candidates = FuturesUnordered::new();
    let mut local_ports = HashSet::new();
    // Hold duplicate sockets until the loop ends so the kernel does not reassign the same port.
    let mut duplicate_sockets = Vec::new();
    for _ in 0..ways {
        let socket = match new_socket(local(), true) {
            Ok(socket) => socket,
            Err(_) => continue,
        };
        let Ok(addr) = socket.local_addr() else {
            continue;
        };
        if !local_ports.insert(addr.port()) {
            duplicate_sockets.push(socket);
            continue;
        }
        candidates.push(async move {
            let started = Instant::now();
            socket
                .connect(remote_addr)
                .await
                .map(|stream| (stream, started.elapsed().as_millis() as u64))
        });
    }
    drop(duplicate_sockets);

    let used = local_ports.len();
    if used == 0 {
        bail!("Failed to create a TCP connection candidate");
    }

    let result = super::timeout(ms_timeout, async move {
        let mut last_error = None;
        while let Some(result) = candidates.next().await {
            match result {
                Ok((stream, elapsed)) => {
                    stream.set_nodelay(true).ok();
                    return Ok((stream, (used, elapsed)));
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(anyhow::anyhow!(
            "all TCP connection candidates failed: {}",
            last_error
                .map(|error| error.to_string())
                .unwrap_or_else(|| "unknown error".to_owned())
        ))
    })
    .await;
    match result {
        Ok(result) => result,
        Err(_) => bail!("TCP connection race timed out"),
    }
}

impl FramedStream {
    pub async fn new<T: ToSocketAddrs + std::fmt::Display>(
        remote_addr: T,
        local_addr: Option<SocketAddr>,
        ms_timeout: u64,
    ) -> ResultType<Self> {
        Self::new_with_race_ways(remote_addr, local_addr, ms_timeout, None).await
    }

    pub(crate) async fn new_with_race_ways<T: ToSocketAddrs + std::fmt::Display>(
        remote_addr: T,
        local_addr: Option<SocketAddr>,
        ms_timeout: u64,
        ways_override: Option<usize>,
    ) -> ResultType<Self> {
        let mut last_error = None;
        for remote_addr in lookup_host(&remote_addr).await? {
            let ways = ways_override.unwrap_or_else(|| {
                effective_race_ways(
                    crate::config::Config::tcp_race_count(),
                    local_addr,
                    remote_addr,
                )
            });
            match connect_race(remote_addr, local_addr, ways, ms_timeout).await {
                Ok((stream, stat)) => {
                    let addr = stream.local_addr()?;
                    return Ok(Self(
                        Framed::new(DynTcpStream(Box::new(stream)), BytesCodec::new()),
                        addr,
                        None,
                        0,
                        Some(stat),
                    ));
                }
                Err(err) => last_error = Some(err),
            }
        }
        if let Some(err) = last_error {
            let message = format!("Failed to connect to {remote_addr}: {err}");
            return Err(err.context(message));
        }
        bail!(format!("Failed to connect to {remote_addr}"));
    }

    pub async fn connect<'t, T>(
        target: T,
        local_addr: Option<SocketAddr>,
        proxy_conf: &Socks5Server,
        ms_timeout: u64,
    ) -> ResultType<Self>
    where
        T: IntoTargetAddr<'t>,
    {
        let proxy = Proxy::from_conf(proxy_conf, Some(ms_timeout))?;
        proxy.connect::<T>(target, local_addr).await
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.1
    }

    pub fn set_send_timeout(&mut self, ms: u64) {
        self.3 = ms;
    }

    pub fn from(stream: impl TcpStreamTrait + Send + Sync + 'static, addr: SocketAddr) -> Self {
        Self(
            Framed::new(DynTcpStream(Box::new(stream)), BytesCodec::new()),
            addr,
            None,
            0,
            None,
        )
    }

    pub fn tcp_race_stat(&self) -> Option<(usize, u64)> {
        self.4
    }

    pub fn set_raw(&mut self) {
        self.0.codec_mut().set_raw();
        self.2 = None;
    }

    pub fn is_secured(&self) -> bool {
        self.2.is_some()
    }

    #[inline]
    pub async fn send(&mut self, msg: &impl Message) -> ResultType<()> {
        self.send_raw(msg.write_to_bytes()?).await
    }

    #[inline]
    pub async fn send_raw(&mut self, msg: Vec<u8>) -> ResultType<()> {
        let mut msg = msg;
        if let Some(key) = self.2.as_mut() {
            msg = key.enc(&msg);
        }
        self.send_bytes(bytes::Bytes::from(msg)).await?;
        Ok(())
    }

    #[inline]
    pub async fn send_bytes(&mut self, bytes: Bytes) -> ResultType<()> {
        if self.3 > 0 {
            super::timeout(self.3, self.0.send(bytes)).await??;
        } else {
            self.0.send(bytes).await?;
        }
        Ok(())
    }

    #[inline]
    pub async fn next(&mut self) -> Option<Result<BytesMut, Error>> {
        let mut res = self.0.next().await;
        if let Some(Ok(bytes)) = res.as_mut() {
            if let Some(key) = self.2.as_mut() {
                if let Err(err) = key.dec(bytes) {
                    return Some(Err(err));
                }
            }
        }
        res
    }

    #[inline]
    pub async fn next_timeout(&mut self, ms: u64) -> Option<Result<BytesMut, Error>> {
        if let Ok(res) = super::timeout(ms, self.next()).await {
            res
        } else {
            None
        }
    }

    pub fn set_key(&mut self, key: Key) {
        self.2 = Some(Encrypt::new(key));
    }

    pub fn set_key_split(
        &mut self,
        key: Key,
        is_initiator: bool,
        t: &KxTranscript,
    ) -> ResultType<()> {
        self.2 = Some(Encrypt::new_split(key, is_initiator, t)?);
        Ok(())
    }

    fn get_nonce(seqnum: u64) -> Nonce {
        let mut nonce = Nonce([0u8; secretbox::NONCEBYTES]);
        nonce.0[..std::mem::size_of_val(&seqnum)].copy_from_slice(&seqnum.to_le_bytes());
        nonce
    }
}

const DEFAULT_BACKLOG: u32 = 128;

pub async fn new_listener<T: ToSocketAddrs>(addr: T, reuse: bool) -> ResultType<TcpListener> {
    if !reuse {
        Ok(TcpListener::bind(addr).await?)
    } else {
        let addr = lookup_host(&addr)
            .await?
            .next()
            .context("could not resolve to any address")?;
        new_socket(addr, true)?
            .listen(DEFAULT_BACKLOG)
            .map_err(anyhow::Error::msg)
    }
}

pub async fn listen_any(port: u16) -> ResultType<TcpListener> {
    if let Ok(mut socket) = TcpSocket::new_v6() {
        #[cfg(unix)]
        {
            // illumos has no support for SO_REUSEPORT
            #[cfg(not(target_os = "illumos"))]
            socket.set_reuseport(true).ok();
            socket.set_reuseaddr(true).ok();
            use std::os::unix::io::{FromRawFd, IntoRawFd};
            let raw_fd = socket.into_raw_fd();
            let sock2 = unsafe { socket2::Socket::from_raw_fd(raw_fd) };
            sock2.set_only_v6(false).ok();
            socket = unsafe { TcpSocket::from_raw_fd(sock2.into_raw_fd()) };
        }
        #[cfg(windows)]
        {
            use std::os::windows::prelude::{FromRawSocket, IntoRawSocket};
            let raw_socket = socket.into_raw_socket();
            let sock2 = unsafe { socket2::Socket::from_raw_socket(raw_socket) };
            sock2.set_only_v6(false).ok();
            socket = unsafe { TcpSocket::from_raw_socket(sock2.into_raw_socket()) };
        }
        if socket
            .bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port))
            .is_ok()
        {
            if let Ok(l) = socket.listen(DEFAULT_BACKLOG) {
                return Ok(l);
            }
        }
    }
    Ok(new_socket(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        true,
    )?
    .listen(DEFAULT_BACKLOG)?)
}

impl Unpin for DynTcpStream {}

impl AsyncRead for DynTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.0), cx, buf)
    }
}

impl AsyncWrite for DynTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.0), cx)
    }
}

impl<R: AsyncRead + AsyncWrite + Unpin> TcpStreamTrait for R {}

impl Encrypt {
    pub fn new(key: Key) -> Self {
        Self(key, 0, 0, None)
    }

    /// Version 1: the initiator, the side that sent the sealed key, sends under one subkey and
    /// receives under the other; the responder the reverse.
    pub fn new_split(key: Key, is_initiator: bool, t: &KxTranscript) -> ResultType<Self> {
        let initiator = Self::derive_subkey(&key, KX_SPLIT_INITIATOR, t)?;
        let responder = Self::derive_subkey(&key, KX_SPLIT_RESPONDER, t)?;
        Ok(if is_initiator {
            Self(initiator, 0, 0, Some(responder))
        } else {
            Self(responder, 0, 0, Some(initiator))
        })
    }

    fn derive_subkey(key: &Key, direction: u8, t: &KxTranscript) -> ResultType<Key> {
        if t.initiator_pk.len() != box_::PUBLICKEYBYTES
            || t.responder_pk.len() != box_::PUBLICKEYBYTES
        {
            bail!("key exchange transcript has a public key of the wrong length");
        }
        let failed = |_| anyhow::anyhow!("key derivation failed");
        let mut h =
            generichash::State::new(Some(secretbox::KEYBYTES), Some(&key.0)).map_err(failed)?;
        for part in [
            KX_SPLIT_CONTEXT,
            &[direction],
            &t.advertised.to_le_bytes(),
            &t.picked.to_le_bytes(),
            t.initiator_pk,
            t.responder_pk,
        ] {
            h.update(part).map_err(failed)?;
        }
        let mut subkey = [0u8; secretbox::KEYBYTES];
        subkey.copy_from_slice(h.finalize().map_err(failed)?.as_ref());
        Ok(Key(subkey))
    }

    pub fn dec(&mut self, bytes: &mut BytesMut) -> Result<(), Error> {
        if bytes.len() <= 1 {
            return Ok(());
        }
        self.2 += 1;
        let nonce = FramedStream::get_nonce(self.2);
        match secretbox::open(bytes, &nonce, self.3.as_ref().unwrap_or(&self.0)) {
            Ok(res) => {
                bytes.clear();
                bytes.put_slice(&res);
                Ok(())
            }
            Err(()) => Err(Error::new(ErrorKind::Other, "decryption error")),
        }
    }

    pub fn enc(&mut self, data: &[u8]) -> Vec<u8> {
        self.1 += 1;
        let nonce = FramedStream::get_nonce(self.1);
        secretbox::seal(&data, &nonce, &self.0)
    }

    pub fn decode(
        symmetric_data: &[u8],
        their_pk_b: &[u8],
        our_sk_b: &box_::SecretKey,
    ) -> ResultType<Key> {
        if their_pk_b.len() != box_::PUBLICKEYBYTES {
            anyhow::bail!("Handshake failed: pk length {}", their_pk_b.len());
        }
        let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
        let mut pk_ = [0u8; box_::PUBLICKEYBYTES];
        pk_[..].copy_from_slice(their_pk_b);
        let their_pk_b = box_::PublicKey(pk_);
        let symmetric_key = box_::open(symmetric_data, &nonce, &their_pk_b, &our_sk_b)
            .map_err(|_| anyhow::anyhow!("Handshake failed: box decryption failure"))?;
        if symmetric_key.len() != secretbox::KEYBYTES {
            anyhow::bail!("Handshake failed: invalid secret key length from peer");
        }
        let mut key = [0u8; secretbox::KEYBYTES];
        key[..].copy_from_slice(&symmetric_key);
        Ok(Key(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    const INITIATOR_PK: [u8; 32] = [1u8; 32];
    const RESPONDER_PK: [u8; 32] = [2u8; 32];

    #[test]
    fn effective_race_ways_gates_restricted_addresses_and_clamps() {
        let remote = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert_eq!(effective_race_ways(4, None, remote("127.0.0.1:80")), 1);
        assert_eq!(effective_race_ways(4, None, remote("10.0.0.1:80")), 1);
        assert_eq!(effective_race_ways(4, None, remote("100.64.0.1:80")), 1);
        assert_eq!(
            effective_race_ways(4, None, remote("100.127.255.255:80")),
            1
        );
        assert_eq!(effective_race_ways(4, None, remote("100.63.255.255:80")), 4);
        assert_eq!(effective_race_ways(4, None, remote("100.128.0.1:80")), 4);
        assert_eq!(effective_race_ways(4, None, remote("172.16.1.1:80")), 1);
        assert_eq!(effective_race_ways(4, None, remote("172.31.255.255:80")), 1);
        assert_eq!(effective_race_ways(4, None, remote("172.15.1.1:80")), 4);
        assert_eq!(effective_race_ways(4, None, remote("172.32.1.1:80")), 4);
        assert_eq!(effective_race_ways(4, None, remote("192.168.1.1:80")), 1);
        assert_eq!(effective_race_ways(4, None, remote("169.254.1.1:80")), 1);
        assert_eq!(effective_race_ways(4, None, remote("0.0.0.0:80")), 1);
        assert_eq!(effective_race_ways(4, None, remote("[fc00::1]:80")), 1);
        assert_eq!(effective_race_ways(4, None, remote("[fe80::1]:80")), 1);
        assert_eq!(
            effective_race_ways(4, None, remote("[::ffff:10.0.0.1]:80")),
            1
        );
        assert_eq!(
            effective_race_ways(4, None, remote("[::ffff:100.64.0.1]:80")),
            1
        );
        assert_eq!(
            effective_race_ways(4, None, remote("[::ffff:100.127.255.255]:80")),
            1
        );
        assert_eq!(
            effective_race_ways(4, None, remote("[::ffff:100.128.0.1]:80")),
            4
        );
        assert_eq!(
            effective_race_ways(4, None, remote("[::ffff:192.168.1.1]:80")),
            1
        );
        assert_eq!(
            effective_race_ways(4, None, remote("[::ffff:127.0.0.1]:80")),
            1
        );
        assert_eq!(
            effective_race_ways(4, None, remote("[::ffff:169.254.1.1]:80")),
            1
        );
        assert_eq!(
            effective_race_ways(4, None, remote("[::ffff:0.0.0.0]:80")),
            1
        );
        assert_eq!(effective_race_ways(4, None, remote("[::]:80")), 1);
        assert_eq!(effective_race_ways(4, None, remote("[2001:db8::1]:80")), 4);
        assert_eq!(effective_race_ways(20, None, remote("192.0.2.1:80")), 8);
        assert_eq!(effective_race_ways(0, None, remote("192.0.2.1:80")), 1);
        assert_eq!(
            effective_race_ways(5, Some(remote("0.0.0.0:0")), remote("192.0.2.1:80")),
            1
        );
    }

    #[tokio::test]
    async fn tcp_race_keeps_one_winner_and_closes_unwritten_losers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = listener.local_addr().unwrap();
        let (winner, stat) = connect_race(remote, None, 3, 2_000).await.unwrap();
        let winner_port = winner.local_addr().unwrap().port();
        // Only the winner is guaranteed to complete the handshake before losers are dropped.
        let mut peers =
            vec![
                tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept())
                    .await
                    .unwrap()
                    .unwrap(),
            ];
        for _ in 1..stat.0 {
            match tokio::time::timeout(std::time::Duration::from_millis(300), listener.accept())
                .await
            {
                Ok(Ok(peer)) => peers.push(peer),
                Ok(Err(err)) => panic!("accept failed: {err}"),
                Err(_) => break,
            }
        }
        assert!(stat.0 >= 2);
        assert!(stat.1 <= 2_000);
        assert_eq!(
            peers
                .iter()
                .filter(|(_, addr)| addr.port() == winner_port)
                .count(),
            1
        );
        let peer_count = peers.len();
        let mut closed_losers = 0;
        for (mut stream, addr) in peers {
            let mut byte = [0u8; 1];
            let read = tokio::time::timeout(
                std::time::Duration::from_millis(100),
                stream.read(&mut byte),
            )
            .await;
            if addr.port() == winner_port {
                assert!(read.is_err());
            } else {
                assert_eq!(read.unwrap().unwrap(), 0);
                closed_losers += 1;
            }
        }
        assert_eq!(closed_losers, peer_count - 1);
        drop(winner);
    }

    #[cfg(not(target_os = "illumos"))]
    #[tokio::test]
    async fn tcp_race_winner_local_addr_can_be_rebound_for_hole_punching() {
        // TCP hole punching rebinds the winner's local address while it is alive
        // (via SO_REUSEPORT on Unix and SO_REUSEADDR on Windows).
        for ways in [1, 3] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let remote = listener.local_addr().unwrap();
            let (winner, _) = connect_race(remote, None, ways, 2_000).await.unwrap();
            let _accepted =
                tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let winner_local = winner.local_addr().unwrap();
            let rebound = new_socket(winner_local, true).unwrap();
            assert_eq!(rebound.local_addr().unwrap(), winner_local);
        }
    }

    #[tokio::test]
    async fn tcp_race_single_way_and_refused_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept())
                .await
                .unwrap()
                .unwrap()
        });
        let (_stream, stat) = connect_race(remote, None, 1, 2_000).await.unwrap();
        assert_eq!(stat.0, 1);
        drop(accept_task.await.unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unused = listener.local_addr().unwrap();
        drop(listener);
        assert!(connect_race(unused, None, 3, 2_000).await.is_err());
    }

    fn transcript(advertised: u32) -> KxTranscript<'static> {
        KxTranscript {
            initiator_pk: &INITIATOR_PK,
            responder_pk: &RESPONDER_PK,
            advertised,
            picked: KX_VERSION_LATEST,
        }
    }

    fn seal_and_open(a: &mut Encrypt, b: &mut Encrypt, msg: &[u8]) -> Vec<u8> {
        let sealed = a.enc(msg);
        let mut buf = BytesMut::from(&sealed[..]);
        b.dec(&mut buf).unwrap();
        assert_eq!(&buf[..], msg);
        sealed
    }

    #[test]
    fn test_v0_shares_one_key_across_directions() {
        let key = secretbox::gen_key();
        let (mut initiator, mut responder) = (Encrypt::new(key.clone()), Encrypt::new(key));
        let sent = seal_and_open(&mut initiator, &mut responder, b"hello");
        let back = seal_and_open(&mut responder, &mut initiator, b"hello");
        assert_eq!(sent, back);
    }

    // Fixed bytes: the version 0 frame is what released peers send, and the subkeys are the ones
    // hbbs's own copy of this code pins, so a change here breaks the wire, not just this test.
    #[test]
    fn test_wire_vectors() {
        let hex = |b: &[u8]| b.iter().map(|b| format!("{:02x}", b)).collect::<String>();
        let key = Key([0x11u8; 32]);
        assert_eq!(
            hex(&Encrypt::new(key.clone()).enc(b"hello")),
            "3b768f827fdcc4af555b9e42533be6611e2c333481"
        );
        let mut t = KxTranscript {
            initiator_pk: &[0x22u8; 32],
            responder_pk: &[0x33u8; 32],
            advertised: 1,
            picked: 1,
        };
        let Encrypt(send, _, _, recv) = Encrypt::new_split(key.clone(), true, &t).unwrap();
        assert_eq!(
            hex(&send.0),
            "c189ec6e1935c0751cfc85a0f075405cae507d7925bb19687caf56cbb54e0ecf"
        );
        assert_eq!(
            hex(&recv.unwrap().0),
            "8a62648e9195cb10ea900c0a24d2a166c1e982347a2dc6833c3e756bf5715d36"
        );
        // With the two versions equal, swapping their order in the derivation would go unseen.
        t.advertised = 3;
        let Encrypt(send, _, _, recv) = Encrypt::new_split(key, true, &t).unwrap();
        assert_eq!(
            hex(&send.0),
            "25b0778ae600f9731c7fa457d1cc5d40071b0aa3d34c90b53e1d5344b0e7123a"
        );
        assert_eq!(
            hex(&recv.unwrap().0),
            "5bbde0ac6a708d4cd1ff807125d79cb6030bde62f7a66b6cc1a79e31bd657756"
        );
    }

    #[test]
    fn test_split_directions_use_different_keys() {
        let key = secretbox::gen_key();
        let t = transcript(KX_VERSION_LATEST);
        let mut initiator = Encrypt::new_split(key.clone(), true, &t).unwrap();
        let mut responder = Encrypt::new_split(key.clone(), false, &t).unwrap();
        let sent = seal_and_open(&mut initiator, &mut responder, b"hello");
        let back = seal_and_open(&mut responder, &mut initiator, b"hello");
        assert_ne!(sent, back);
        // Neither direction's key is the exchanged key itself, so a version 0 peer cannot be
        // paired with a split one by accident.
        let mut v0 = Encrypt::new(key);
        let mut buf = BytesMut::from(&sent[..]);
        assert!(v0.dec(&mut buf).is_err());
    }

    #[test]
    fn test_split_roles_must_differ() {
        let key = secretbox::gen_key();
        let t = transcript(KX_VERSION_LATEST);
        let mut a = Encrypt::new_split(key.clone(), true, &t).unwrap();
        let mut b = Encrypt::new_split(key, true, &t).unwrap();
        let sealed = a.enc(b"hello");
        let mut buf = BytesMut::from(&sealed[..]);
        assert!(b.dec(&mut buf).is_err());
    }

    #[test]
    fn test_kx_version_for_picks_the_highest_shared() {
        assert_eq!(kx_version_for(0), 0);
        assert_eq!(kx_version_for(1), 1);
        assert_eq!(kx_version_for(KX_VERSION_LATEST), KX_VERSION_LATEST);
        assert_eq!(kx_version_for(KX_VERSION_LATEST + 7), KX_VERSION_LATEST);
    }

    #[test]
    fn test_split_binds_the_transcript() {
        let key = secretbox::gen_key();
        // The two sides put different advertisements into the transcript.
        let mut initiator =
            Encrypt::new_split(key.clone(), true, &transcript(KX_VERSION_LATEST + 1)).unwrap();
        let mut responder = Encrypt::new_split(key, false, &transcript(KX_VERSION_LATEST)).unwrap();
        let sealed = initiator.enc(b"hello");
        let mut buf = BytesMut::from(&sealed[..]);
        assert!(responder.dec(&mut buf).is_err());
    }

    #[test]
    fn test_split_rejects_a_short_public_key() {
        let t = KxTranscript {
            initiator_pk: &[1u8; 31],
            responder_pk: &RESPONDER_PK,
            advertised: KX_VERSION_LATEST,
            picked: KX_VERSION_LATEST,
        };
        assert!(Encrypt::new_split(secretbox::gen_key(), true, &t).is_err());
    }
}
