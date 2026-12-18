use crate::Limits;
use aggligator::{Cfg, Control, Link, alc::Stream, io::TxRxBox};
use bytes::BytesMut;
use futures_util::{SinkExt, StreamExt, TryStreamExt};
use std::io::IoSlice;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::{io, net::SocketAddr, ops::Range, time::Duration};
use the_fourth_utils::structures::s_type;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, ToSocketAddrs};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::timeout;

use super::{PathRx, PathTx, metered_stream::MeteredStream};
use crate::codec::fake_codec::{FakeCodec, FakeCodecCfg};
use crate::obfs_data::ob_s_type::{MultipathConnect, MultipathKeyAnswer};
use crate::stream::metered_stream::SpeedMeter;

#[derive(Clone)]
pub enum PathScalingStrategy {
    /// Scale when the faster direction exceeds the slower by this fraction.
    /// The range gives the delay before opening a path, in milliseconds.
    OnDiffBetweenTxAndRx(f64, Range<u64>),
    /// Schedule additional paths on uplink traffic, with a delay in milliseconds.
    ConstantScalingToMaxOfServer(Range<u64>),
    DoNotScale,
}

impl PathScalingStrategy {
    fn delay_range(&self) -> Option<&Range<u64>> {
        match self {
            Self::OnDiffBetweenTxAndRx(_, range) | Self::ConstantScalingToMaxOfServer(range) => {
                Some(range)
            }
            Self::DoNotScale => None,
        }
    }
}

pub struct MultipathClient<A> {
    stream: Stream,
    paths: Arc<Mutex<ClientPaths<A>>>,
    pending: JoinSet<()>,
}

struct ClientPaths<A> {
    target: A,
    cfg: FakeCodecCfg,
    limits: Limits,
    key: u64,
    control: Control<PathTx, PathRx, SocketAddr>,
    links: Vec<(Link<SocketAddr>, SpeedMeter)>,
}

impl<A: ToSocketAddrs + Send + Sync + 'static> MultipathClient<A> {
    pub async fn connect(target: A, cfg: FakeCodecCfg) -> io::Result<Self> {
        Self::connect_with_limits(target, cfg, Limits::default()).await
    }

    pub async fn connect_with_limits(
        target: A,
        cfg: FakeCodecCfg,
        limits: Limits,
    ) -> io::Result<Self> {
        if cfg
            .path_scaling_strategy
            .delay_range()
            .is_some_and(Range::is_empty)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty path scaling delay range",
            ));
        }
        let (peer, mut path, meter) = dial(&target, &cfg, &limits).await?;
        let key = register(&mut path, None, cfg.handshake_timeout).await?;
        Self::from_registered_path(target, cfg, limits, key, peer, path, meter).await
    }

    async fn from_registered_path(
        target: A,
        cfg: FakeCodecCfg,
        limits: Limits,
        key: u64,
        peer: SocketAddr,
        path: TxRxBox,
        meter: SpeedMeter,
    ) -> io::Result<Self> {
        let (task, outgoing, control) = aggligator::connect(Cfg::default());
        let task = scopeguard::guard(tokio::spawn(task.run()), |task| task.abort());
        let link = control.add(path.tx, path.rx, peer, &[], None).await?;
        let stream = outgoing.connect().await?.into_stream();
        drop(scopeguard::ScopeGuard::into_inner(task));

        Ok(Self {
            stream,
            paths: Arc::new(Mutex::new(ClientPaths {
                target,
                cfg,
                limits,
                key,
                control,
                links: vec![(link, meter)],
            })),
            pending: JoinSet::new(),
        })
    }

    /// Returns true if this check scheduled a path opening.
    pub fn check_if_new_path_needed(&mut self) -> bool {
        self.pending.try_join_next();
        if !self.pending.is_empty() {
            return false;
        }
        let Ok(mut paths) = self.paths.try_lock() else {
            return false;
        };
        let Some(delay) = paths.next_delay() else {
            return false;
        };
        drop(paths);

        let paths = Arc::clone(&self.paths);
        self.pending.spawn(async move {
            tokio::time::sleep(delay).await;
            let mut paths = paths.lock().await;
            if let Err(_err) = paths.open_path().await {
                crate::dbg_log!("Could not open additional multipath link: {_err}");
            }
        });
        true
    }

    pub async fn open_path(&mut self) -> io::Result<Link<SocketAddr>> {
        self.paths.lock().await.open_path().await
    }
}

impl<A: ToSocketAddrs> ClientPaths<A> {
    fn has_capacity(&mut self) -> bool {
        self.links.retain(|(link, _)| !link.is_disconnected());
        let limit = self.cfg.max_paths_per_client;
        !self.control.is_terminated() && (limit == 0 || (self.links.len() as u64) < limit)
    }

    fn next_delay(&mut self) -> Option<Duration> {
        if !self.has_capacity() {
            return None;
        }
        let strategy = &self.cfg.path_scaling_strategy;
        let range = strategy.delay_range()?;
        if let PathScalingStrategy::OnDiffBetweenTxAndRx(threshold, _) = strategy {
            let (mut tx, mut rx) = (0.0_f64, 0.0_f64);
            for (_, meter) in &self.links {
                let speed = meter.sample();
                tx += speed.upload_bytes_per_sec;
                rx += speed.download_bytes_per_sec;
            }
            // Summing both directions preserves the ratio of their averages.
            let fast = tx.max(rx);
            let slow = tx.min(rx);
            let should_scale = fast > 0.0 && fast / slow - 1.0 >= *threshold;
            if !should_scale {
                return None;
            }
        }
        Some(Duration::from_millis(the_fourth_utils::rand::random_range(
            range.clone(),
        )))
    }

    async fn open_path(&mut self) -> io::Result<Link<SocketAddr>> {
        if !self.has_capacity() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "no path capacity",
            ));
        }
        let (peer, mut path, meter) = dial(&self.target, &self.cfg, &self.limits).await?;
        register(&mut path, Some(self.key), self.cfg.handshake_timeout).await?;
        let link = self.control.add(path.tx, path.rx, peer, &[], None).await?;
        self.links.retain(|(link, _)| !link.is_disconnected());
        self.links.push((link.clone(), meter));
        Ok(link)
    }
}

impl<A> AsyncRead for MultipathClient<A> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<A: ToSocketAddrs + Send + Sync + 'static> AsyncWrite for MultipathClient<A> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // An empty aggligator packet would look like EOF to a stream reader.
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let written = ready!(Pin::new(&mut self.stream).poll_write(cx, buf))?;
        if written > 0 {
            self.check_if_new_path_needed();
        }
        Poll::Ready(Ok(written))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if bufs.iter().all(|buf| buf.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        let written = ready!(Pin::new(&mut self.stream).poll_write_vectored(cx, bufs))?;
        if written > 0 {
            self.check_if_new_path_needed();
        }
        Poll::Ready(Ok(written))
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.stream).poll_shutdown(cx))?;
        self.pending.abort_all();
        Poll::Ready(Ok(()))
    }
}

async fn dial(
    target: &impl ToSocketAddrs,
    cfg: &FakeCodecCfg,
    limits: &Limits,
) -> io::Result<(SocketAddr, TxRxBox, SpeedMeter)> {
    let socket = TcpStream::connect(target).await?;
    let peer = socket.peer_addr()?;
    socket.set_nodelay(true)?;
    let mut stream = MeteredStream::new(socket);
    let meter = stream.meter();
    let mut codec = FakeCodec::with_limits(cfg.clone(), limits.clone());
    if !codec.setup_stream(&mut stream).await {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "multipath codec handshake failed",
        ));
    }
    let (tx, rx) = codec.into_framed(stream).split();
    Ok((peer, TxRxBox::new(tx, rx.map_ok(BytesMut::freeze)), meter))
}

pub(super) async fn register(
    path: &mut TxRxBox,
    key: Option<u64>,
    handshake_timeout: Duration,
) -> io::Result<u64> {
    let request = s_type::to_vec(&MultipathConnect {
        key,
        ..Default::default()
    })
    .ok_or_else(|| io::Error::other("could not serialize MultipathConnect"))?;
    timeout(handshake_timeout, async {
        path.send(request.into()).await?;
        if let Some(key) = key {
            return Ok(key);
        }
        let frame = path.try_next().await?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "missing MultipathKeyAnswer frame",
            )
        })?;
        let answer = s_type::access::<MultipathKeyAnswer>(&frame)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        Ok(answer.key.to_native())
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::fake_codec::CredentialsSide;
    use crate::tests::TestClientCredProvider;
    use aggligator::{
        Server,
        io::{IoRx, IoTx},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex, split};
    use tokio::net::TcpListener;
    use tokio::time::Instant;
    use wreq::IntoEmulation;

    #[tokio::test]
    async fn uplink_writes_schedule_one_delayed_dial_and_retry_after_failure() {
        timeout(Duration::from_secs(5), check_uplink_scaling())
            .await
            .unwrap();
    }

    async fn check_uplink_scaling() {
        let target = SocketAddr::from(([127, 0, 0, 1], 19942));
        let dials = TcpListener::bind(target).await.unwrap();
        let cfg = FakeCodecCfg {
            pattern: Default::default(),
            public_password: vec![],
            credentials: CredentialsSide::Client(Arc::new(TestClientCredProvider {})),
            target_sni: "https://example.com/".into(),
            target_sni_connection_dest: "example.com:443".into(),
            // Keep this port occupied so additional dials fail their handshake locally.
            setup_proxy_port: target.port(),
            target_browser: wreq_util::Emulation::Firefox151.into_emulation(),
            message_padding_size: 1..2,
            server_id: vec![],
            rate_limiter: None,
            max_adjusted_padding_derivation_percent: 0.0,
            allowed_delays: vec![],
            long_delay_secs: 1..2,
            replay_guard: None,
            handshake_timeout: Duration::from_secs(1),
            max_paths_per_client: 0,
            path_scaling_strategy: PathScalingStrategy::ConstantScalingToMaxOfServer(40..41),
        };
        let (local, remote) = duplex(65536);
        let local = MeteredStream::new(local);
        let meter = local.meter();
        let (rx, tx) = split(local);
        let path = TxRxBox::new(IoTx::new(tx), IoRx::new(rx));
        let connect = MultipathClient::from_registered_path(
            target,
            cfg,
            Limits::default(),
            123,
            target,
            path,
            meter,
        );
        let accept = async {
            let server = Server::new(Cfg::default());
            let mut listener = server.listen().unwrap();
            let (rx, tx) = split(remote);
            server
                .add_incoming_io(rx, tx, target, &[], None)
                .await
                .unwrap();
            let (task, channel, _) = listener.accept().await.unwrap();
            tokio::spawn(task.run());
            channel.into_stream()
        };
        let (client, mut server) = tokio::join!(connect, accept);
        let mut client = client.unwrap();

        server.write_all(b"r").await.unwrap();
        server.flush().await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'r');
        assert_eq!(client.write(&[]).await.unwrap(), 0);
        assert_eq!(
            client.write_vectored(&[IoSlice::new(&[])]).await.unwrap(),
            0
        );
        client.flush().await.unwrap();
        assert!(client.pending.is_empty());

        let start = Instant::now();
        client.write_all(b"a").await.unwrap();
        assert_eq!(client.pending.len(), 1);
        client.write_all(b"b").await.unwrap();
        assert_eq!(client.pending.len(), 1);
        client.flush().await.unwrap();
        let mut bytes = [0; 2];
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ab");
        dials.accept().await.unwrap();
        assert!(start.elapsed() >= Duration::from_millis(40));
        client.pending.join_next().await.unwrap().unwrap();

        assert!(client.is_write_vectored());
        let slices = [IoSlice::new(b"c"), IoSlice::new(b"d")];
        assert_eq!(client.write_vectored(&slices).await.unwrap(), 2);
        assert_eq!(client.pending.len(), 1);
        dials.accept().await.unwrap();
        client.pending.join_next().await.unwrap().unwrap();
        client.flush().await.unwrap();
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"cd");

        client.paths.lock().await.cfg.max_paths_per_client = 1;
        assert_eq!(
            client.open_path().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused
        );
        assert!(
            timeout(Duration::from_millis(30), dials.accept())
                .await
                .is_err()
        );
        client.write_all(b"e").await.unwrap();
        assert!(client.pending.is_empty());
        client.shutdown().await.unwrap();
        let mut remaining = Vec::new();
        server.read_to_end(&mut remaining).await.unwrap();
        assert_eq!(remaining, b"e");
    }
}
