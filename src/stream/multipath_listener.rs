use crate::Limits;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;

use aggligator::io::TxRxBox;
use aggligator::{Cfg, Link, Listener, Server};
use bytes::BytesMut;
use futures_util::{SinkExt, StreamExt, TryStreamExt};
use std::sync::{Arc, Mutex};
use the_fourth_utils::structures::s_type;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;

use super::{PathRx, PathTx};
use crate::codec::fake_codec::{FakeCodec, FakeCodecCfg};
use crate::obfs_data::ob_s_type::{MultipathConnect, MultipathKeyAnswer};
use crate::stream::metered_stream::MeteredStream;

pub type ClientServer = Server<PathTx, PathRx, SocketAddr>;
pub type ClientListener = Listener<PathTx, PathRx, SocketAddr>;

type Accepted = (u64, Option<ClientServer>);
// A reserved key has no listener until the first path succeeds.
type Registry = Mutex<HashMap<u64, Option<Client>>>;

struct Client {
    listener: Option<ClientListener>,
    paths: Arc<tokio::sync::Mutex<ClientPaths>>,
}

struct ClientPaths {
    server: ClientServer,
    paths: Vec<Link<SocketAddr>>,
}

impl ClientPaths {
    async fn add_path(
        &mut self,
        key: u64,
        peer: SocketAddr,
        path: TxRxBox,
        max_paths: u64,
    ) -> io::Result<()> {
        if max_paths != 0 {
            self.paths.retain(|link| !link.is_disconnected());
            if self.paths.len() as u64 >= max_paths {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "client has reached its path limit",
                ));
            }
        }

        let link = self
            .server
            .add_incoming(path.tx, path.rx, peer, &key.to_be_bytes(), None)
            .await?;
        if max_paths != 0 {
            self.paths.push(link);
        }
        Ok(())
    }
}

pub struct MultiPathListener {
    listener: TcpListener,
    cfg: FakeCodecCfg,
    clients: Arc<Registry>,
    pending: JoinSet<io::Result<Accepted>>,
    limits: Limits,
    max_clients: usize,
}

impl MultiPathListener {
    pub fn new(listener: TcpListener, cfg: FakeCodecCfg) -> Self {
        Self::with_limits(listener, cfg, Limits::default())
    }

    /// Limit registered client keys. Zero prevents all new registrations.
    /// Call remove_client when a session ends to free its slot.
    pub fn with_max_clients(listener: TcpListener, cfg: FakeCodecCfg, max_clients: usize) -> Self {
        let mut result = Self::new(listener, cfg);
        result.max_clients = max_clients;
        result
    }

    pub fn with_limits(listener: TcpListener, cfg: FakeCodecCfg, limits: Limits) -> Self {
        Self {
            listener,
            max_clients: limits.max_clients,
            limits,
            cfg,
            clients: Arc::default(),
            pending: JoinSet::new(),
        }
    }

    pub async fn accept(&mut self) -> io::Result<Accepted> {
        loop {
            tokio::select! {
                result = self.pending.join_next(), if !self.pending.is_empty() => {
                    if let Some(done) = result {
                        return done.map_err(io::Error::other)?;
                    }
                }
                next = self.listener.accept(), if self.pending.len() < self.limits.pending_handshakes => {
                    let (socket, peer) = next?;
                    let clients = Arc::clone(&self.clients);
                    let cfg = self.cfg.clone();
                    let max_clients = self.max_clients;
                    let limits = self.limits.clone();
                    self.pending.spawn(async move {
                        timeout(cfg.handshake_timeout,
                            handshake_and_register(socket, peer, cfg, clients, max_clients, limits)
                        ).await?
                    });
                }
            }
        }
    }

    pub fn take_listener(&mut self, key: u64) -> Option<ClientListener> {
        self.clients
            .lock()
            .ok()?
            .get_mut(&key)?
            .as_mut()?
            .listener
            .take()
    }

    pub fn remove_client(&mut self, key: u64) {
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(clients.get(&key), Some(Some(_))) {
            clients.remove(&key);
        }
    }
}

async fn handshake_and_register(
    socket: TcpStream,
    peer: SocketAddr,
    cfg: FakeCodecCfg,
    clients: Arc<Registry>,
    max_clients: usize,
    limits: Limits,
) -> io::Result<Accepted> {
    let mut stream = MeteredStream::new(socket);
    let max_paths = cfg.max_paths_per_client;
    let mut codec = FakeCodec::with_limits(cfg, limits);
    if !codec.setup_stream(&mut stream).await {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "multipath codec handshake failed",
        ));
    }
    let mut framed = codec.into_framed(stream);
    let frame = framed.try_next().await?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "missing MultipathConnect frame",
        )
    })?;
    let key = read_key(&frame)?;
    let (tx, rx) = framed.split();
    register_path(
        &clients,
        max_clients,
        max_paths,
        key,
        peer,
        TxRxBox::new(tx, rx.map_ok(BytesMut::freeze)),
    )
    .await
}

fn read_key(frame: &[u8]) -> io::Result<Option<u64>> {
    let connect = s_type::access::<MultipathConnect>(frame)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok(connect.key.as_ref().map(|x| x.to_native()))
}

async fn register_path(
    registry: &Registry,
    max_clients: usize,
    max_paths: u64,
    requested_key: Option<u64>,
    peer: SocketAddr,
    mut path: TxRxBox,
) -> io::Result<Accepted> {
    // Look up or reserve a key under the synchronous lock. No network
    // operation or per-client lock acquisition holds the registry lock.
    let (key, existing) = {
        let mut clients = registry.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(key) = requested_key
            && let Some(entry) = clients.get(&key)
        {
            let client = entry.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::ConnectionRefused, "registration pending")
            })?;
            (key, Some(Arc::clone(&client.paths)))
        } else {
            if clients.len() >= max_clients {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "client limit reached",
                ));
            }
            let key = loop {
                let candidate = the_fourth_utils::rand::random();
                if Some(candidate) != requested_key && !clients.contains_key(&candidate) {
                    break candidate;
                }
            };
            clients.insert(key, None);
            (key, None)
        }
    };
    if let Some(paths) = existing {
        paths
            .lock()
            .await
            .add_path(key, peer, path, max_paths)
            .await?;
        let clients = registry.lock().unwrap_or_else(|e| e.into_inner());
        if !matches!(clients.get(&key), Some(Some(c)) if Arc::ptr_eq(&c.paths, &paths)) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "client removed",
            ));
        }
        return Ok((key, None));
    }

    // Drop also runs when the outer handshake timeout cancels this task.
    let reservation = scopeguard::guard(key, |key| {
        registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    });
    let answer = s_type::to_vec(&MultipathKeyAnswer::new(key))
        .ok_or_else(|| io::Error::other("could not serialize MultipathKeyAnswer"))?;
    let server = Server::new(Cfg::default());
    let listener = server.listen()?;
    let mut paths = ClientPaths {
        server: server.clone(),
        paths: Vec::new(),
    };
    path.send(answer.into()).await?;
    paths.add_path(key, peer, path, max_paths).await?;
    let client = Client {
        listener: Some(listener),
        paths: Arc::new(tokio::sync::Mutex::new(paths)),
    };
    registry
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, Some(client));
    scopeguard::ScopeGuard::into_inner(reservation);
    Ok((key, Some(server)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::multipath_client;
    use aggligator::io::{IoRx, IoTx};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex, split};
    use tokio::time::{Duration, timeout};

    fn path_pair() -> (TxRxBox, TxRxBox) {
        let (local, remote) = duplex(65536);
        let packet_path = |stream| {
            let (rx, tx) = split(stream);
            TxRxBox::new(IoTx::new(tx), IoRx::new(rx))
        };
        (packet_path(local), packet_path(remote))
    }

    async fn check_path_limit(limit: u64) {
        let peer = SocketAddr::from(([127, 0, 0, 1], 1234));
        let (task, outgoing, control) = aggligator::connect(Cfg::default());
        tokio::spawn(task.run());
        let clients = Registry::default();
        let (mut local, mut remote) = path_pair();
        let accept = async {
            let requested = read_key(&local.try_next().await.unwrap().unwrap()).unwrap();
            assert_eq!(requested, None);
            let (key, _) = register_path(&clients, 1, limit, requested, peer, local)
                .await
                .unwrap();
            let mut listener = clients
                .lock()
                .unwrap()
                .get_mut(&key)
                .unwrap()
                .as_mut()
                .unwrap()
                .listener
                .take()
                .unwrap();
            let (task, channel, _) = listener.accept().await.unwrap();
            tokio::spawn(task.run());
            (key, channel)
        };
        let connect = async {
            let key = multipath_client::register(&mut remote, None, Duration::from_secs(5))
                .await
                .unwrap();
            let first = control
                .add(remote.tx, remote.rx, peer, &[], None)
                .await
                .unwrap();
            (key, first, outgoing.connect().await.unwrap())
        };
        let ((key, server_channel), (client_key, first, client_channel)) =
            tokio::join!(accept, connect);
        assert_eq!(key, client_key);
        let mut server_stream = server_channel.into_stream();
        let mut client_stream = client_channel.into_stream();

        // The listener has room for only this client. Reject a second key,
        // but allow the original client to use its remaining paths.
        for requested in [None, Some(key.wrapping_add(1))] {
            let (local, _remote) = path_pair();
            let err = register_path(&clients, 1, limit, requested, peer, local)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
            assert_eq!(clients.lock().unwrap().len(), 1);
        }

        for path_number in 2..=3 {
            if limit != 0 && path_number > limit {
                let (local, _remote) = path_pair();
                let err = register_path(&clients, 1, limit, Some(key), peer, local)
                    .await
                    .unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
                let paths = clients.lock().unwrap()[&key]
                    .as_ref()
                    .unwrap()
                    .paths
                    .clone();
                paths.lock().await.paths.last().unwrap().disconnect().await;
            }

            let (mut local, mut remote) = path_pair();
            let (registered, added) = tokio::join!(
                async {
                    let requested = read_key(&local.try_next().await.unwrap().unwrap()).unwrap();
                    assert_eq!(requested, Some(key));
                    register_path(&clients, 1, limit, requested, peer, local).await
                },
                async {
                    multipath_client::register(
                        &mut remote,
                        Some(client_key),
                        Duration::from_secs(5),
                    )
                    .await
                    .unwrap();
                    control.add(remote.tx, remote.rx, peer, &[], None).await
                },
            );
            let (registered_key, server) = registered.unwrap();
            assert_eq!(registered_key, key);
            assert!(server.is_none());
            added.unwrap();
        }

        first.disconnect().await;
        client_stream.write_all(b"ping").await.unwrap();
        client_stream.flush().await.unwrap();
        let mut message = [0; 4];
        server_stream.read_exact(&mut message).await.unwrap();
        assert_eq!(&message, b"ping");
    }

    #[tokio::test]
    async fn failed_registration_releases_slot() {
        let clients = Registry::default();
        let peer = SocketAddr::from(([127, 0, 0, 1], 1234));
        let (local, remote) = path_pair();
        drop(remote);
        assert!(
            register_path(&clients, 1, 1, None, peer, local)
                .await
                .is_err()
        );
        assert!(clients.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn rejects_excess_paths_and_reuses_a_disconnected_slot() {
        timeout(Duration::from_secs(5), check_path_limit(2))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn zero_allows_unlimited_paths() {
        timeout(Duration::from_secs(5), check_path_limit(0))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn listener_obeys_custom_pending_limit() {
        let socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        let limits = crate::MemoryLimits {
            pending_handshakes: 1,
            max_clients: 7,
            ..Default::default()
        }
        .build()
        .unwrap();
        let mut listener =
            MultiPathListener::with_limits(socket, crate::codec::fake_codec::test_config(), limits);
        assert_eq!(listener.max_clients, 7);
        let first = TcpStream::connect(addr).await.unwrap();
        let _second = TcpStream::connect(addr).await.unwrap();
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        assert_eq!(listener.pending.len(), 1);
        drop(first);
        let error = timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn idle_peer_does_not_block_another_handshake() {
        let socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        let cfg = crate::codec::fake_codec::test_config();
        let mut listener = MultiPathListener::new(socket, cfg);
        let _idle = TcpStream::connect(addr).await.unwrap();
        let mut second = TcpStream::connect(addr).await.unwrap();
        second.shutdown().await.unwrap();
        let err = timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(listener.pending.len(), 1);
    }

    #[tokio::test]
    async fn cancelled_registration_releases_slot() {
        let clients = Registry::default();
        let (local, _idle) = path_pair();
        let peer = SocketAddr::from(([127, 0, 0, 1], 1234));
        assert!(
            timeout(
                Duration::from_millis(20),
                register_path(&clients, 1, 1, None, peer, local)
            )
            .await
            .is_err()
        );
        assert!(clients.lock().unwrap().is_empty());
    }
}
