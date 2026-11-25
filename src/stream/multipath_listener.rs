use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;

use aggligator::io::TxRxBox;
use aggligator::{Cfg, Link, Listener, Server};
use bytes::BytesMut;
use futures_util::{SinkExt, StreamExt, TryStreamExt};
use the_fourth_utils::structures::s_type;
use tokio::net::TcpListener;

use super::{PathRx, PathTx};
use crate::codec::fake_codec::{FakeCodec, FakeCodecCfg};
use crate::obfs_data::ob_s_type::{MultipathConnect, MultipathKeyAnswer};
use crate::stream::metered_stream::MeteredStream;

pub type ClientServer = Server<PathTx, PathRx, SocketAddr>;
pub type ClientListener = Listener<PathTx, PathRx, SocketAddr>;

struct Client {
    server: ClientServer,
    listener: Option<ClientListener>,
    paths: Vec<Link<SocketAddr>>,
}

impl Client {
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
    clients: HashMap<u64, Client>,
}

impl MultiPathListener {
    pub fn new(listener: TcpListener, cfg: FakeCodecCfg) -> Self {
        Self {
            listener,
            cfg,
            clients: HashMap::new(),
        }
    }

    pub async fn accept(&mut self) -> io::Result<(u64, Option<ClientServer>)> {
        let (socket, peer) = self.listener.accept().await?;
        let mut stream = MeteredStream::new(socket);
        let mut codec = FakeCodec::new(self.cfg.clone());
        if !codec.setup_stream(&mut stream).await {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "multipath codec handshake failed",
            ));
        }

        let mut framed = codec.into_framed(stream);
        let frame = tokio::time::timeout(self.cfg.handshake_timeout, framed.try_next())
            .await??
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "missing MultipathConnect frame",
                )
            })?;
        let key = read_key(&frame)?;
        let (tx, rx) = framed.split();

        register_path(
            &mut self.clients,
            self.cfg.max_paths_per_client,
            key,
            peer,
            TxRxBox::new(tx, rx.map_ok(BytesMut::freeze)),
        )
        .await
    }

    pub fn take_listener(&mut self, key: u64) -> Option<ClientListener> {
        self.clients.get_mut(&key)?.listener.take()
    }

    pub fn remove_client(&mut self, key: u64) {
        self.clients.remove(&key);
    }
}

fn read_key(frame: &[u8]) -> io::Result<Option<u64>> {
    let connect = s_type::access::<MultipathConnect>(frame)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok(connect.key.as_ref().map(|x| x.to_native()))
}

async fn register_path(
    clients: &mut HashMap<u64, Client>,
    max_paths: u64,
    requested_key: Option<u64>,
    peer: SocketAddr,
    mut path: TxRxBox,
) -> io::Result<(u64, Option<ClientServer>)> {
    if let Some(key) = requested_key
        && let Some(client) = clients.get_mut(&key)
    {
        client.add_path(key, peer, path, max_paths).await?;
        return Ok((key, None));
    }

    let key = loop {
        let candidate = the_fourth_utils::rand::random();
        if Some(candidate) != requested_key && !clients.contains_key(&candidate) {
            break candidate;
        }
    };
    let answer = s_type::to_vec(&MultipathKeyAnswer::new(key))
        .ok_or_else(|| io::Error::other("could not serialize MultipathKeyAnswer"))?;
    let server = Server::new(Cfg::default());
    let listener = server.listen()?;
    let entry = clients.entry(key).insert_entry(Client {
        server: server.clone(),
        listener: Some(listener),
        paths: Vec::new(),
    });
    let mut registration = scopeguard::guard(entry, |entry| {
        entry.remove();
    });
    path.send(answer.into()).await?;
    registration
        .get_mut()
        .add_path(key, peer, path, max_paths)
        .await?;
    scopeguard::ScopeGuard::into_inner(registration);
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
        let mut clients = HashMap::new();
        let (mut local, mut remote) = path_pair();
        let accept = async {
            let requested = read_key(&local.try_next().await.unwrap().unwrap()).unwrap();
            assert_eq!(requested, None);
            let (key, _) = register_path(&mut clients, limit, requested, peer, local)
                .await
                .unwrap();
            let mut listener = clients.get_mut(&key).unwrap().listener.take().unwrap();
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

        for path_number in 2..=3 {
            if limit != 0 && path_number > limit {
                let (local, _remote) = path_pair();
                let err = register_path(&mut clients, limit, Some(key), peer, local)
                    .await
                    .unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
                clients[&key].paths.last().unwrap().disconnect().await;
            }

            let (mut local, mut remote) = path_pair();
            let (registered, added) = tokio::join!(
                async {
                    let requested = read_key(&local.try_next().await.unwrap().unwrap()).unwrap();
                    assert_eq!(requested, Some(key));
                    register_path(&mut clients, limit, requested, peer, local).await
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
}
