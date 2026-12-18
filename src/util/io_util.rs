use crate::Limits;
use futures_util::{SinkExt, Stream, StreamExt};
use std::io;
use std::sync::Arc;
use the_fourth_utils::codec::codec_trait::TfCodec;
use the_fourth_utils::futures_util::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::error::SendError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::sync::{broadcast, mpsc};
use tokio_util::bytes::{Bytes, BytesMut};
use tokio_util::codec::Framed;

type Queued = (Bytes, OwnedSemaphorePermit);

#[derive(Clone)]
pub struct PacketSender {
    tx: mpsc::Sender<Queued>,
    budget: Arc<Semaphore>,
    max_bytes: usize,
}

impl PacketSender {
    /// Returns the original packet on closure or if it exceeds the queue budget.
    pub async fn send(&self, data: Bytes) -> Result<(), SendError<Bytes>> {
        if data.len() > self.max_bytes {
            return Err(SendError(data));
        }
        let permit = tokio::select! {
            _ = self.tx.closed() => return Err(SendError(data)),
            p = self.budget.clone().acquire_many_owned(data.len() as u32) => {
                let Ok(p) = p else { return Err(SendError(data)) };
                p
            }
        };
        self.tx
            .send((data, permit))
            .await
            .map_err(|e| SendError(e.0.0))
    }
}

pub struct PacketReceiver(mpsc::Receiver<Queued>);

impl PacketReceiver {
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.0.recv().await.map(|(data, _)| data)
    }
}

fn packet_queue(limits: &Limits) -> (PacketSender, PacketReceiver) {
    let (tx, rx) = mpsc::channel(limits.queue_messages);
    (
        PacketSender {
            tx,
            budget: Arc::new(Semaphore::new(limits.queue_bytes)),
            max_bytes: limits.queue_bytes,
        },
        PacketReceiver(rx),
    )
}

pub struct EndPointSideChannel {
    pub from_endpoint_snd: PacketSender,
    pub to_endpoint_rcv: PacketReceiver,
}

pub struct SenderSideChannel {
    pub to_endpoint_snd: PacketSender,
    pub from_endpoint_rcv: PacketReceiver,
}

pub fn handler_channel() -> (EndPointSideChannel, SenderSideChannel) {
    handler_channel_with_limits(&Limits::default())
}

pub fn handler_channel_with_limits(limits: &Limits) -> (EndPointSideChannel, SenderSideChannel) {
    let (from_endpoint_snd, from_endpoint_rcv) = packet_queue(limits);
    let (to_endpoint_snd, to_endpoint_rcv) = packet_queue(limits);
    (
        EndPointSideChannel {
            from_endpoint_snd,
            to_endpoint_rcv,
        },
        SenderSideChannel {
            to_endpoint_snd,
            from_endpoint_rcv,
        },
    )
}

pub type PacketAnalyzeFuture<'a> = BoxFuture<'a, ()>;

pub type PacketAnalyzeFn<A> = for<'a> fn(Option<Arc<A>>, &'a [u8]) -> PacketAnalyzeFuture<'a>;

async fn forward<A>(
    mut rx: PacketReceiver,
    tx: PacketSender,
    callback: Option<PacketAnalyzeFn<A>>,
    data: Option<Arc<A>>,
) {
    while let Some(packet) = rx.recv().await {
        if let Some(analyze) = callback {
            analyze(data.clone(), &packet).await;
        }
        if tx.send(packet).await.is_err() {
            break;
        }
    }
}

/// Each direction retains packet order. A shutdown or either direction
/// completing cancels both pumps, including pending sends and callbacks.
pub async fn hardwire_proxy_to_endpoint<A>(
    proxy_channel: SenderSideChannel,
    endpoint_channel: SenderSideChannel,
    mut stop_sig: broadcast::Receiver<()>,
    on_client_packet: Option<PacketAnalyzeFn<A>>,
    on_server_packet: Option<PacketAnalyzeFn<A>>,
    app_data_client: Option<Arc<A>>,
    app_data_server: Option<Arc<A>>,
) {
    tokio::select! {
        _ = stop_sig.recv() => {}
        _ = forward(proxy_channel.from_endpoint_rcv, endpoint_channel.to_endpoint_snd, on_client_packet, app_data_client) => {}
        _ = forward(endpoint_channel.from_endpoint_rcv, proxy_channel.to_endpoint_snd, on_server_packet, app_data_server) => {}
    }
}

pub async fn send_message<T, C: TfCodec>(
    stream: &mut Framed<T, C>,
    message: Bytes,
) -> Result<(), io::Error>
where
    T: AsyncWrite + Unpin,
{
    stream.send(message).await
}

pub async fn receive_message<T, C: TfCodec>(
    stream: &mut Framed<T, C>,
) -> Result<Option<BytesMut>, bool>
where
    T: AsyncRead + Unpin,
{
    match stream.next().await {
        Some(data) => match data {
            Ok(data) => Ok(Some(data)),
            Err(e) => match e.kind() {
                std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof => {
                    eprintln!("Client  disconnected");
                    Err(true)
                }
                std::io::ErrorKind::InvalidData => {
                    eprintln!("Frame exceeded maximum size {}", e);
                    Err(false)
                }
                _ => {
                    eprintln!("IO error reading frame: {}", e);
                    Err(false)
                }
            },
        },
        None => Err(true),
    }
}
/// Consume a cover response without retaining its body.
pub(crate) async fn drain_response(response: wreq::Response, limits: &Limits) -> io::Result<()> {
    drain_chunks(
        response.bytes_stream().map(|r| r.map_err(io::Error::other)),
        limits.response_bytes,
    )
    .await
}

async fn drain_chunks(
    stream: impl Stream<Item = io::Result<Bytes>>,
    mut remaining: usize,
) -> io::Result<()> {
    tokio::pin!(stream);
    while let Some(chunk) = stream.next().await {
        remaining = remaining.checked_sub(chunk?.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "cover response too large")
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod response_tests {
    use super::*;
    use futures_util::stream;

    #[tokio::test]
    async fn applies_one_budget_across_chunks_and_propagates_errors() {
        let chunks =
            || stream::iter([Ok(Bytes::from_static(b"ab")), Ok(Bytes::from_static(b"cd"))]);
        drain_chunks(chunks(), 4).await.unwrap();
        assert_eq!(
            drain_chunks(chunks(), 3).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let failed = stream::iter([Err(io::Error::from(io::ErrorKind::UnexpectedEof))]);
        assert_eq!(
            drain_chunks(failed, 4).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}

#[tokio::test]
async fn queue_releases_byte_budget_and_rejects_oversize() {
    let limits = crate::MemoryLimits {
        queue_bytes: 8,
        queue_messages: 1,
        ..Default::default()
    }
    .build()
    .unwrap();
    let (tx, mut rx) = packet_queue(&limits);
    assert_eq!(tx.tx.max_capacity(), 1);
    assert!(
        tx.send(Bytes::from(vec![0; limits.queue_bytes + 1]))
            .await
            .is_err()
    );
    tx.send(Bytes::from(vec![0; limits.queue_bytes]))
        .await
        .unwrap();
    let second = tx.send(Bytes::from_static(b"x"));
    tokio::pin!(second);
    assert!(futures_util::poll!(&mut second).is_pending());
    assert_eq!(rx.recv().await.unwrap().len(), limits.queue_bytes);
    second.await.unwrap();
    assert_eq!(rx.recv().await.unwrap(), b"x"[..]);
}

#[tokio::test]
async fn full_queue_does_not_block_reverse_traffic_or_shutdown() {
    use tokio::time::{Duration, timeout};
    let limits = Limits::default();
    let (mut client, proxy) = handler_channel();
    let (server, endpoint) = handler_channel();
    let (stop, rx) = broadcast::channel(1);
    endpoint
        .to_endpoint_snd
        .send(Bytes::from(vec![0; limits.queue_bytes]))
        .await
        .unwrap();
    client
        .from_endpoint_snd
        .send(Bytes::from_static(b"blocked"))
        .await
        .unwrap();
    let bridge = hardwire_proxy_to_endpoint::<()>(proxy, endpoint, rx, None, None, None, None);
    tokio::pin!(bridge);
    assert!(futures_util::poll!(&mut bridge).is_pending());
    server
        .from_endpoint_snd
        .send(Bytes::from_static(b"reply"))
        .await
        .unwrap();
    let check = async {
        tokio::select! {
            _ = &mut bridge => panic!("early exit"),
            reply = client.to_endpoint_rcv.recv() => assert_eq!(reply.unwrap(), b"reply"[..]),
        }
        stop.send(()).unwrap();
        bridge.await;
    };
    timeout(Duration::from_secs(1), check).await.unwrap();
}
