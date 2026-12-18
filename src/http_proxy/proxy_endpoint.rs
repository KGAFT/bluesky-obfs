use crate::Limits;
use crate::codec::tls_codec::TlsCodec;
use crate::dbg_log;
use crate::util::io_util::{
    EndPointSideChannel, SenderSideChannel, handler_channel_with_limits, receive_message,
    send_message,
};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tokio::time::timeout;
use tokio_util::codec::Framed;

pub struct ProxyEndpoint {
    connection_task: Option<tokio::task::JoinHandle<()>>,
    stop_sig: broadcast::Sender<()>,
}

impl ProxyEndpoint {
    pub async fn new(destination: String) -> io::Result<(Self, SenderSideChannel)> {
        Self::with_limits(destination, Limits::default()).await
    }

    pub async fn with_limits(
        destination: String,
        limits: Limits,
    ) -> io::Result<(Self, SenderSideChannel)> {
        dbg_log!(
            "[FakeCodec DEBUG] starting connect to destination: {}",
            destination
        );
        let connection = match timeout(
            Duration::from_secs(10),
            TcpStream::connect(destination.clone()),
        )
        .await
        {
            Ok(res) => res,
            Err(_e) => {
                dbg_log!(
                    "[FakeCodec DEBUG] Connection to {} timed out after {}",
                    destination,
                    _e
                );
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Connection timed out",
                ));
            }
        };
        if let Err(e) = connection {
            dbg_log!(
                "[FakeCodec DEBUG] Failed to connect to destination {}: {}",
                destination,
                e
            );
            return Err(e);
        }
        dbg_log!(
            "[FakeCodec DEBUG] connected to destination: {}",
            destination
        );
        let connection = connection?;
        Self::from_connection(connection, limits)
    }

    pub async fn new_d(destination: SocketAddr) -> io::Result<(Self, SenderSideChannel)> {
        Self::new_d_with_limits(destination, Limits::default()).await
    }

    pub async fn new_d_with_limits(
        destination: SocketAddr,
        limits: Limits,
    ) -> io::Result<(Self, SenderSideChannel)> {
        Self::from_connection(TcpStream::connect(destination).await?, limits)
    }

    fn from_connection(
        connection: TcpStream,
        limits: Limits,
    ) -> io::Result<(Self, SenderSideChannel)> {
        connection.set_nodelay(true)?;
        let channel = handler_channel_with_limits(&limits);
        let stop_sig = broadcast::channel(1);
        let connection_task = tokio::task::spawn(async move {
            endpoint_main(connection, channel.0, stop_sig.1).await;
        });
        Ok((
            Self {
                connection_task: Some(connection_task),
                stop_sig: stop_sig.0,
            },
            channel.1,
        ))
    }

    pub async fn join_endpoint(&mut self) {
        if let Some(handle) = self.connection_task.take() {
            let _ = handle.await;
        }
    }

    pub async fn stop_endpoint(&mut self) {
        let _ = self.stop_sig.send(());
    }

    pub async fn abort_endpoint(&mut self) {
        self.stop_endpoint().await;
        if let Some(handle) = self.connection_task.take() {
            handle.abort()
        }
    }
}

impl Drop for ProxyEndpoint {
    fn drop(&mut self) {
        let _ = self.stop_sig.send(());
    }
}

pub async fn endpoint_main(
    connect: TcpStream,
    channel: EndPointSideChannel,
    mut stop_sig: broadcast::Receiver<()>,
) {
    let tx = channel.from_endpoint_snd;
    let mut rx = channel.to_endpoint_rcv;
    let mut connect = Framed::new(connect, TlsCodec::new());
    loop {
        tokio::select! {
                 _ = stop_sig.recv() => return,
                read = receive_message(&mut connect)=> {
                match read {
                    Ok(res) => {
                        match res {
                            Some(data) => {
                                if tx.send(data.freeze()).await.is_err(){
                                    return
                                }
                            }
                            None => {}
                        }
                    }
                    Err(disconnect) => {
                        if disconnect{
                             dbg_log!("Client disconnected");
                            return;
                        }
                    }
                }

            }
                data = rx.recv() => {
                    match data {
                        Some(data) => {
                            if send_message(&mut connect, data).await.is_err() {
                                return;
                            }
                        }
                        None => return,
                    }
                }


        }
    }
}
