use super::{
    multipath_client::{MultipathClient, PathScalingStrategy},
    multipath_listener::MultiPathListener,
};
use crate::codec::fake_codec::{CredentialsSide, FakeCodecCfg};
use crate::tests::{TestClientCredProvider, TestServerCredProvider};
use std::{
    io::{self, IoSlice},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{Instant, timeout},
};
use wreq::IntoEmulation;

#[tokio::test]
async fn delayed_path_joins_listener_and_survives_first_path_disconnect() {
    timeout(Duration::from_secs(100), exercise_listener())
        .await
        .expect("multipath exchange timed out");
}

async fn exercise_listener() {
    let addr = ("127.0.0.1", 19940);
    let tcp = TcpListener::bind(addr).await.unwrap();

    let client_cfg = FakeCodecCfg {
        pattern: Default::default(),
        credentials: CredentialsSide::Client(Arc::new(TestClientCredProvider {})),
        public_password: vec![42; 32],
        server_id: b"multipath-test".to_vec(),
        target_sni: "https://example.com/".into(),
        target_sni_connection_dest: "example.com:443".into(),
        target_browser: wreq_util::Emulation::Firefox151.into_emulation(),
        setup_proxy_port: 19941,
        message_padding_size: 4..16,
        rate_limiter: None,
        max_adjusted_padding_derivation_percent: 0.0,
        allowed_delays: vec![],
        long_delay_secs: 1..2,
        replay_guard: None,
        handshake_timeout: Duration::from_secs(30),
        max_paths_per_client: 2,
        path_scaling_strategy: PathScalingStrategy::ConstantScalingToMaxOfServer(40..41),
    };
    let server_cfg = FakeCodecCfg {
        credentials: CredentialsSide::Server(Arc::new(TestServerCredProvider {})),
        path_scaling_strategy: PathScalingStrategy::DoNotScale,
        ..client_cfg.clone()
    };
    let mut listener = MultiPathListener::new(tcp, server_cfg);
    let accept = async {
        let (key, server) = listener.accept().await.unwrap();
        assert!(server.is_some());
        let mut incoming = listener.take_listener(key).unwrap();
        let (task, channel, control) = incoming.accept().await.unwrap();
        tokio::spawn(task.run());
        (key, channel.into_stream(), control)
    };
    let (client, (key, mut peer, control)) =
        tokio::join!(MultipathClient::connect(addr, client_cfg), accept);
    let mut client = client.unwrap();
    let first = control.links().pop().unwrap();
    let start = Instant::now();
    let bufs = [IoSlice::new(b"pi"), IoSlice::new(b"ng")];
    assert_eq!(client.write_vectored(&bufs).await.unwrap(), 4);
    client.flush().await.unwrap();
    let mut received = [0; 4];
    peer.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"ping");
    let (joined, server) = listener.accept().await.unwrap();
    assert_eq!(joined, key);
    assert!(server.is_none());
    assert!(start.elapsed() >= Duration::from_millis(40));

    let (refused, extra) = tokio::join!(listener.accept(), client.open_path());
    assert_eq!(
        refused.unwrap_err().kind(),
        io::ErrorKind::ConnectionRefused
    );
    assert!(extra.is_err());

    first.disconnect().await;
    client.write_all(b"next").await.unwrap();
    client.flush().await.unwrap();
    peer.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"next");
    peer.write_all(b"pong").await.unwrap();
    peer.flush().await.unwrap();
    client.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"pong");
}
