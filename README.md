# bluesky-obfs

Make any `TcpStream` wrapped in a tokio `Framed` look like a legitimate HTTPS connection to a website of your choice.

> [!WARNING]
> A server running this codec acts as a reverse proxy to the website it emulates (the *cover site*). Anyone who connects without authenticating is relayed to the real cover site. The optional rate limiter (`FakeCodecRateLimiterCfg`) keeps one connection from pushing too much traffic through the cover site. Even so, I recommend you also implement a blacklist for clients that fail the handshake repeatedly. `setup_stream` returns `false` on every failed handshake, so that's a natural place to count failures.

## How it works

1. **Cover handshake.** The client uses an HTTP client that can reproduce the TLS fingerprints of many real browsers [`wreq`](https://crates.io/crates/wreq). 
It makes a real browser request (Firefox fingerprint by default) to the cover site, e.g. `https://www.google.com/`. 
The request goes through a local setup proxy and then over the TCP connection to the obfs server.
The server relays the TLS session to the real cover site. Passive observers and active probers therefore see a real TLS handshake with a real certificate.
2. **Injected authentication.** While the cover session runs, `Spake2Injector` inserts messages into the TLS application-data records: `ClientHello`/`ClientBegin` from the client and `ServerHello`/`ServerBegin` from the server.
They are encrypted with a key derived from a shared *public password*, and they carry:
   - a SPAKE2 password-authenticated key exchange, using a per-client login and password from a credential provider;
   - key-confirmation tags bound to a transcript of the whole handshake;
   - a timestamp and nonce. The server's `ReplayGuard` uses them to reject replayed hellos.

   If a peer does not authenticate, the server stays in cover mode and keeps relaying to the real site, so a probe sees the same behaviour as from the real site.
3. **Codec.** Once SPAKE2 completes, both sides derive session keys from the shared secret and the transcript. `FakeCodec` then works as a `tokio_util` `Encoder`/`Decoder`: each payload is AEAD-sealed, padded, and framed as a TLS application-data record.
4. **Shaping.** Record sizes come from a `ConnectionPattern` captured from real traffic to the cover site, with random padding when no captured size is close enough. `DelayGenerator` adds random delays during the handshake. On the server, an optional rate limiter (`FakeCodecRateLimiterCfg`) bounds how far a client's traffic can drift from the pattern.


The crate is a library named `bsobfs`.

### Features

| Feature         | Default | Description |
|-----------------|---------|-------------|
| `debug-logging` | off     | Turns on `dbg_log!` output on the connection path. Leave it off in production: a release build writes nothing to stderr about connections. |

```sh
cargo build --features debug-logging
```

## Traffic patterns

`PatternStore::load_or_capture` returns `io::Result<PatternPair>`. It checks both cache files against the destination, URL and browser profile. A missing, old, mismatched or oversized file triggers a fresh capture through a local proxy on port `9999`. Capture has a 30-second deadline and a default response limit of 8 MiB. The client handshake uses the same response limit.

Keep `cli_pattern.bin` and `serv_pattern.bin` together. Each file has a default 4 MiB limit and contains a format version, configuration hash and generation ID. Both temporary files are written before either destination is replaced. An interrupted or concurrent update can leave mismatched generations, which readers reject. Changes to the browser library's profile representation can also cause a cache miss.

Use `save(&pair).await?` and `load().await` for manual storage. Manual saves have no capture configuration, so automatic capture will refresh them. Calls to `ConnectionPattern::insert_packet`, the random padding fallback and padded container constructors now return `Result`. Propagate sizing errors with `?`. Use `0..1` for zero padding.

## Using the library

### Single TCP connection with manual setup

Use `FakeCodec` directly when your application sends and receives individual frames. On the client, connect a `TcpStream` to the server. On the server, accept a `TcpStream` from a `TcpListener`. Each side then runs the same setup with its own `FakeCodecCfg`.

```rust
use bsobfs::codec::fake_codec::{FakeCodec, FakeCodecCfg};
use std::io;
use tokio::net::TcpStream;
use tokio_util::codec::Framed;

async fn handshake(mut tcp: TcpStream, cfg: FakeCodecCfg) -> io::Result<Framed<TcpStream, FakeCodec>> {
    let mut codec = FakeCodec::new(cfg);
    if !codec.setup_stream(&mut tcp).await {
        return Err(io::Error::other("codec handshake failed"));
    }
    Ok(Framed::new(tcp, codec))
}
```

The returned `Framed` sends `Bytes` with `SinkExt::send` and receives `BytesMut` with `TryStreamExt::try_next`. The runnable proxy examples use this API. [Client](examples/client.rs) · [Server](examples/server.rs)

### Multipath connections

`MultipathClient` presents one ordered Tokio `AsyncRead`/`AsyncWrite` byte stream over one or more authenticated TCP connections to the same `MultiPathListener`. Use the multipath API on both ends. The target passed to `connect` is your server's address. The cover site (for example, `https://example.com/`) belongs in `FakeCodecCfg` and is used during each path's handshake.

#### Client

This client starts with one path and can grow to three as it sends data. It expects the echo server below.

```rust
use bsobfs::codec::fake_codec::FakeCodecCfg;
use bsobfs::stream::multipath_client::{MultipathClient, PathScalingStrategy};
use std::{io, net::SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn ping(server: SocketAddr, mut cfg: FakeCodecCfg) -> io::Result<()> {
    cfg.max_paths_per_client = 3;
    cfg.path_scaling_strategy = PathScalingStrategy::ConstantScalingToMaxOfServer(100..500);
    let mut stream = MultipathClient::connect(server, cfg).await?;

    stream.write_all(b"ping").await?;
    stream.flush().await?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await?;
    assert_eq!(&reply, b"ping");
    stream.shutdown().await
}
```

Each successful nonempty uplink write checks the scaling strategy, including vectored writes. When a check calls for another path, the client picks a delay in milliseconds from the configured range (`100..500` means 100 through 499 ms). It opens the path in the background while the stream continues carrying data. Only one automatic opening can be pending at a time.

| Client strategy | When another path opens |
|-----------------|-------------------------|
| `ConstantScalingToMaxOfServer(100..500)` | A write schedules another path while the client has capacity. |
| `OnDiffBetweenTxAndRx(0.5, 100..500)` | A write schedules a path when the faster of the aggregate upload and download rates is at least 50% higher than the slower rate. One-way traffic qualifies. |
| `DoNotScale` | The application decides when to call `open_path()`. |

To open a second path manually, replace the connection setup in `ping` with the following. Both paths then carry the same stream. `open_path().await` returns a link handle on success or an error if the additional connection fails.

```rust
cfg.max_paths_per_client = 2;
cfg.path_scaling_strategy = PathScalingStrategy::DoNotScale;
let mut stream = MultipathClient::connect(server, cfg).await?;
let _second_path = stream.open_path().await?;
```

#### Server

Keep calling `MultiPathListener::accept` while sessions are active. The first path returns `(key, Some(server))`. Take the per-client listener once and run the task it yields to drive the stream. Later paths return `(key, None)` and join the existing session automatically.

```rust
use bsobfs::codec::fake_codec::FakeCodecCfg;
use bsobfs::stream::multipath_listener::{ClientListener, MultiPathListener};
use std::io;
use tokio::{io::AsyncWriteExt, net::TcpListener, task::JoinSet};

async fn echo(mut incoming: ClientListener) -> io::Result<()> {
    let (task, channel, _) = incoming.accept().await?;
    tokio::spawn(task.run());
    let (mut reader, mut writer) = tokio::io::split(channel.into_stream());
    tokio::io::copy(&mut reader, &mut writer).await?;
    writer.shutdown().await
}

async fn serve(tcp: TcpListener, mut cfg: FakeCodecCfg) -> io::Result<()> {
    cfg.max_paths_per_client = 3;
    let mut listener = MultiPathListener::new(tcp, cfg);
    let mut sessions = JoinSet::new();
    loop {
        while let Some(done) = sessions.try_join_next() {
            listener.remove_client(done?);
        }
        match listener.accept().await {
            Ok((key, Some(_))) => {
                let incoming = listener.take_listener(key).expect("new client listener");
                sessions.spawn(async move {
                    if let Err(err) = echo(incoming).await {
                        eprintln!("session {key}: {err}");
                    }
                    key
                });
            }
            Ok((_, None)) => {} // An additional path joined a running session.
            Err(err) => eprintln!("accepting path: {err}"),
        }
    }
}
```

Both peers enforce `max_paths_per_client`, counting the first path. Zero allows unlimited paths. Explicit `open_path()` calls check capacity before dialing. See the [multipath integration test](src/stream/multipath_tests.rs).

`MultiPathListener::new` accepts up to 1,024 registered clients. Use `MultiPathListener::with_max_clients(tcp, cfg, limit)` to change this value. Zero blocks new clients. Call `remove_client(key)` when a session ends to release its slot. Existing keys may add paths while the client registry is full. By default, up to 32 handshakes run concurrently, each with a single deadline through registration. Calls to `accept()` return completed results in completion order.

### Configuration

| Field | Purpose |
|-------|---------|
| `pattern` | `ConnectionPattern` for this side's outgoing traffic |
| `public_password` | 32-byte key shared by all clients of a server; protects the injected handshake messages |
| `credentials` | `CredentialsSide::Client(..)` or `CredentialsSide::Server(..)`: your credential provider |
| `target_sni` / `target_sni_connection_dest` | Cover site URL and `host:port` |
| `target_browser` | `wreq` emulation profile, e.g. `Emulation::Firefox151` |
| `setup_proxy_port` | Local port for the client's setup proxy during the handshake |
| `server_id` | Server identity mixed into SPAKE2; must match on both sides |
| `message_padding_size`, `max_adjusted_padding_derivation_percent` | Padding behaviour |
| `allowed_delays`, `long_delay_secs` | Timing jitter |
| `rate_limiter` | Optional server-side shaping limits |
| `replay_guard` | Server-side `Arc<ReplayGuard>`, shared by all connections |
| `handshake_timeout` | Upper bound on `setup_stream` |
| `max_paths_per_client` | Maximum active paths per multipath session on the server and the client's limit for manual and automatic opening. Zero means unlimited. |
| `path_scaling_strategy` | Client policy for opening additional multipath connections on uplink writes. |

Credentials come from two traits you implement:

```rust
#[async_trait]
pub trait ClientCredentialProvider: Send + Sync + 'static {
    /// Returns (login, password).
    async fn get_client_credentials(&self) -> Option<(Vec<u8>, Vec<u8>)>;
}

#[async_trait]
pub trait ServerCredentialProvider: Send + Sync + 'static {
    /// Return None for unknown logins, or if `time_in_auth_ms` is not newer
    /// than the last successful auth for this login (replay).
    async fn get_client_password(&self, client_identity: &str, time_in_auth_ms: u64) -> Option<Vec<u8>>;
}
```

A credential miss produces a SPAKE2 reply using a process-private substitute credential. The server requires a known identity and valid confirmation to authenticate. Credential providers should avoid timing differences between hits and misses. A failed SPAKE2 exchange puts the injector in `Spake2State::Failed`. Start another exchange with a fresh injector.

`ReplayGuard::new` retains up to 65,536 nonces. Use `ReplayGuard::with_capacity(window_ms, capacity)` to change that limit. The guard refuses new entries at capacity until an entry expires. It keeps a nondecreasing clock, so a large backward clock correction can temporarily prevent authentication. An enabled rate limiter requires a nonempty pattern and finite nonnegative rates.

### Memory limits

Existing constructors keep their defaults. Use [`MemoryLimits`](src/limits.rs) to override individual settings. Call `build()?` once and clone the resulting immutable `Limits` for the components that should use the same settings. Invalid capacities return `io::ErrorKind::InvalidInput`.

```rust
use bsobfs::MemoryLimits;
use bsobfs::codec::fake_codec::{FakeCodec, FakeCodecCfg};
use bsobfs::obfs_data::{pattern_store::PatternStore, replay_guard::ReplayGuard};
use std::sync::Arc;

fn configure_server(mut cfg: FakeCodecCfg) -> std::io::Result<(FakeCodec, PatternStore)> {
    let limits = MemoryLimits {
        setup_body_bytes: 512 * 1024,
        response_bytes: 4 * 1024 * 1024,
        cache_file_bytes: 2 * 1024 * 1024,
        queue_bytes: 1024 * 1024,
        queue_messages: 32,
        max_clients: 256,
        pending_handshakes: 16,
        replay_nonces: 16_384,
        ..Default::default()
    }.build()?;

    let store = PatternStore::default().with_limits(limits.clone());
    cfg.replay_guard = Some(Arc::new(ReplayGuard::with_limits(60_000, limits.clone())));
    Ok((FakeCodec::with_limits(cfg, limits), store))
}
```

| Fields | Defaults | Scope |
|---|---|---|
| `header_bytes`, `setup_body_bytes` | 16 KiB, 1 MiB | One setup request, including encoded chunk framing in the body |
| `chunk_line_bytes`, `trailer_bytes` | 8 KiB, 16 KiB | One chunk size line and the complete trailer section |
| `response_bytes` | 8 MiB | Total response body streamed during a handshake or capture |
| `cache_file_bytes`, `pattern_runs` | 4 MiB, 262,144 | One file including metadata and one direction's runs of equal packet sizes |
| `tls_hello_bytes` | 256 KiB | First reassembled Hello, including the handshake header |
| `queue_bytes`, `queue_messages` | 2 MiB, 64 | Each direction of each channel |
| `max_clients`, `pending_handshakes` | 1,024, 32 | Registered keys and concurrent handshakes per multipath listener |
| `replay_nonces` | 65,536 | Entries per replay guard |
| `sort_array_bytes`, `sort_rounds`, `sort_work_bytes` | 64 KiB, 1,024, 1 MiB | One delay's array size, iteration count and total bytes sorted |
| `concurrent_sorts` | 4 | Async sort jobs shared by all clones of the same `Limits` |

For multipath, use `MultiPathListener::with_limits(tcp, cfg, limits.clone())` or `MultipathClient::connect_with_limits(target, cfg, limits.clone()).await?`. Every new path inherits the settings. Construct a shared replay guard explicitly as above. Passing limits to a codec leaves an existing guard and its nonce history intact.

Standalone components support `ProxyInterface::with_limits`, `ProxyEndpoint::with_limits`, `ProxyEndpoint::new_d_with_limits`, `TlsRecordReassembler::with_limits`, `capture_tls_pattern_with_limits`, and `handler_channel_with_limits(&limits)`. The delay generator also provides `_with_limits` variants.

These budgets apply independently. Total process memory depends on how many connections and queues are active. A packet larger than `queue_bytes` fails immediately. Allow space for a complete TLS record and, for plain HTTP setup, the entire initial request. The setup deadline remains 10 seconds. TLS record size rules remain fixed.

## Examples

`examples/` contains a runnable server and client, configured through environment variables:

| Example | What it does |
|---------|--------------|
| `capture_pattern` | Captures (or loads) the cover site's pattern files and prints the record-size histogram |
| `server` | Accepts connections, authenticates them, and relays each tunnel to the `host:port` the client asks for |
| `client` | Connects to the server, opens a local HTTP `CONNECT` proxy for one session, and reconnects when the session ends |

```sh
# 1. Capture the pattern once, then copy cli_pattern.bin / serv_pattern.bin to both hosts
COVER_HOST=www.example.com cargo run --release --example capture_pattern

# 2. Server
LISTEN=0.0.0.0:443 PUBLIC_PASSWORD=HelloPassword \
    cargo run --release --example server

# 3. Client
SERVER=203.0.113.10:443 PUBLIC_PASSWORD=HelloPassword \
LOGIN=client PASSWORD=HelloPasswordForHandshake \
    cargo run --release --example client

# 4. Use it
curl -x http://127.0.0.1:9985 https://example.com/
```

| Variable | Used by | Default |
|----------|---------|---------|
| `COVER_HOST` | all | `www.example.com` for `server` and `client`, `www.pinterest.com` for `capture_pattern` |
| `PUBLIC_PASSWORD` | server, client | `HelloPassword` (hashed with SHA-256 into the 32-byte key) |
| `LISTEN` | server | `0.0.0.0:443` |
| `RATE_LIMIT` | server | off; `1` enables `FakeCodecRateLimiterCfg` |
| `SERVER` | client | required |
| `LOGIN` / `PASSWORD` | client | `client` / `HelloPasswordForHandshake` |
| `LOCAL_PROXY_PORT` | client | `9985` |

The examples add one convention of their own: the first tunnel message is the destination `host:port` as UTF-8. Server users are hard-coded in `InMemoryUsers` in `examples/server.rs`. Replace that with a lookup against your own store.

Limitations:

- Only TLS traffic can pass (HTTPS through `CONNECT`), because the local proxy frames TLS records.
- `ProxyInterface` accepts one client per bind, so the client serves one session at a time.
- With the rate limiter on, the server rejected a legitimate client during the handshake in local testing. That's why it's opt-in in the example.

## Tests

```sh
cargo test
```

Run `cargo test --lib stream::multipath` for the multipath client and listener tests. The end-to-end test binds the listener to `127.0.0.1:19940`, uses port `19941` for the setup proxy, and needs internet access to reach `example.com:443`.
