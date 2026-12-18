use crate::Limits;
use crate::codec::tls_codec::TLS_HEADER_LEN;
use crate::http_proxy::proxy_endpoint::ProxyEndpoint;
use crate::http_proxy::proxy_interface::ProxyInterface;
use crate::obfs_data::strategy::{ConnectionPattern, UsedPacketSize};
use crate::util::tls_inspector::{TlsDirection, TlsRecordReassembler};

use crate::util::io_util::{PacketAnalyzeFuture, drain_response, hardwire_proxy_to_endpoint};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::NamedTempFile;
use the_fourth_utils::rkyv;
use the_fourth_utils::sha2::{Digest, Sha256};
use the_fourth_utils::structures::s_type;
use tls_parser::TlsRecordType;
use tokio::fs;
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, broadcast};
use wreq::{Client, Emulation, Proxy};

const CAPTURE_PROXY_PORT: u16 = 9999;

const DEFAULT_CLIENT_PATTERN_PATH: &str = "cli_pattern.bin";
const DEFAULT_SERVER_PATTERN_PATH: &str = "serv_pattern.bin";

#[derive(Clone)]
pub struct PatternPair {
    pub client: ConnectionPattern,
    pub server: ConnectionPattern,
}

pub struct PatternStore {
    client_path: PathBuf,
    server_path: PathBuf,
    limits: Limits,
}

impl Default for PatternStore {
    fn default() -> Self {
        Self::new(DEFAULT_CLIENT_PATTERN_PATH, DEFAULT_SERVER_PATTERN_PATH)
    }
}

pub(crate) const HEADER: usize = 64;
const FORMAT: &[u8; 7] = b"BSOBFS1";
type ConfigId = [u8; 32];

fn config_id(profile: &Emulation, dest: &str, url: &str) -> ConfigId {
    // wreq exposes no stable serialization for custom profiles. A change to
    // its debug representation is a cache miss. Never store raw headers.
    let mut hash = Sha256::new();
    let mut field = |bytes: &[u8]| {
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    };
    field(dest.as_bytes());
    field(url.as_bytes());
    field(format!("{profile:?}").as_bytes());
    for (name, value) in &profile.headers {
        field(name.as_str().as_bytes());
        field(value.as_bytes());
    }
    hash.finalize().into()
}

async fn read_file(path: &Path, role: u8, limit: usize) -> Option<Vec<u8>> {
    let file = fs::File::open(path).await.ok()?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .await
        .ok()?;
    if bytes.len() <= HEADER || bytes.len() > limit || &bytes[..7] != FORMAT || bytes[7] != role {
        return None;
    }
    Some(bytes)
}

fn stage(
    path: &Path,
    mut header: [u8; HEADER],
    role: u8,
    data: &[u8],
    limit: usize,
) -> io::Result<NamedTempFile> {
    if data.len() > limit - HEADER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pattern too large",
        ));
    }
    header[7] = role;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut staged = NamedTempFile::new_in(dir)?;
    staged.write_all(&header)?;
    staged.write_all(data)?;
    staged.as_file().sync_all()?;
    Ok(staged)
}

impl PatternStore {
    pub fn new(client_path: impl AsRef<Path>, server_path: impl AsRef<Path>) -> Self {
        Self {
            client_path: client_path.as_ref().to_path_buf(),
            server_path: server_path.as_ref().to_path_buf(),
            limits: Limits::default(),
        }
    }

    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    pub async fn load(&self) -> Option<PatternPair> {
        self.load_for(None).await
    }

    async fn load_for(&self, expected: Option<ConfigId>) -> Option<PatternPair> {
        let client = read_file(&self.client_path, b'C', self.limits.cache_file_bytes).await?;
        let server = read_file(&self.server_path, b'S', self.limits.cache_file_bytes).await?;
        if client[8..HEADER] != server[8..HEADER] || expected.is_some_and(|id| id != client[24..56])
        {
            return None;
        }
        let decode = |bytes: &[u8]| {
            let archived = s_type::access::<ConnectionPattern>(&bytes[HEADER..]).ok()?;
            if archived.run_count() > self.limits.pattern_runs {
                return None;
            }
            rkyv::deserialize::<ConnectionPattern, rkyv::rancor::Error>(archived).ok()
        };
        Some(PatternPair {
            client: decode(&client)?,
            server: decode(&server)?,
        })
    }

    /// Save a pair for manual load. Automatic capture requires a matching profile.
    pub async fn save(&self, patterns: &PatternPair) -> io::Result<()> {
        self.save_for(patterns, [0; 32]).await
    }

    async fn save_for(&self, patterns: &PatternPair, id: ConfigId) -> io::Result<()> {
        let limit = self.limits.cache_file_bytes;
        if patterns.client.order().len() > self.limits.pattern_runs
            || patterns.server.order().len() > self.limits.pattern_runs
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many pattern runs",
            ));
        }
        let client_path = self.client_path.clone();
        let server_path = self.server_path.clone();
        if client_path == server_path {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "identical pattern paths",
            ));
        }
        let client = s_type::to_bytes(&patterns.client)
            .ok_or_else(|| io::Error::other("client serialization failed"))?;
        let server = s_type::to_bytes(&patterns.server)
            .ok_or_else(|| io::Error::other("server serialization failed"))?;
        tokio::task::spawn_blocking(move || {
            let mut header = [0; HEADER];
            header[..7].copy_from_slice(FORMAT);
            the_fourth_utils::rand::fill(&mut header[8..24]);
            header[24..56].copy_from_slice(&id);
            let cli = stage(&client_path, header, b'C', &client, limit)?;
            let srv = stage(&server_path, header, b'S', &server, limit)?;
            cli.persist(client_path).map_err(|e| e.error)?;
            srv.persist(server_path).map_err(|e| e.error)?;
            Ok(())
        })
        .await?
    }

    pub async fn load_or_capture(
        &self,
        emulation: Emulation,
        target_dest: String,
        target_sni: String,
    ) -> io::Result<PatternPair> {
        let id = config_id(&emulation, &target_dest, &target_sni);
        if let Some(patterns) = self.load_for(Some(id)).await {
            return Ok(patterns);
        }
        let patterns = capture_tls_pattern_with_limits(
            emulation,
            target_dest,
            target_sni,
            self.limits.clone(),
        )
        .await?;
        self.save_for(&patterns, id).await?;
        Ok(patterns)
    }
}

struct PatternCapture {
    reassembler: TlsRecordReassembler,
    patternizer: ConnectionPattern,
    invalid: bool,
    max_runs: usize,
}

pub async fn capture_tls_pattern(
    emulation: Emulation,
    target_dest: String,
    target_sni: String,
) -> io::Result<PatternPair> {
    capture_tls_pattern_with_limits(emulation, target_dest, target_sni, Limits::default()).await
}

pub async fn capture_tls_pattern_with_limits(
    emulation: Emulation,
    target_dest: String,
    target_sni: String,
    limits: Limits,
) -> io::Result<PatternPair> {
    tokio::time::timeout(
        Duration::from_secs(30),
        capture(emulation, target_dest, target_sni, limits),
    )
    .await?
}

async fn capture(
    emulation: Emulation,
    target_dest: String,
    target_sni: String,
    limits: Limits,
) -> io::Result<PatternPair> {
    let proxy = ProxyInterface::with_limits(CAPTURE_PROXY_PORT, limits.clone()).await?;
    let endpoint = ProxyEndpoint::with_limits(target_dest, limits.clone()).await?;
    let (_stop, stop_rx) = broadcast::channel(1);

    let client_capture = Arc::new(Mutex::new(PatternCapture {
        reassembler: TlsRecordReassembler::with_limits(
            TlsDirection::ClientToServer,
            limits.clone(),
        ),
        patternizer: ConnectionPattern::new(),
        invalid: false,
        max_runs: limits.pattern_runs,
    }));
    let server_capture = Arc::new(Mutex::new(PatternCapture {
        reassembler: TlsRecordReassembler::with_limits(
            TlsDirection::ServerToClient,
            limits.clone(),
        ),
        patternizer: ConnectionPattern::new(),
        invalid: false,
        max_runs: limits.pattern_runs,
    }));

    // Keep the bridge in this future so timeout, errors and cancellation
    // drop it along with the proxy and endpoint.
    let bridge = hardwire_proxy_to_endpoint(
        proxy.1,
        endpoint.1,
        stop_rx,
        Some(record_packet_sizes),
        Some(record_packet_sizes),
        Some(client_capture.clone()),
        Some(server_capture.clone()),
    );
    let proxy_url = format!("http://127.0.0.1:{CAPTURE_PROXY_PORT}/");
    let client = Client::builder()
        .emulation(emulation)
        .proxy(Proxy::https(proxy_url).map_err(io::Error::other)?)
        .build()
        .map_err(io::Error::other)?;

    let request = async {
        let response = client
            .get(target_sni)
            .send()
            .await
            .map_err(io::Error::other)?;
        drain_response(response, &limits).await
    };
    tokio::select! {
        result = request => result?,
        _ = bridge => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "capture bridge closed")),
    }

    let mut client_lock = client_capture.lock().await;
    let mut server_lock = server_capture.lock().await;
    if client_lock.invalid || server_lock.invalid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TLS capture or pattern limit exceeded",
        ));
    }
    client_lock.patternizer.finalize();
    server_lock.patternizer.finalize();
    Ok(PatternPair {
        client: client_lock.patternizer.clone(),
        server: server_lock.patternizer.clone(),
    })
}

fn record_packet_sizes(
    app_data: Option<Arc<Mutex<PatternCapture>>>,
    packet: &[u8],
) -> PacketAnalyzeFuture<'_> {
    Box::pin(async move {
        let Some(app_data) = app_data else { return };
        let mut data_lock = app_data.lock().await;
        if data_lock.invalid {
            return;
        }
        let records = data_lock.reassembler.inspect_bytes(packet);
        if data_lock.reassembler.is_not_tls() {
            data_lock.invalid = true;
            return;
        }

        let record_sizes: Vec<usize> = records
            .iter()
            .filter(|record| record.header.record_type == TlsRecordType::ApplicationData)
            .map(|record| TLS_HEADER_LEN + record.header.len as usize)
            .collect();
        for size in record_sizes {
            let runs = data_lock.patternizer.order();
            let starts_run = runs.last().is_none_or(|last| last.size != size);
            if (starts_run && runs.len() >= data_lock.max_runs)
                || data_lock
                    .patternizer
                    .insert_packet(UsedPacketSize {
                        size,
                        repeat_times: 1,
                    })
                    .is_err()
            {
                data_lock.invalid = true;
                break;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wreq::IntoEmulation;

    #[tokio::test]
    async fn custom_cache_limits_apply_to_reads_and_writes() {
        let dir = tempfile::tempdir().unwrap();
        let store = || PatternStore::new(dir.path().join("cli"), dir.path().join("srv"));
        let mut pattern = ConnectionPattern::new();
        for size in [50, 60] {
            pattern
                .insert_packet(UsedPacketSize {
                    size,
                    repeat_times: 2,
                })
                .unwrap();
        }
        pattern.finalize();
        let pair = PatternPair {
            client: pattern.clone(),
            server: pattern,
        };
        store().save(&pair).await.unwrap();
        let size = fs::metadata(dir.path().join("cli")).await.unwrap().len() as usize;
        for (limit, runs) in [(size - 1, 2), (size, 1)] {
            let limits = crate::MemoryLimits {
                cache_file_bytes: limit,
                pattern_runs: runs,
                ..Default::default()
            }
            .build()
            .unwrap();
            let restricted = store().with_limits(limits);
            assert!(restricted.load().await.is_none());
            assert_eq!(
                restricted.save(&pair).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        let exact = store().with_limits(
            crate::MemoryLimits {
                cache_file_bytes: size,
                pattern_runs: 2,
                ..Default::default()
            }
            .build()
            .unwrap(),
        );
        assert!(exact.load().await.is_some());
        exact.save(&pair).await.unwrap();
    }

    #[tokio::test]
    async fn rejects_stale_mixed_or_oversized_cache_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = PatternStore::new(dir.path().join("cli"), dir.path().join("srv"));
        let pair = PatternPair {
            client: Default::default(),
            server: Default::default(),
        };
        let profile = wreq_util::Emulation::Firefox151.into_emulation();
        let id = config_id(&profile, "host:443", "https://host");
        let same_profile = wreq_util::Emulation::Firefox151.into_emulation();
        assert_eq!(id, config_id(&same_profile, "host:443", "https://host"));
        store.save_for(&pair, id).await.unwrap();
        assert!(store.load_for(Some(id)).await.is_some());
        assert!(
            store
                .load_for(Some(config_id(&profile, "other:443", "https://host")))
                .await
                .is_none()
        );
        assert_ne!(id, config_id(&profile, "host:443", "https://other"));
        assert_ne!(
            id,
            config_id(
                &wreq_util::Emulation::Chrome149.into_emulation(),
                "host:443",
                "https://host"
            )
        );
        let old = fs::read(&store.client_path).await.unwrap();
        store.save_for(&pair, id).await.unwrap();
        fs::write(&store.client_path, old).await.unwrap();
        assert!(store.load().await.is_none());
        store.save(&pair).await.unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&store.server_path)
            .await
            .unwrap()
            .set_len(store.limits.cache_file_bytes as u64 + 1)
            .await
            .unwrap();
        assert!(store.load().await.is_none());
    }
}
