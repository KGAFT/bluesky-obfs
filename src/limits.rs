use std::io;
use std::ops::Deref;
use std::sync::{Arc, LazyLock};
use tokio::sync::Semaphore;

/// Resource budgets for proxies, capture, codecs and multipath sessions.
/// Change the desired fields on the default value, then call [Self::build].
///
/// ```
/// use bsobfs::MemoryLimits;
/// use bsobfs::util::io_util::handler_channel_with_limits;
///
/// let limits = MemoryLimits {
///     queue_bytes: 256 * 1024,
///     queue_messages: 16,
///     ..Default::default()
/// }.build()?;
/// let (endpoint, sender) = handler_channel_with_limits(&limits);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryLimits {
    /// Encoded HTTP setup body, including chunk framing.
    pub setup_body_bytes: usize,
    /// HTTP request headers, including the request line.
    pub header_bytes: usize,
    /// One chunk size line, including CRLF.
    pub chunk_line_bytes: usize,
    /// All trailer lines, including the final CRLF.
    pub trailer_bytes: usize,
    /// Cumulative cover response body, per request.
    pub response_bytes: usize,
    /// One encoded pattern file, including its metadata.
    pub cache_file_bytes: usize,
    /// Consecutive runs of packet sizes per captured direction.
    pub pattern_runs: usize,
    /// Reassembled first handshake message, including its four-byte header.
    pub tls_hello_bytes: usize,
    /// Queued payload bytes per direction of each channel.
    pub queue_bytes: usize,
    /// Queued messages per direction of each channel.
    pub queue_messages: usize,
    /// Client keys per listener, including pending registrations.
    pub max_clients: usize,
    /// Concurrent handshake tasks per listener.
    pub pending_handshakes: usize,
    /// Live nonces per replay guard.
    pub replay_nonces: usize,
    /// Bytes in one delay sort.
    pub sort_array_bytes: usize,
    /// Iterations in one delay.
    pub sort_rounds: usize,
    /// Cumulative bytes sorted in one delay.
    pub sort_work_bytes: usize,
    /// Blocking sort tasks shared by all clones of the built limits.
    pub concurrent_sorts: usize,
}

impl Default for MemoryLimits {
    fn default() -> Self {
        Self {
            setup_body_bytes: 1024 * 1024,
            header_bytes: 16 * 1024,
            chunk_line_bytes: 8 * 1024,
            trailer_bytes: 16 * 1024,
            response_bytes: 8 * 1024 * 1024,
            cache_file_bytes: 4 * 1024 * 1024,
            pattern_runs: 262_144,
            tls_hello_bytes: 256 * 1024,
            queue_bytes: 2 * 1024 * 1024,
            queue_messages: 64,
            max_clients: 1024,
            pending_handshakes: 32,
            replay_nonces: 65_536,
            sort_array_bytes: 65_536,
            sort_rounds: 1024,
            sort_work_bytes: 1024 * 1024,
            concurrent_sorts: 4,
        }
    }
}

/// Validated, immutable limits. Clones share a pool of async sort permits.
#[derive(Clone, Debug)]
pub struct Limits {
    settings: Arc<MemoryLimits>,
    pub(crate) sort_slots: Arc<Semaphore>,
}

impl Deref for Limits {
    type Target = MemoryLimits;

    fn deref(&self) -> &MemoryLimits {
        &self.settings
    }
}

impl Default for Limits {
    fn default() -> Self {
        static DEFAULT: LazyLock<Limits> = LazyLock::new(|| {
            MemoryLimits::default()
                .build()
                .expect("valid default limits")
        });
        DEFAULT.clone()
    }
}

impl MemoryLimits {
    /// Returns InvalidInput for impossible sizes or capacities that would
    /// panic or stall a queue or worker pool.
    pub fn build(self) -> io::Result<Limits> {
        let max_alloc = isize::MAX as usize;
        let semaphore_max = Semaphore::MAX_PERMITS;
        for (field, value, min, max) in [
            (
                "queue_bytes",
                self.queue_bytes,
                1,
                semaphore_max.min(u32::MAX as usize),
            ),
            ("queue_messages", self.queue_messages, 1, semaphore_max),
            ("concurrent_sorts", self.concurrent_sorts, 1, semaphore_max),
            ("pending_handshakes", self.pending_handshakes, 1, max_alloc),
            ("header_bytes", self.header_bytes, 4, max_alloc),
            ("chunk_line_bytes", self.chunk_line_bytes, 3, max_alloc),
            ("trailer_bytes", self.trailer_bytes, 2, max_alloc),
            ("tls_hello_bytes", self.tls_hello_bytes, 4, 0xff_ffff + 4),
            (
                "cache_file_bytes",
                self.cache_file_bytes,
                crate::obfs_data::pattern_store::HEADER + 1,
                max_alloc - 1,
            ),
            ("pattern_runs", self.pattern_runs, 1, max_alloc),
            ("sort_array_bytes", self.sort_array_bytes, 0, max_alloc),
        ] {
            if !(min..=max).contains(&value) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{field} must be in {min}..={max}"),
                ));
            }
        }
        if self.setup_body_bytes > max_alloc - self.header_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "setup_body_bytes plus header_bytes exceeds the maximum buffer size",
            ));
        }
        Ok(Limits {
            sort_slots: Arc::new(Semaphore::new(self.concurrent_sorts)),
            settings: Arc::new(self),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_limits_before_allocating() {
        for settings in [
            MemoryLimits {
                queue_bytes: usize::MAX,
                ..Default::default()
            },
            MemoryLimits {
                queue_bytes: 0,
                ..Default::default()
            },
            MemoryLimits {
                queue_messages: Semaphore::MAX_PERMITS + 1,
                ..Default::default()
            },
            MemoryLimits {
                concurrent_sorts: 0,
                ..Default::default()
            },
            MemoryLimits {
                pending_handshakes: 0,
                ..Default::default()
            },
            MemoryLimits {
                cache_file_bytes: 64,
                ..Default::default()
            },
            MemoryLimits {
                setup_body_bytes: usize::MAX,
                ..Default::default()
            },
            MemoryLimits {
                tls_hello_bytes: 3,
                ..Default::default()
            },
        ] {
            assert_eq!(
                settings.build().unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn clones_and_default_constructors_share_their_sort_pool() {
        let limits = MemoryLimits {
            concurrent_sorts: 1,
            ..Default::default()
        }
        .build()
        .unwrap();
        let _slot = limits.sort_slots.try_acquire().unwrap();
        assert!(limits.clone().sort_slots.try_acquire().is_err());
        assert!(Arc::ptr_eq(
            &Limits::default().sort_slots,
            &Limits::default().sort_slots
        ));
        assert_eq!(*Limits::default(), MemoryLimits::default());
    }
}
