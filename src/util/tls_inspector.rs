use crate::Limits;
use crate::codec::tls_codec::{TLS_HEADER_LEN, TLS_MAX_CIPHERTEXT_LEN};
use tls_parser::{
    TlsRecordHeader, parse_tls_handshake_client_hello, parse_tls_handshake_server_hello,
    parse_tls_record_header,
};

/// An owned, fully reassembled TLS record.
#[derive(Debug, Clone)]
pub struct TlsRecord {
    pub header: TlsRecordHeader,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsDirection {
    ClientToServer,
    ServerToClient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsInspectorState {
    /// We haven't established that this is TLS yet.
    Detecting,

    /// TLS has been confirmed for this stream.
    ConfirmedTls,

    /// This stream is not TLS.
    NotTls,
}

pub struct TlsRecordReassembler {
    direction: TlsDirection,
    max_hello: usize,

    buf: Vec<u8>,
    hello: Vec<u8>,
    pending: Vec<TlsRecord>,
    state: TlsInspectorState,
}

impl TlsRecordReassembler {
    pub fn new(direction: TlsDirection) -> Self {
        Self::with_limits(direction, Limits::default())
    }

    pub fn with_limits(direction: TlsDirection, limits: Limits) -> Self {
        Self {
            direction,
            max_hello: limits.tls_hello_bytes,
            buf: Vec::new(),
            hello: Vec::new(),
            pending: Vec::new(),
            state: TlsInspectorState::Detecting,
        }
    }

    pub fn direction(&self) -> TlsDirection {
        self.direction
    }
    pub fn state(&self) -> TlsInspectorState {
        self.state
    }
    pub fn is_tls(&self) -> bool {
        self.state == TlsInspectorState::ConfirmedTls
    }
    pub fn is_not_tls(&self) -> bool {
        self.state == TlsInspectorState::NotTls
    }

    /// Start at the first byte of this direction. Hold the initial records
    /// until a complete Hello confirms the stream, then return them in order.
    pub fn inspect_bytes(&mut self, mut data: &[u8]) -> Vec<TlsRecord> {
        let mut records = Vec::new();
        while !data.is_empty() && !self.is_not_tls() {
            if self.buf.len() < TLS_HEADER_LEN
                && (!self.buf.is_empty() || data.len() < TLS_HEADER_LEN)
            {
                self.fill(&mut data, TLS_HEADER_LEN);
                if self.buf.len() < TLS_HEADER_LEN {
                    break;
                }
            }
            let source = if self.buf.is_empty() { data } else { &self.buf };
            let Ok((_, header)) = parse_tls_record_header(source) else {
                self.mark_not_tls();
                break;
            };
            let size = usize::from(header.len);
            if !matches!(header.record_type.0, 20..=23)
                || !matches!(header.version.0, 0x0301..=0x0303)
                || size > TLS_MAX_CIPHERTEXT_LEN
                || (!self.is_tls() && (header.record_type.0 != 22 || size == 0 || size > 16_384))
            {
                self.mark_not_tls();
                break;
            }
            let total = TLS_HEADER_LEN + size;
            let payload = if self.buf.is_empty() && data.len() >= total {
                let (record, rest) = data.split_at(total);
                data = rest;
                record[TLS_HEADER_LEN..].to_vec()
            } else {
                self.fill(&mut data, total);
                if self.buf.len() < total {
                    break;
                }
                let payload = self.buf[TLS_HEADER_LEN..].to_vec();
                self.buf.clear();
                payload
            };

            let record = TlsRecord { header, payload };
            if self.is_tls() {
                records.push(record);
                continue;
            }

            // Only the first handshake message needs assembly. A record
            // can also contain subsequent messages beyond the Hello budget.
            let take = record.payload.len().min(self.max_hello - self.hello.len());
            self.hello.extend_from_slice(&record.payload[..take]);
            self.pending.push(record);
            if self.hello.len() < 4 {
                continue;
            }
            let required =
                4 + u32::from_be_bytes([0, self.hello[1], self.hello[2], self.hello[3]]) as usize;
            let expected = match self.direction {
                TlsDirection::ClientToServer => 1,
                TlsDirection::ServerToClient => 2,
            };
            if required > self.max_hello || self.hello[0] != expected {
                self.mark_not_tls();
                break;
            }
            if self.hello.len() < required {
                continue;
            }
            let body = &self.hello[4..required];
            let valid =
                match self.direction {
                    TlsDirection::ClientToServer => parse_tls_handshake_client_hello(body)
                        .is_ok_and(|(rest, hello)| {
                            rest.is_empty()
                                && !hello.ciphers.is_empty()
                                && !hello.comp.is_empty()
                                && matches!(hello.version.0, 0x0301..=0x0303)
                        }),
                    TlsDirection::ServerToClient => parse_tls_handshake_server_hello(body)
                        .is_ok_and(|(rest, _)| rest.is_empty()),
                };
            if !valid {
                self.mark_not_tls();
                break;
            }
            self.state = TlsInspectorState::ConfirmedTls;
            self.hello = Vec::new();
            records = std::mem::take(&mut self.pending);
        }
        records
    }

    fn fill(&mut self, data: &mut &[u8], total: usize) {
        let n = (total - self.buf.len()).min(data.len());
        self.buf.extend_from_slice(&data[..n]);
        *data = &data[n..];
    }

    fn mark_not_tls(&mut self) {
        self.state = TlsInspectorState::NotTls;
        self.buf = Vec::new();
        self.hello = Vec::new();
        self.pending = Vec::new();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![kind, 3, 3];
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn hello(client: bool) -> Vec<u8> {
        let mut bytes = vec![if client { 1 } else { 2 }, 0, 0, 0, 3, 3];
        bytes.extend([0; 33]); // random and an empty session ID
        if client {
            bytes.extend([0, 2, 0, 47, 1, 0]);
        } else {
            bytes.extend([0, 47, 0]);
        }
        bytes[3] = (bytes.len() - 4) as u8;
        bytes
    }

    #[test]
    fn custom_limit_applies_to_the_first_hello_across_records() {
        let bytes = hello(true);
        for size in [bytes.len() - 1, bytes.len()] {
            let limits = crate::MemoryLimits {
                tls_hello_bytes: size,
                ..Default::default()
            }
            .build()
            .unwrap();
            let mut parser =
                TlsRecordReassembler::with_limits(TlsDirection::ClientToServer, limits);
            parser.inspect_bytes(&record(22, &bytes[..2]));
            let mut rest = bytes[2..].to_vec();
            rest.extend_from_slice(&[14, 0, 0, 0]);
            parser.inspect_bytes(&record(22, &rest));
            assert_eq!(parser.is_tls(), size == bytes.len());
            assert_eq!(parser.is_not_tls(), size < bytes.len());
        }
    }

    #[test]
    fn reassembles_fragmented_handshake_and_batched_records() {
        for direction in [TlsDirection::ClientToServer, TlsDirection::ServerToClient] {
            let mut parser = TlsRecordReassembler::new(direction);
            let hello = hello(direction == TlsDirection::ClientToServer);
            let first = record(22, &hello[..2]);
            for byte in first {
                assert!(parser.inspect_bytes(&[byte]).is_empty());
            }
            assert_eq!(parser.state(), TlsInspectorState::Detecting);
            let mut batch = record(22, &hello[2..]);
            batch.extend(record(23, &[1; 18432]));
            batch.extend(record(23, &[2]).repeat(5000));
            let out = parser.inspect_bytes(&batch);
            assert!(parser.is_tls());
            assert_eq!(out.len(), 5003);
            assert_eq!(out[2].payload.len(), 18432);
            assert!(parser.buf.capacity() < 64);
            parser.inspect_bytes(&record(23, &[0; 18433]));
            assert!(parser.is_not_tls());
        }
    }

    #[test]
    fn rejects_bad_hellos_and_drops_storage() {
        for payload in [
            vec![1, 0, 0, 0],
            vec![1, 0, 0, 1, 1],
            hello(false),
            vec![1, 255, 255, 255],
        ] {
            let mut parser = TlsRecordReassembler::new(TlsDirection::ClientToServer);
            let mut batch = record(22, &payload);
            batch.resize(1 << 20, 0);
            parser.inspect_bytes(&batch[..3]);
            assert!(parser.inspect_bytes(&batch[3..]).is_empty());
            assert!(parser.is_not_tls());
            assert_eq!(
                parser.buf.capacity() + parser.hello.capacity() + parser.pending.capacity(),
                0
            );
        }
    }
}
