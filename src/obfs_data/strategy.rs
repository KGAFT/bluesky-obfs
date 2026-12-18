use crate::obfs_data::ob_s_type::ObSType;
use std::collections::HashMap;
use std::ops::Range;
use the_fourth_utils::rand;
use the_fourth_utils::rand::RngExt;
use the_fourth_utils::rkyv::{Archive, Deserialize, Serialize};
use the_fourth_utils::structures::s_type::{StrongType, StructureType};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SizeError {
    Overflow,
    EmptyRange,
    Framing,
    RecordTooLarge,
}

impl std::fmt::Display for SizeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Overflow => "packet size or count overflow",
            Self::EmptyRange => "empty padding range",
            Self::Framing => "could not measure container framing",
            Self::RecordTooLarge => "record too large",
        })
    }
}
impl std::error::Error for SizeError {}

pub(super) fn random_padding(range: Range<usize>) -> Result<usize, SizeError> {
    if range.is_empty() {
        return Err(SizeError::EmptyRange);
    }
    Ok(rand::rng().random_range(range))
}

#[derive(Default, Clone, Debug, Serialize, Deserialize, Archive)]
#[rkyv(crate = the_fourth_utils::rkyv)]
pub struct UsedPacketSize {
    pub size: usize,
    pub repeat_times: usize,
}
#[derive(Serialize, Deserialize, Debug, Archive, Clone)]
#[rkyv(crate = the_fourth_utils::rkyv)]
pub struct ConnectionPattern {
    s_type: ObSType,
    ///packets sorted by size in descending order, the repeat_times represent how much packet was repeated at all time
    known_packet_sizes: HashMap<usize, usize>,
    ///packets are ordered as they coming after connect after last ChangeCipherSpec,
    /// maybe needed when needed to pick in which place inject target packet
    order: Vec<UsedPacketSize>,
    sorted_packet_sizes: Vec<usize>,
    order_overall_len: usize,
    bandwidth_overall_len: usize,
}

impl ArchivedConnectionPattern {
    pub(crate) fn run_count(&self) -> usize {
        self.order.len()
    }
}

the_fourth_utils::impl_strong_type!(ConnectionPattern => ArchivedConnectionPattern);

impl Default for ConnectionPattern {
    fn default() -> Self {
        Self {
            s_type: ObSType::ConnectionPatternE,
            known_packet_sizes: HashMap::new(),
            order: Vec::new(),
            sorted_packet_sizes: vec![],
            order_overall_len: 0,
            bandwidth_overall_len: 0,
        }
    }
}

impl ConnectionPattern {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn insert_packet(&mut self, mut packet: UsedPacketSize) -> Result<(), SizeError> {
        let repeat = packet.repeat_times.max(1);
        let size = packet.size;
        let add = |value: usize| value.checked_add(repeat).ok_or(SizeError::Overflow);
        let count = add(self.order_overall_len)?;
        let bytes = size.checked_mul(repeat).ok_or(SizeError::Overflow)?;
        let bandwidth = self
            .bandwidth_overall_len
            .checked_add(bytes)
            .ok_or(SizeError::Overflow)?;
        let known = add(self.known_packet_sizes.get(&size).copied().unwrap_or(0))?;

        // Commit only after the final fallible calculation succeeds.
        if let Some(last) = self.order.last_mut().filter(|last| last.size == size) {
            last.repeat_times = add(last.repeat_times)?;
        } else {
            packet.repeat_times = repeat;
            self.order.push(packet);
        }
        self.known_packet_sizes.insert(size, known);
        self.order_overall_len = count;
        self.bandwidth_overall_len = bandwidth;
        Ok(())
    }

    pub fn finalize(&mut self) {
        self.sorted_packet_sizes.clear();
        self.sorted_packet_sizes
            .extend(self.known_packet_sizes.keys());
        self.sorted_packet_sizes.sort_unstable();
    }

    pub fn overall_idx_to_order_idx(&self, idx: usize) -> usize {
        let mut counter: usize = 0;
        for i in 0..self.order.len() {
            counter += self.order[i].repeat_times;
            if idx < counter {
                return i;
            }
        }
        self.order.len().saturating_sub(1)
    }
    pub fn overall_idx_to_order_idx_backwards(&self, end_offset: usize) -> usize {
        let target = self
            .order_overall_len
            .saturating_sub(1)
            .saturating_sub(end_offset);
        self.overall_idx_to_order_idx(target)
    }

    pub fn order_idx_to_overall_idx(&self, order_idx: usize) -> usize {
        let mut counter = 0;
        for i in 0..order_idx.min(self.order.len()) {
            counter += self.order[i].repeat_times;
        }
        counter
    }

    pub fn known_packet_sizes(&self) -> &HashMap<usize, usize> {
        &self.known_packet_sizes
    }

    pub fn check_if_size_exists(&self, size: usize) -> bool {
        self.known_packet_sizes.contains_key(&size)
    }

    pub fn select_packet_size(&self, size: usize, max_derivation_percent: f64) -> Option<usize> {
        if size == 0 {
            return None;
        }
        for packet in self.sorted_packet_sizes.iter() {
            if *packet >= size {
                if *packet as f64 / size as f64 - 1f64 < max_derivation_percent {
                    return Some(*packet);
                } else {
                    break;
                }
            }
        }
        None
    }

    /// Like [`Self::select_packet_size`], but picks uniformly among **all**
    /// acceptable sizes rather than always returning the smallest.
    ///
    /// `select_packet_size` is a pure function of its input, so a message whose
    /// serialized length is fixed — every `ClientBegin` and `ServerBegin` is,
    /// they have no variable-length field — gets the same target on every
    /// connection, and therefore the same wire length every time. Two
    /// fixed-length records at a fixed point in the flow are a fingerprint, so
    /// the handshake path picks from the whole acceptable run instead.
    ///
    /// Every candidate is still a size the cover site genuinely emits; this only
    /// changes *which* of them is chosen.
    pub fn select_packet_size_randomized(
        &self,
        size: usize,
        max_derivation_percent: f64,
    ) -> Option<usize> {
        if size == 0 {
            return None;
        }
        let mut candidates = Vec::new();
        for packet in self.sorted_packet_sizes.iter() {
            if *packet >= size {
                if *packet as f64 / size as f64 - 1f64 < max_derivation_percent {
                    candidates.push(*packet);
                } else {
                    // Ascending order, so everything beyond this is further out
                    // of bounds too.
                    break;
                }
            }
        }
        if candidates.is_empty() {
            return None;
        }
        let idx = rand::rng().random_range(0..candidates.len());
        Some(candidates[idx])
    }

    pub fn select_packet_size_with_random_padding_fallback(
        &self,
        size: usize,
        max_derivation_percent: f64,
        padding: Range<usize>,
    ) -> Result<usize, SizeError> {
        if let Some(target) = self.select_packet_size(size, max_derivation_percent) {
            return Ok(target);
        }
        size.checked_add(random_padding(padding)?)
            .ok_or(SizeError::Overflow)
    }

    pub fn clear(&mut self) {
        self.order.clear();
        self.known_packet_sizes.clear();
        self.sorted_packet_sizes.clear();
        self.order_overall_len = 0;
        self.bandwidth_overall_len = 0;
    }

    pub fn order(&self) -> &Vec<UsedPacketSize> {
        &self.order
    }

    pub fn order_overall_len(&self) -> usize {
        self.order_overall_len
    }

    pub fn bandwidth_overall_len(&self) -> usize {
        self.bandwidth_overall_len
    }
}
#[test]
fn size_failures_preserve_accounting() {
    let mut p = ConnectionPattern::new();
    p.insert_packet(UsedPacketSize {
        size: 2,
        repeat_times: 1,
    })
    .unwrap();
    assert_eq!(
        p.insert_packet(UsedPacketSize {
            size: usize::MAX,
            repeat_times: 2
        }),
        Err(SizeError::Overflow)
    );
    assert_eq!(p.order_overall_len(), 1);
    assert_eq!(p.bandwidth_overall_len(), 2);
    assert_eq!(p.known_packet_sizes().len(), 1);
    assert_eq!(p.overall_idx_to_order_idx_backwards(usize::MAX), 0);
    assert_eq!(
        p.select_packet_size_with_random_padding_fallback(1, 0.0, 0..0),
        Err(SizeError::EmptyRange)
    );
    assert_eq!(
        p.select_packet_size_with_random_padding_fallback(usize::MAX, 0.0, 1..2),
        Err(SizeError::Overflow)
    );
}
