use crate::obfs_data::strategy::ConnectionPattern;
#[derive(Clone)]
pub struct FakeCodecRateLimiterCfg {
    pub bandwidth_max_derivation_percent: f64,
    pub packet_count_max_derivation_percent: f64,
    pub out_of_pattern_packets_max_ratio_percent: f64,
    /// Absolute allowances added on top of the percentage limits. A captured
    /// pattern can be only a handful of records, and a percentage of a handful
    /// is less than one record — a single HTTP/2 ACK the capture happened to
    /// miss would otherwise get a legitimate client dropped.
    pub packet_count_slack: usize,
    pub bandwidth_slack_bytes: usize,
    pub out_of_pattern_packets_slack: usize,
    pub client_pattern: ConnectionPattern,
}

impl Default for FakeCodecRateLimiterCfg {
    fn default() -> Self {
        Self {
            //30%
            bandwidth_max_derivation_percent: 0.3f64,
            //20%
            packet_count_max_derivation_percent: 0.2f64,
            //50%
            out_of_pattern_packets_max_ratio_percent: 0.5f64,
            packet_count_slack: 4,
            bandwidth_slack_bytes: 2048,
            out_of_pattern_packets_slack: 2,
            client_pattern: Default::default(),
        }
    }
}

pub struct FakeCodecRateLimiter {
    client_pattern: ConnectionPattern,
    bandwidth_counter: usize,
    packet_counter: usize,
    unmatched: usize,
    max_packets: f64,
    max_bandwidth: f64,
    max_unmatched: f64,
    invalid: bool,
}

impl FakeCodecRateLimiter {
    pub fn new(cfg: FakeCodecRateLimiterCfg) -> Self {
        let count = cfg.client_pattern.order_overall_len();
        let bandwidth = cfg.client_pattern.bandwidth_overall_len();
        let rates = [
            cfg.packet_count_max_derivation_percent,
            cfg.bandwidth_max_derivation_percent,
            cfg.out_of_pattern_packets_max_ratio_percent,
        ];
        let max_packets = count as f64 * (1.0 + rates[0]) + cfg.packet_count_slack as f64;
        let max_bandwidth = bandwidth as f64 * (1.0 + rates[1]) + cfg.bandwidth_slack_bytes as f64;
        let max_unmatched = count as f64 * rates[2] + cfg.out_of_pattern_packets_slack as f64;
        let invalid = count == 0
            || bandwidth == 0
            || rates.iter().any(|r| !r.is_finite() || *r < 0.0)
            || ![max_packets, max_bandwidth, max_unmatched]
                .iter()
                .all(|n| n.is_finite());
        Self {
            client_pattern: cfg.client_pattern,
            bandwidth_counter: 0,
            packet_counter: 0,
            unmatched: 0,
            max_packets,
            max_bandwidth,
            max_unmatched,
            invalid,
        }
    }

    pub fn register_client_packet(&mut self, packet: &[u8]) {
        if self.invalid {
            return;
        }
        let unmatched = !self.client_pattern.check_if_size_exists(packet.len());
        let (Some(bytes), Some(count), Some(misses)) = (
            self.bandwidth_counter.checked_add(packet.len()),
            self.packet_counter.checked_add(1),
            self.unmatched.checked_add(usize::from(unmatched)),
        ) else {
            self.invalid = true;
            return;
        };
        self.bandwidth_counter = bytes;
        self.packet_counter = count;
        self.unmatched = misses;
    }

    pub fn check_if_valid(&self) -> bool {
        !self.invalid
            && self.packet_counter as f64 <= self.max_packets
            && self.bandwidth_counter as f64 <= self.max_bandwidth
            && self.unmatched as f64 <= self.max_unmatched
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obfs_data::strategy::UsedPacketSize;

    #[test]
    fn invalid_config_and_overflow_fail_closed() {
        let mut cfg = FakeCodecRateLimiterCfg::default();
        assert!(!FakeCodecRateLimiter::new(cfg.clone()).check_if_valid());
        cfg.client_pattern
            .insert_packet(UsedPacketSize {
                size: 2,
                repeat_times: 2,
            })
            .unwrap();
        for rate in [f64::NAN, f64::INFINITY, -0.5, f64::MAX] {
            let mut bad = cfg.clone();
            bad.bandwidth_max_derivation_percent = rate;
            assert!(!FakeCodecRateLimiter::new(bad).check_if_valid());
        }
        for index in 0..3 {
            let mut limiter = FakeCodecRateLimiter::new(cfg.clone());
            assert!(limiter.check_if_valid());
            let counters = [
                &mut limiter.bandwidth_counter,
                &mut limiter.packet_counter,
                &mut limiter.unmatched,
            ];
            *counters[index] = usize::MAX;
            limiter.register_client_packet(&[0]);
            assert!(limiter.invalid);
            assert!(!limiter.check_if_valid());
        }
    }
}
