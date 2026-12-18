use crate::Limits;
use crate::util::rand_util::generate_random_u8_vec;
use std::time::{Duration, Instant};
use the_fourth_utils::rand;
use tokio::sync::oneshot;

#[derive(Clone)]
pub enum DelayType {
    ArraySort((usize, usize)),
    SpinLoop(Duration),
}

pub struct DelayGenerator {}

impl DelayGenerator {
    pub fn pick_and_perform_delay(delays: &[DelayType]) {
        Self::pick_and_perform_delay_with_limits(delays, &Limits::default());
    }

    pub fn pick_and_perform_delay_with_limits(delays: &[DelayType], limits: &Limits) {
        if !delays.is_empty() {
            Self::perform_delay_with_limits(&delays[rand::random_range(..delays.len())], limits);
        }
    }

    /// Excessive sort requests are skipped. The blocking task owns the permit
    /// until it exits, even if the caller cancels during a sort.
    pub async fn pick_and_perform_delay_async(delays: &[DelayType]) {
        Self::pick_and_perform_delay_async_with_limits(delays, &Limits::default()).await;
    }

    pub async fn pick_and_perform_delay_async_with_limits(delays: &[DelayType], limits: &Limits) {
        if delays.is_empty() {
            return;
        }
        match delays[rand::random_range(..delays.len())] {
            DelayType::SpinLoop(dur) => tokio::time::sleep(dur).await,
            DelayType::ArraySort((size, rounds)) => {
                if !Self::within_budget(size, rounds, limits) {
                    return;
                }
                let Ok(permit) = limits.sort_slots.clone().acquire_owned().await else {
                    return;
                };
                let (worker, lifetime) = oneshot::channel::<()>();
                let _ = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    Self::sort(size, rounds, || !worker.is_closed());
                })
                .await;
                drop(lifetime);
            }
        }
    }

    pub fn perform_delay(delay: &DelayType) {
        Self::perform_delay_with_limits(delay, &Limits::default());
    }

    pub fn perform_delay_with_limits(delay: &DelayType, limits: &Limits) {
        match *delay {
            DelayType::ArraySort((size, rounds)) => {
                if Self::within_budget(size, rounds, limits) {
                    Self::sort(size, rounds, || true);
                }
            }
            DelayType::SpinLoop(duration) => {
                let start = Instant::now();
                while start.elapsed() < duration {
                    std::hint::spin_loop();
                }
            }
        }
    }

    fn within_budget(size: usize, rounds: usize, limits: &Limits) -> bool {
        size <= limits.sort_array_bytes
            && rounds <= limits.sort_rounds
            && size
                .checked_mul(rounds)
                .is_some_and(|n| n <= limits.sort_work_bytes)
    }

    fn sort(size: usize, rounds: usize, mut active: impl FnMut() -> bool) {
        for _ in 0..rounds {
            if !active() {
                break;
            }
            generate_random_u8_vec(size).sort_unstable();
        }
    }
}

#[test]
fn sort_budget_caps_space_and_work() {
    let limits = Limits::default();
    assert!(DelayGenerator::within_budget(65536, 16, &limits));
    assert!(!DelayGenerator::within_budget(65536, 17, &limits));
    assert!(!DelayGenerator::within_budget(65537, 1, &limits));
    assert!(!DelayGenerator::within_budget(0, usize::MAX, &limits));
    assert!(!DelayGenerator::within_budget(usize::MAX, 2, &limits));
}

#[tokio::test]
async fn custom_sort_limits_control_size_work_and_concurrency() {
    let limits = crate::MemoryLimits {
        sort_array_bytes: 8,
        sort_rounds: 3,
        sort_work_bytes: 16,
        concurrent_sorts: 1,
        ..Default::default()
    }
    .build()
    .unwrap();
    assert!(DelayGenerator::within_budget(8, 2, &limits));
    assert!(!DelayGenerator::within_budget(9, 1, &limits));
    assert!(!DelayGenerator::within_budget(8, 3, &limits));
    assert!(!DelayGenerator::within_budget(1, 4, &limits));
    let permit = limits.sort_slots.acquire().await.unwrap();
    let job = DelayGenerator::pick_and_perform_delay_async_with_limits(
        &[DelayType::ArraySort((8, 2))],
        &limits,
    );
    tokio::pin!(job);
    assert!(futures_util::poll!(&mut job).is_pending());
    drop(permit);
    job.await;
}
