use std::collections::BTreeMap;

use fast_common::{SLOW_1MS_NS, SLOW_10MS_NS, SLOW_50MS_NS, SchedulerLatencyEvent};

use crate::latency::NsSamples;

#[derive(Debug, Default)]
pub struct Statistics {
    latencies: NsSamples,
    by_cpu: BTreeMap<u32, NsSamples>,
    slow_1ms: u64,
    slow_10ms: u64,
    slow_50ms: u64,
    lost_events: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub count: usize,
    pub p50_ns: u64,
    pub p95_ns: u64,
    pub p99_ns: u64,
    pub max_ns: u64,
}

impl Statistics {
    pub fn record(&mut self, event: SchedulerLatencyEvent) {
        let latency = event.latency_ns;
        self.latencies.record(latency);
        self.by_cpu
            .entry(event.run_cpu)
            .or_default()
            .record(latency);

        if latency > SLOW_1MS_NS {
            self.slow_1ms += 1;
        }
        if latency > SLOW_10MS_NS {
            self.slow_10ms += 1;
        }
        if latency > SLOW_50MS_NS {
            self.slow_50ms += 1;
        }
    }

    pub fn record_lost(&mut self, count: u64) {
        self.lost_events = self.lost_events.saturating_add(count);
    }

    pub fn summary(&self) -> Option<Summary> {
        summary(&self.latencies)
    }

    pub fn cpu_summaries(&self) -> impl Iterator<Item = (u32, Summary)> + '_ {
        self.by_cpu
            .iter()
            .filter_map(|(&cpu, latencies)| summary(latencies).map(|summary| (cpu, summary)))
    }

    pub fn slow_1ms(&self) -> u64 {
        self.slow_1ms
    }

    pub fn slow_10ms(&self) -> u64 {
        self.slow_10ms
    }

    pub fn slow_50ms(&self) -> u64 {
        self.slow_50ms
    }

    pub fn sample_count(&self) -> usize {
        usize::try_from(self.latencies.samples()).unwrap_or(usize::MAX)
    }

    pub fn lost_events(&self) -> u64 {
        self.lost_events
    }
}

/// Percentiles of a set of microsecond samples, returned as `(p50, p95, p99)`.
///
/// An empty input yields zeroes so callers can format a row without branching
/// on whether any sample was collected. The nearest-rank method matches the
/// one used for scheduler latencies, so the numbers line up across reports.
pub fn percentiles_us(values: &[u32]) -> (u32, u32, u32) {
    if values.is_empty() {
        return (0, 0, 0);
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    (
        nearest_rank(&sorted, 50),
        nearest_rank(&sorted, 95),
        nearest_rank(&sorted, 99),
    )
}

fn summary(samples: &NsSamples) -> Option<Summary> {
    if samples.is_empty() {
        return None;
    }

    let (p50_ns, p95_ns, p99_ns) = samples.percentiles_ns();
    Some(Summary {
        count: usize::try_from(samples.samples()).unwrap_or(usize::MAX),
        p50_ns,
        p95_ns,
        p99_ns,
        max_ns: samples.max_ns(),
    })
}

pub(crate) fn nearest_rank<T: Copy + Ord>(sorted: &[T], percentile: usize) -> T {
    let rank = sorted.len().saturating_mul(percentile).saturating_add(99) / 100;
    sorted[rank.saturating_sub(1)]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(latency_ns: u64, run_cpu: u32) -> SchedulerLatencyEvent {
        SchedulerLatencyEvent {
            latency_ns,
            wake_ns: 0,
            run_ns: latency_ns,
            tid: 1,
            wake_cpu: 0,
            run_cpu,
            reserved: 0,
        }
    }

    #[test]
    fn computes_nearest_rank_percentiles() {
        let mut stats = Statistics::default();
        for latency in [40, 10, 30, 20] {
            stats.record(event(latency, 0));
        }

        assert_eq!(
            stats.summary(),
            Some(Summary {
                count: 4,
                p50_ns: 20,
                p95_ns: 40,
                p99_ns: 40,
                max_ns: 40,
            })
        );
    }

    #[test]
    fn computes_cpu_summaries() {
        let mut stats = Statistics::default();
        stats.record(event(10, 2));
        stats.record(event(30, 2));
        stats.record(event(20, 4));

        let summaries: Vec<_> = stats.cpu_summaries().collect();
        assert_eq!(summaries[0].0, 2);
        assert_eq!(summaries[0].1.count, 2);
        assert_eq!(summaries[1].0, 4);
        assert_eq!(summaries[1].1.count, 1);
    }

    #[test]
    fn counts_slow_events_and_losses() {
        let mut stats = Statistics::default();
        stats.record(event(SLOW_1MS_NS + 1, 0));
        stats.record(event(SLOW_10MS_NS + 1, 0));
        stats.record(event(SLOW_50MS_NS + 1, 0));
        stats.record_lost(2);

        assert_eq!(stats.slow_1ms(), 3);
        assert_eq!(stats.slow_10ms(), 2);
        assert_eq!(stats.slow_50ms(), 1);
        assert_eq!(stats.lost_events(), 2);
    }

    #[test]
    fn empty_statistics_have_no_summary() {
        assert!(Statistics::default().summary().is_none());
    }

    #[test]
    fn computes_microsecond_percentiles() {
        assert_eq!(percentiles_us(&[]), (0, 0, 0));
        assert_eq!(percentiles_us(&[40, 10, 30, 20]), (20, 40, 40));
        assert_eq!(percentiles_us(&[5]), (5, 5, 5));
    }

    #[test]
    fn short_run_percentiles_match_the_old_nearest_rank() {
        let values = [7u64, 40, 10, 30, 20, 25];
        let mut stats = Statistics::default();
        for latency in values {
            stats.record(event(latency, 0));
        }
        let mut sorted = values.to_vec();
        sorted.sort_unstable();
        let expected = Summary {
            count: values.len(),
            p50_ns: nearest_rank(&sorted, 50),
            p95_ns: nearest_rank(&sorted, 95),
            p99_ns: nearest_rank(&sorted, 99),
            max_ns: *sorted.last().unwrap(),
        };
        assert_eq!(stats.summary(), Some(expected));
        let summaries: Vec<_> = stats.cpu_summaries().collect();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].1, expected);
    }

    #[test]
    fn past_the_sample_bound_keeps_counts_slow_totals_and_bucket_error() {
        let mut stats = Statistics::default();
        let total = crate::latency::SINGLE_SHOT_EXACT_SAMPLE_LIMIT + 4_096;
        let mut values = Vec::with_capacity(total);
        let mut slow_1ms = 0u64;
        let mut slow_10ms = 0u64;
        let mut slow_50ms = 0u64;
        for i in 0..total {
            let latency = if i % 10_000 == 0 {
                SLOW_50MS_NS + 1
            } else {
                1_000 + u64::try_from(i).unwrap()
            };
            if latency > SLOW_1MS_NS {
                slow_1ms += 1;
            }
            if latency > SLOW_10MS_NS {
                slow_10ms += 1;
            }
            if latency > SLOW_50MS_NS {
                slow_50ms += 1;
            }
            values.push(latency);
            stats.record(event(latency, 0));
        }
        stats.record_lost(3);

        assert_eq!(stats.sample_count(), total);
        assert_eq!(stats.slow_1ms(), slow_1ms);
        assert_eq!(stats.slow_10ms(), slow_10ms);
        assert_eq!(stats.slow_50ms(), slow_50ms);
        assert_eq!(stats.lost_events(), 3);

        let summary = stats.summary().unwrap();
        assert_eq!(summary.count, total);
        assert_eq!(summary.max_ns, *values.iter().max().unwrap());
        let mut sorted = values;
        sorted.sort_unstable();
        let actual = (
            nearest_rank(&sorted, 50),
            nearest_rank(&sorted, 95),
            nearest_rank(&sorted, 99),
        );
        for (estimate, actual) in [
            (summary.p50_ns, actual.0),
            (summary.p95_ns, actual.1),
            (summary.p99_ns, actual.2),
        ] {
            assert!(estimate > 0);
            assert!(estimate <= actual);
            assert!(
                (u128::from(estimate) + 1) * 8 >= u128::from(actual) * 7,
                "estimate {estimate} is more than 12.5% below {actual}"
            );
        }

        let summaries: Vec<_> = stats.cpu_summaries().collect();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].1.count, total);
        assert_eq!(summaries[0].1.max_ns, summary.max_ns);
    }

    #[test]
    fn empty_statistics_have_no_samples_or_summary() {
        let stats = Statistics::default();
        assert_eq!(stats.sample_count(), 0);
        assert!(stats.summary().is_none());
        assert_eq!(stats.cpu_summaries().count(), 0);
    }
}
