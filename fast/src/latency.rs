//! Bounded latency sample storage shared by the recorder and the network report.
//!
//! The flight recorder and the single-shot `net`/`diagnose` reports both need
//! percentiles over an unbounded stream of samples without keeping every
//! sample. They use the same logarithmic histogram so the meaning of a
//! percentile does not depend on which command printed it.

/// How many of the slowest samples an incident bundle keeps.
pub(crate) const SLOW_SAMPLE_COUNT: usize = 16;

/// Nearest-rank over samples, using the lower edge of a logarithmic bucket
/// (eight buckets per power of two). The lower edge is exact below 16 ns and
/// at most 12.5% below a larger sample, before the final conversion to whole
/// microseconds. The 16 slowest values remain exact.
///
/// A sample arriving in the queue after a tick belongs to the next interval.
/// Loss counters are assigned when observed, which can differ from the
/// corresponding sample's dispatch interval.
const HISTOGRAM_BUCKETS: usize = 504;

#[derive(Clone, Debug)]
pub(crate) struct IntervalLatency {
    pub(crate) buckets: [u64; HISTOGRAM_BUCKETS],
    pub(crate) count: u64,
    pub(crate) slowest: Vec<u64>,
    pub(crate) perf_lost: u64,
    pub(crate) queue_lost: u64,
}

impl Default for IntervalLatency {
    fn default() -> Self {
        Self {
            buckets: [0; HISTOGRAM_BUCKETS],
            count: 0,
            slowest: Vec::with_capacity(SLOW_SAMPLE_COUNT),
            perf_lost: 0,
            queue_lost: 0,
        }
    }
}

impl IntervalLatency {
    pub(crate) fn record(&mut self, ns: u64) {
        let index = if ns < 16 {
            ns as usize
        } else {
            let shift = 63 - ns.leading_zeros() - 3;
            16 + (shift as usize - 1) * 8 + ((ns >> shift) as usize - 8)
        };
        self.buckets[index] = self.buckets[index].saturating_add(1);
        self.count = self.count.saturating_add(1);
        let position = self.slowest.partition_point(|&value| value >= ns);
        if position < SLOW_SAMPLE_COUNT {
            if self.slowest.len() == SLOW_SAMPLE_COUNT {
                self.slowest.pop();
            }
            self.slowest.insert(position, ns);
        }
    }

    pub(crate) fn percentile_ns(&self, percentile: u64) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let rank = (self.count as u128 * percentile as u128).div_ceil(100) as u64;
        let mut seen = 0u64;
        for (index, count) in self.buckets.iter().enumerate() {
            seen = seen.saturating_add(*count);
            if seen >= rank {
                return if index < 16 {
                    index as u64
                } else {
                    let offset = index - 16;
                    (8 + (offset % 8) as u64) << (offset / 8 + 1)
                };
            }
        }
        0
    }

    /// Bucket lower bound of `percentile`, in whole microseconds.
    pub(crate) fn percentile_us(&self, percentile: u64) -> u32 {
        u32::try_from(self.percentile_ns(percentile) / 1_000).unwrap_or(u32::MAX)
    }

    pub(crate) fn take_snapshot(&mut self, percentile: u64) -> (u64, u64, Vec<u64>) {
        let value = self.percentile_ns(percentile) / 1_000;
        let count = self.count;
        let slowest = self.slowest.iter().map(|ns| ns / 1_000).collect();
        self.buckets.fill(0);
        self.count = 0;
        self.slowest.clear();
        (value, count, slowest)
    }
}

/// How many samples a single-shot report keeps exactly before folding into
/// the bounded histogram.
///
/// One thousand samples is about ten seconds on one connection at the
/// kernel's 10 ms RTT sampling interval, so an ordinary short run keeps the
/// exact nearest-rank percentiles it always reported. Above it, percentiles
/// become bucket lower bounds, at most 12.5% low, while the sample count
/// stays exact.
pub(crate) const EXACT_SAMPLE_LIMIT: usize = 1024;

/// A bounded multiset of microsecond samples for one connection or one
/// aggregate.
///
/// Samples are kept exactly while the set is small enough for exact
/// percentiles to be cheap; once it exceeds [`EXACT_SAMPLE_LIMIT`], all
/// samples fold into an [`IntervalLatency`] histogram and the exact vector is
/// released. Memory is therefore bounded regardless of run length.
#[derive(Debug, Default, Clone)]
pub(crate) struct LatencySamples {
    /// Samples kept exactly while the set is small.
    exact: Vec<u32>,
    /// Bounded histogram used once the exact set is full.
    histogram: Option<Box<IntervalLatency>>,
    /// Exact number of samples recorded, whether or not they are still held
    /// individually.
    count: u64,
}

impl LatencySamples {
    pub(crate) fn record(&mut self, us: u32) {
        self.count = self.count.saturating_add(1);
        if let Some(histogram) = self.histogram.as_mut() {
            histogram.record(u64::from(us) * 1_000);
            return;
        }
        self.exact.push(us);
        if self.exact.len() > EXACT_SAMPLE_LIMIT {
            let mut histogram = Box::new(IntervalLatency::default());
            for sample in &self.exact {
                histogram.record(u64::from(*sample) * 1_000);
            }
            self.exact = Vec::new();
            self.histogram = Some(histogram);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Exact number of samples recorded.
    pub(crate) fn samples(&self) -> u64 {
        self.count
    }

    /// Number of samples recorded, as a `usize`.
    ///
    /// Kept so existing callers and tests can read a sample set like a slice
    /// without caring whether it has folded into the histogram.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        usize::try_from(self.count).unwrap_or(usize::MAX)
    }

    /// p50, p95 and p99 in microseconds.
    ///
    /// Exact nearest-rank while the exact set is retained; a bucket lower
    /// bound once the bounded histogram is in use.
    pub(crate) fn percentiles_us(&self) -> (u32, u32, u32) {
        if let Some(histogram) = &self.histogram {
            (
                histogram.percentile_us(50),
                histogram.percentile_us(95),
                histogram.percentile_us(99),
            )
        } else {
            crate::stats::percentiles_us(&self.exact)
        }
    }
}

impl PartialEq<Vec<u32>> for LatencySamples {
    fn eq(&self, other: &Vec<u32>) -> bool {
        self.histogram.is_none() && self.exact == *other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actual_percentiles(values: &[u32]) -> (u32, u32, u32) {
        crate::stats::percentiles_us(values)
    }

    #[test]
    fn few_samples_keep_the_exact_nearest_rank_percentiles() {
        let values = [100u32, 300, 200, 50];
        let mut samples = LatencySamples::default();
        for value in values {
            samples.record(value);
        }
        assert_eq!(samples.samples(), 4);
        assert_eq!(samples.percentiles_us(), actual_percentiles(&values));
        assert_eq!(samples.percentiles_us(), (100, 300, 300));
    }

    #[test]
    fn samples_past_the_bound_stay_counted_and_percentiles_are_bucket_lower_bounds() {
        let mut samples = LatencySamples::default();
        let mut values = Vec::new();
        let total = EXACT_SAMPLE_LIMIT + 5_000;
        for i in 0..total {
            let value = 1_000 + u32::try_from(i).unwrap();
            values.push(value);
            samples.record(value);
        }
        assert_eq!(samples.samples(), total as u64);
        assert_eq!(samples.len(), total);
        let exact = actual_percentiles(&values);
        let reported = samples.percentiles_us();
        for (estimate, actual) in [
            (reported.0, exact.0),
            (reported.1, exact.1),
            (reported.2, exact.2),
        ] {
            assert!(estimate > 0);
            assert!(estimate <= actual);
            assert!(
                (u128::from(estimate) + 1) * 8 >= u128::from(actual) * 7,
                "estimate {estimate} is more than 12.5% below {actual}"
            );
        }
    }
}
