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

/// How many samples each single-shot aggregate collector set keeps exactly
/// before folding into the bounded histogram.
///
/// The recorder and per-connection `net` sets use [`EXACT_SAMPLE_LIMIT`]
/// because each covers one interval or one connection. `sched`, `io` and
/// `off-cpu` instead aggregate every event in the run into one set (plus one
/// per CPU or per device). A busy guest can produce many thousands of
/// scheduler and block-I/O samples in a few seconds, and the real-kernel QEMU
/// gate and the ranking evaluation gate compare exact percentile values. A
/// 1024-sample bound would push an ordinary short run (the default 10 s, and
/// the guest runs) onto bucket lower bounds. Keeping 65536 samples per set
/// (512 KiB of exact u64 samples) keeps those runs exact while still bounding
/// a long run: beyond that, samples fold into the histogram and percentiles
/// become bucket lower bounds, at most 12.5% low, while counts and totals stay
/// exact.
pub(crate) const SINGLE_SHOT_EXACT_SAMPLE_LIMIT: usize = 65_536;

/// Bounded sample storage with an exact vector up to a compile-time limit.
///
/// Samples are stored in nanoseconds internally. Once the set exceeds
/// `LIMIT`, all samples fold into an [`IntervalLatency`] histogram and the
/// exact vector is released, so memory is bounded regardless of run length.
/// The count, running sum and maximum stay exact either way.
#[derive(Debug, Default, Clone)]
struct BoundedSamples<const LIMIT: usize> {
    /// Samples kept exactly while the set is small.
    exact: Vec<u64>,
    /// Bounded histogram used once the exact set is full.
    histogram: Option<Box<IntervalLatency>>,
    /// Exact number of samples recorded, whether or not they are still held
    /// individually.
    count: u64,
    /// Exact running sum of every sample recorded.
    sum_ns: u64,
    /// Largest sample recorded, or zero when empty.
    max_ns: u64,
}

impl<const LIMIT: usize> BoundedSamples<LIMIT> {
    fn record(&mut self, ns: u64) {
        self.count = self.count.saturating_add(1);
        self.sum_ns = self.sum_ns.saturating_add(ns);
        self.max_ns = self.max_ns.max(ns);
        if let Some(histogram) = self.histogram.as_mut() {
            histogram.record(ns);
            return;
        }
        self.exact.push(ns);
        if self.exact.len() > LIMIT {
            let mut histogram = Box::new(IntervalLatency::default());
            for sample in &self.exact {
                histogram.record(*sample);
            }
            self.exact = Vec::new();
            self.histogram = Some(histogram);
        }
    }

    fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Exact number of samples recorded.
    fn samples(&self) -> u64 {
        self.count
    }

    /// Exact sum of every sample recorded, in nanoseconds.
    fn total_ns(&self) -> u64 {
        self.sum_ns
    }

    /// Largest sample recorded, or zero when empty.
    fn max_ns(&self) -> u64 {
        self.max_ns
    }

    /// p50, p95 and p99 in nanoseconds.
    ///
    /// Exact nearest-rank while the exact set is retained; a bucket lower
    /// bound once the bounded histogram is in use. An empty set reports zero.
    fn percentiles_ns(&self) -> (u64, u64, u64) {
        if self.count == 0 {
            return (0, 0, 0);
        }
        if let Some(histogram) = &self.histogram {
            return (
                histogram.percentile_ns(50),
                histogram.percentile_ns(95),
                histogram.percentile_ns(99),
            );
        }
        let mut sorted = self.exact.clone();
        sorted.sort_unstable();
        (
            crate::stats::nearest_rank(&sorted, 50),
            crate::stats::nearest_rank(&sorted, 95),
            crate::stats::nearest_rank(&sorted, 99),
        )
    }
}

/// A bounded multiset of microsecond samples for one connection or one
/// aggregate.
///
/// Samples are kept exactly while the set is small enough for exact
/// percentiles to be cheap; once it exceeds [`EXACT_SAMPLE_LIMIT`], all
/// samples fold into an [`IntervalLatency`] histogram and the exact vector is
/// released. Memory is therefore bounded regardless of run length.
#[derive(Debug, Default, Clone)]
pub(crate) struct LatencySamples {
    inner: BoundedSamples<EXACT_SAMPLE_LIMIT>,
}

impl LatencySamples {
    pub(crate) fn record(&mut self, us: u32) {
        self.inner.record(u64::from(us) * 1_000);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Exact number of samples recorded.
    pub(crate) fn samples(&self) -> u64 {
        self.inner.samples()
    }

    /// Number of samples recorded, as a `usize`.
    ///
    /// Kept so existing callers and tests can read a sample set like a slice
    /// without caring whether it has folded into the histogram.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        usize::try_from(self.inner.samples()).unwrap_or(usize::MAX)
    }

    /// p50, p95 and p99 in microseconds.
    ///
    /// Exact nearest-rank while the exact set is retained; a bucket lower
    /// bound once the bounded histogram is in use.
    pub(crate) fn percentiles_us(&self) -> (u32, u32, u32) {
        if let Some(histogram) = &self.inner.histogram {
            return (
                histogram.percentile_us(50),
                histogram.percentile_us(95),
                histogram.percentile_us(99),
            );
        }
        let exact: Vec<u32> = self
            .inner
            .exact
            .iter()
            .map(|ns| u32::try_from(ns / 1_000).unwrap_or(u32::MAX))
            .collect();
        crate::stats::percentiles_us(&exact)
    }
}

impl PartialEq<Vec<u32>> for LatencySamples {
    fn eq(&self, other: &Vec<u32>) -> bool {
        self.inner.histogram.is_none()
            && self.inner.exact.len() == other.len()
            && self
                .inner
                .exact
                .iter()
                .zip(other.iter())
                .all(|(ns, us)| *ns == u64::from(*us) * 1_000)
    }
}

/// A bounded multiset of nanosecond samples for the single-shot aggregate
/// collectors (`sched`, `io` and `off-cpu`).
///
/// Samples are kept exactly up to [`SINGLE_SHOT_EXACT_SAMPLE_LIMIT`] per set;
/// past that they fold into an [`IntervalLatency`] histogram. The count, sum
/// and maximum stay exact, and an empty set reports zero.
#[derive(Debug, Default, Clone)]
pub(crate) struct NsSamples {
    inner: BoundedSamples<SINGLE_SHOT_EXACT_SAMPLE_LIMIT>,
}

impl NsSamples {
    pub(crate) fn record(&mut self, ns: u64) {
        self.inner.record(ns);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Exact number of samples recorded.
    pub(crate) fn samples(&self) -> u64 {
        self.inner.samples()
    }

    /// Exact sum of every sample recorded, in nanoseconds.
    pub(crate) fn total_ns(&self) -> u64 {
        self.inner.total_ns()
    }

    /// Largest sample recorded, or zero when empty.
    pub(crate) fn max_ns(&self) -> u64 {
        self.inner.max_ns()
    }

    /// p50, p95 and p99 in nanoseconds.
    ///
    /// Exact nearest-rank while the exact set is retained; a bucket lower
    /// bound once the bounded histogram is in use. An empty set reports zero.
    pub(crate) fn percentiles_ns(&self) -> (u64, u64, u64) {
        self.inner.percentiles_ns()
    }

    /// Number of samples recorded, as a `usize`.
    ///
    /// Kept so existing tests can read a sample set like a slice without
    /// caring whether it has folded into the histogram.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        usize::try_from(self.inner.samples()).unwrap_or(usize::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::nearest_rank;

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

    #[test]
    fn ns_samples_are_exact_for_a_short_run_and_zero_when_empty() {
        let empty = NsSamples::default();
        assert_eq!(empty.samples(), 0);
        assert_eq!(empty.total_ns(), 0);
        assert_eq!(empty.max_ns(), 0);
        assert_eq!(empty.percentiles_ns(), (0, 0, 0));

        let values = [40u64, 10, 30, 20];
        let mut samples = NsSamples::default();
        for value in values {
            samples.record(value);
        }
        assert_eq!(samples.samples(), 4);
        assert_eq!(samples.total_ns(), 100);
        assert_eq!(samples.max_ns(), 40);
        let mut sorted = values.to_vec();
        sorted.sort_unstable();
        let expected = (
            nearest_rank(&sorted, 50),
            nearest_rank(&sorted, 95),
            nearest_rank(&sorted, 99),
        );
        assert_eq!(samples.percentiles_ns(), expected);
        assert_eq!(samples.percentiles_ns(), (20, 40, 40));
    }

    #[test]
    fn ns_samples_past_the_bound_keep_totals_exact_and_bucket_error() {
        let mut samples = NsSamples::default();
        let mut values = Vec::new();
        let total = SINGLE_SHOT_EXACT_SAMPLE_LIMIT + 5_000;
        let mut expected_sum = 0u64;
        for i in 0..total {
            let value = 1_000 + u64::try_from(i).unwrap();
            values.push(value);
            expected_sum = expected_sum.saturating_add(value);
            samples.record(value);
        }
        assert_eq!(samples.samples(), total as u64);
        assert_eq!(samples.total_ns(), expected_sum);
        assert_eq!(samples.max_ns(), *values.last().unwrap());

        let mut sorted = values;
        sorted.sort_unstable();
        let actual = (
            nearest_rank(&sorted, 50),
            nearest_rank(&sorted, 95),
            nearest_rank(&sorted, 99),
        );
        let reported = samples.percentiles_ns();
        for (estimate, actual) in [
            (reported.0, actual.0),
            (reported.1, actual.1),
            (reported.2, actual.2),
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
