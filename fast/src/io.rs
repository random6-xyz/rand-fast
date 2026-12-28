use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use anyhow::{Context, Result};
use aya::{Ebpf, include_bytes_aligned};
use fast_common::{IO_OP_UNMATCHED, IoEvent, io_op_name};

use crate::{
    cli::IoArgs,
    io_request_layout,
    json::{self, Envelope, Format},
    latency::NsSamples,
    process, runtime,
};

/// `block_rq_*` can be bursty on busy devices; 64 pages (256 KiB) per CPU
/// keeps event loss low.
const PERF_PAGE_COUNT: usize = 64;

/// Upper bound on rows in the slow-I/O table (the slowest ones are kept).
const SLOW_TABLE_ROWS: usize = 16;

/// Aggregate counters for one operation kind.
#[derive(Debug, Default, Clone, Copy)]
pub struct OpStats {
    /// Completions of this operation.
    pub count: u64,
    /// Sectors transferred by this operation.
    pub sectors: u64,
}

impl OpStats {
    fn record(&mut self, sectors: u32) {
        self.count += 1;
        self.sectors += u64::from(sectors);
    }
}

/// Per-device statistics: latency samples, operation split, and sectors moved.
#[derive(Debug, Default)]
pub struct DeviceStats {
    /// Latencies observed on this device, bounded per device.
    latencies: NsSamples,
    /// Read completions on this device.
    pub read: OpStats,
    /// Write completions on this device.
    pub write: OpStats,
    /// Completions of any other operation.
    pub other: OpStats,
}

impl DeviceStats {
    fn record(&mut self, event: &IoEvent) {
        self.latencies.record(event.latency_ns);
        match event.op {
            0 => self.read.record(event.sectors),
            1 => self.write.record(event.sectors),
            _ => self.other.record(event.sectors),
        }
    }

    pub(crate) fn count(&self) -> usize {
        usize::try_from(self.latencies.samples()).unwrap_or(usize::MAX)
    }

    pub(crate) fn summary(&self) -> Option<Summary> {
        summary(&self.latencies)
    }

    fn sectors(&self) -> u64 {
        self.read.sectors + self.write.sectors + self.other.sectors
    }
}

/// One row of the slow-I/O table; ordered by latency for a bounded min-heap.
/// Equality is latency-based: two rows with the same latency are
/// interchangeable in the table.
#[derive(Debug, Clone, Copy)]
struct SlowEntry {
    latency_ns: u64,
    event: IoEvent,
}

impl PartialEq for SlowEntry {
    fn eq(&self, other: &Self) -> bool {
        self.latency_ns == other.latency_ns
    }
}

impl Eq for SlowEntry {}

impl Ord for SlowEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.latency_ns.cmp(&other.latency_ns)
    }
}

impl PartialOrd for SlowEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Default slow-I/O threshold, in nanoseconds.
///
/// This is the same 10ms the `--threshold` flag defaults to, and `fast
/// diagnose` uses it so a p99 quoted by either command means the same thing.
pub const DEFAULT_SLOW_THRESHOLD_NS: u64 = 10_000_000;

pub struct IoStats {
    threshold_ns: u64,
    latencies: NsSamples,
    by_device: BTreeMap<u32, DeviceStats>,
    /// Total number of I/Os above the threshold.
    slow: u64,
    /// The `SLOW_TABLE_ROWS` slowest I/Os above the threshold.
    slow_top: std::collections::BinaryHeap<std::cmp::Reverse<SlowEntry>>,
    lost: u64,
    /// Target requests that could not be tracked because the in-flight map was full.
    unmatched: u64,
}

impl IoStats {
    /// Builds a collector that calls anything above `threshold_ns` slow.
    pub fn new(threshold_ns: u64) -> Self {
        Self {
            threshold_ns,
            latencies: NsSamples::default(),
            by_device: BTreeMap::new(),
            slow: 0,
            slow_top: std::collections::BinaryHeap::new(),
            lost: 0,
            unmatched: 0,
        }
    }

    fn record(&mut self, event: IoEvent) {
        if event.op == IO_OP_UNMATCHED {
            self.unmatched = self.unmatched.saturating_add(1);
            return;
        }
        self.latencies.record(event.latency_ns);
        self.by_device.entry(event.dev).or_default().record(&event);
        if event.latency_ns > self.threshold_ns {
            self.slow += 1;
            let entry = std::cmp::Reverse(SlowEntry {
                latency_ns: event.latency_ns,
                event,
            });
            if self.slow_top.len() < SLOW_TABLE_ROWS {
                self.slow_top.push(entry);
            } else if let Some(std::cmp::Reverse(smallest)) = self.slow_top.peek()
                && entry.0 > *smallest
            {
                self.slow_top.pop();
                self.slow_top.push(entry);
            }
        }
    }

    fn record_lost(&mut self, count: u64) {
        self.lost = self.lost.saturating_add(count);
    }

    pub fn summary(&self) -> Option<Summary> {
        summary(&self.latencies)
    }

    /// Number of completions observed.
    pub fn sample_count(&self) -> usize {
        usize::try_from(self.latencies.samples()).unwrap_or(usize::MAX)
    }

    /// Records the kernel's dropped-event count.
    pub fn lost(&self) -> u64 {
        self.lost
    }

    /// Target requests that could not be tracked due to a full in-flight map.
    pub fn unmatched(&self) -> u64 {
        self.unmatched
    }

    /// Number of completions above the slow threshold.
    pub fn slow_count(&self) -> u64 {
        self.slow
    }

    /// The slow threshold this collector was built with, in nanoseconds.
    pub fn threshold_ns(&self) -> u64 {
        self.threshold_ns
    }

    /// Per-device rows, ordered by device id.
    pub fn devices(&self) -> Vec<(u32, &DeviceStats)> {
        self.by_device
            .iter()
            .map(|(dev, stats)| (*dev, stats))
            .collect()
    }

    /// The `SLOW_TABLE_ROWS` slowest completions over the threshold, longest
    /// first, as (thread, sectors, latency in nanoseconds).
    pub fn slow_top(&self) -> Vec<(u32, u32, u64)> {
        self.slow_rows()
            .into_iter()
            .map(|entry| (entry.event.tid, entry.event.sectors, entry.latency_ns))
            .collect()
    }

    /// Slow-I/O table rows, slowest first.
    fn slow_table(&self) -> Vec<SlowEntry> {
        self.slow_rows()
    }

    /// The retained slow rows in publication order: longest latency first, then
    /// by thread, sectors, and device so equal latencies come out the same way
    /// in the text table and the JSON payload. Iterating the heap itself yields
    /// heap order, which is not sorted.
    fn slow_rows(&self) -> Vec<SlowEntry> {
        let mut rows: Vec<_> = self
            .slow_top
            .iter()
            .map(|std::cmp::Reverse(entry)| *entry)
            .collect();
        rows.sort_by(|a, b| {
            b.latency_ns
                .cmp(&a.latency_ns)
                .then(a.event.tid.cmp(&b.event.tid))
                .then(a.event.sectors.cmp(&b.event.sectors))
                .then(a.event.dev.cmp(&b.event.dev))
        });
        rows
    }

    /// Operation split across all devices: (read, write, other).
    fn op_summary(&self) -> (OpStats, OpStats, OpStats) {
        let mut total = (OpStats::default(), OpStats::default(), OpStats::default());
        for device in self.by_device.values() {
            total.0.count += device.read.count;
            total.0.sectors += device.read.sectors;
            total.1.count += device.write.count;
            total.1.sectors += device.write.sectors;
            total.2.count += device.other.count;
            total.2.sectors += device.other.sectors;
        }
        total
    }
}

impl runtime::EventHandler<IoEvent> for IoStats {
    fn on_event(&mut self, event: IoEvent) {
        self.record(event);
    }

    fn on_lost(&mut self, count: u64) {
        self.record_lost(count);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Summary {
    /// Number of completions the percentiles were computed over.
    pub count: usize,
    /// Median latency, in nanoseconds.
    pub p50_ns: u64,
    /// 95th percentile latency, in nanoseconds.
    pub p95_ns: u64,
    /// 99th percentile latency, in nanoseconds.
    pub p99_ns: u64,
    /// Longest single latency, in nanoseconds.
    pub max_ns: u64,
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

fn format_ns(ns: u64) -> String {
    if ns < 1_000 {
        return format!("{ns} ns");
    }
    let us = ns.saturating_add(500) / 1_000;
    if us < 1_000 {
        return format!("{us} µs");
    }
    if ns < 1_000_000_000 {
        return format!("{:.1} ms", ns as f64 / 1_000_000.0);
    }
    format!("{:.2} s", ns as f64 / 1_000_000_000.0)
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    let value = bytes as f64;
    if value < KIB {
        return format!("{bytes} B");
    }
    if value < KIB * KIB {
        return format!("{:.1} KiB", value / KIB);
    }
    if value < KIB * KIB * KIB {
        return format!("{:.1} MiB", value / (KIB * KIB));
    }
    format!("{:.2} GiB", value / (KIB * KIB * KIB))
}

/// Resolves a kernel `dev_t` (major << 20 | minor) to its sysfs device name,
/// for example `vdb1` or `sda`.
fn block_dev_name(dev: u32) -> Option<String> {
    let major = dev >> 20;
    let minor = dev & 0xFFFFF;
    let path = fs::canonicalize(format!("/sys/dev/block/{major}:{minor}")).ok()?;
    Path::new(&path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
}

fn device_label(dev: u32) -> String {
    let major = dev >> 20;
    let minor = dev & 0xFFFFF;
    match block_dev_name(dev) {
        Some(name) => format!("{name} ({major}:{minor})"),
        None => format!("{major}:{minor}"),
    }
}

/// The process's lifetime byte counters from `/proc/<pid>/io`.
///
/// Each counter is optional: the kernel prints `rchar:` and `wchar:` only
/// when it was built with `CONFIG_TASK_IO_ACCOUNTING`, so a missing line is an
/// unmeasured counter, not a zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ProcIo {
    /// Bytes the process read over its lifetime (`rchar`).
    rchar: Option<u64>,
    /// Bytes the process wrote over its lifetime (`wchar`).
    wchar: Option<u64>,
}

/// Parses the `rchar:` and `wchar:` lines of `/proc/<pid>/io`.
fn parse_proc_io(content: &str) -> ProcIo {
    let mut io = ProcIo::default();
    for line in content.lines() {
        if let Some(v) = line.strip_prefix("rchar:") {
            io.rchar = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("wchar:") {
            io.wchar = v.trim().parse().ok();
        }
    }
    io
}

fn read_proc_io(pid: u32) -> Result<ProcIo> {
    let content = fs::read_to_string(format!("/proc/{pid}/io"))
        .with_context(|| format!("failed to read /proc/{pid}/io"))?;
    Ok(parse_proc_io(&content))
}

/// The window's `rchar`/`wchar` bytes: the difference between the end reading
/// and the baseline reading.
///
/// A counter is available only when both readings carried it, and a reading
/// that failed is `None` rather than zero. Treating a failed baseline as
/// `(0, 0)` published the process's lifetime counters as the window's I/O, and
/// treating a failed end read as the baseline published a fabricated zero.
/// Counters only grow, so a decrease saturates at zero; a zero the kernel
/// actually recorded stays zero.
fn io_delta(baseline: Option<ProcIo>, end: Option<ProcIo>) -> ProcIo {
    let (Some(baseline), Some(end)) = (baseline, end) else {
        return ProcIo::default();
    };
    ProcIo {
        rchar: counter_delta(baseline.rchar, end.rchar),
        wchar: counter_delta(baseline.wchar, end.wchar),
    }
}

fn counter_delta(baseline: Option<u64>, end: Option<u64>) -> Option<u64> {
    Some(end?.saturating_sub(baseline?))
}

/// Renders one `/proc/<pid>/io` window counter for the text report.
fn format_proc_bytes(bytes: Option<u64>) -> String {
    match bytes {
        Some(bytes) => format!("{bytes} bytes"),
        None => "unavailable".to_string(),
    }
}

fn print_op_split(read: OpStats, write: OpStats, other: OpStats) {
    let mut parts = Vec::new();
    for (stats, name) in [(read, "read"), (write, "write"), (other, "other")] {
        if stats.count > 0 {
            parts.push(format!(
                "{name} {} ({})",
                stats.count,
                format_bytes(stats.sectors * 512)
            ));
        }
    }
    if parts.is_empty() {
        return;
    }
    println!("ops: {}", parts.join(", "));
}

pub fn run(args: IoArgs) -> Result<()> {
    let pid = args.pid;
    let threshold = args.threshold;
    let process_name =
        process::read_name(pid).with_context(|| format!("cannot read process {pid}"))?;
    let initial_tids =
        process::thread_ids(pid).with_context(|| format!("cannot enumerate threads for {pid}"))?;

    let mut bpf = Ebpf::load(include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/fast-ebpf"
    )))
    .context("failed to load eBPF object; run as root or grant CAP_BPF and CAP_PERFMON")?;
    io_request_layout::configure(&mut bpf)?;
    runtime::attach_raw_tracepoint(&mut bpf, "block_rq_issue")?;
    runtime::attach_raw_tracepoint(&mut bpf, "block_rq_complete")?;

    let mut target_tids = runtime::take_target_map(&mut bpf)?;

    let mut known_tids = BTreeSet::new();
    let mut stats = IoStats::new(threshold.as_nanos() as u64);
    // A reading that failed stays absent: the baseline is not zero, and an end
    // read that failed is not the baseline re-read.
    let io_baseline = read_proc_io(pid).ok();
    let collection = runtime::run_collection(
        &mut bpf,
        &mut target_tids,
        // Pending I/O is keyed by the kernel request pointer; no TID-keyed
        // pending state needs thread-exit cleanup.
        &mut runtime::NoPendingCleanup,
        &mut known_tids,
        &initial_tids,
        &mut stats,
        runtime::CollectionOptions {
            pid,
            duration: args.duration,
            events_map: "IO_EVENTS",
            perf_page_count: PERF_PAGE_COUNT,
            mode: 0,
        },
    )?;

    let io_window = io_delta(io_baseline, read_proc_io(pid).ok());

    if args.format.format == Format::Text {
        println!("PID: {process_name} ({pid})");
        println!(
            "Duration: {}",
            humantime::format_duration(collection.elapsed)
        );
        if collection.interrupted {
            println!("Status: interrupted");
        }
        println!("Samples: {}", stats.sample_count());
        println!("Lost events: {}", stats.lost);
        println!("Unmatched requests: {}", stats.unmatched());
        println!(
            "Slow > {}: {}",
            humantime::format_duration(threshold),
            stats.slow
        );
        println!(
            "rchar: {}, wchar: {}",
            format_proc_bytes(io_window.rchar),
            format_proc_bytes(io_window.wchar)
        );
        println!();

        println!("I/O latency");
        match stats.summary() {
            Some(s) => {
                println!("{:<8}{:>10}", "samples", s.count);
                println!("{:<8}{:>10}", "p50", format_ns(s.p50_ns));
                println!("{:<8}{:>10}", "p95", format_ns(s.p95_ns));
                println!("{:<8}{:>10}", "p99", format_ns(s.p99_ns));
                println!("{:<8}{:>10}", "max", format_ns(s.max_ns));
                let (read, write, other) = stats.op_summary();
                print_op_split(read, write, other);
            }
            None => println!("No I/O samples were collected."),
        }
        println!();

        println!("Per-device latency");
        let devices: Vec<(&u32, &DeviceStats)> = stats.by_device.iter().collect();
        if devices.is_empty() {
            println!("No per-device samples were collected.");
        } else {
            for (dev, device) in devices {
                println!(
                    "dev {:<12} samples {:<6} sectors {}",
                    device_label(*dev),
                    device.count(),
                    device.sectors()
                );
                let (read, write, other) = (device.read, device.write, device.other);
                print_op_split(read, write, other);
                if let Some(s) = device.summary() {
                    println!(
                        "  p50 {:>10} p95 {:>10} p99 {:>10} max {:>10}",
                        format_ns(s.p50_ns),
                        format_ns(s.p95_ns),
                        format_ns(s.p99_ns),
                        format_ns(s.max_ns)
                    );
                }
            }
        }
        println!();

        let slow_rows = stats.slow_table();
        println!(
            "Slow I/O > {} (top {} of {})",
            humantime::format_duration(threshold),
            slow_rows.len(),
            stats.slow
        );
        if slow_rows.is_empty() {
            println!("(none)");
        } else {
            println!(
                "{:>10}  {:<12}  {:<5}  {:>8}  {:>9}  {:>7}",
                "latency", "device", "op", "sectors", "bytes", "tid"
            );
            for row in slow_rows {
                println!(
                    "{:>10}  {:<12}  {:<5}  {:>8}  {:>9}  {:>7}",
                    format_ns(row.latency_ns),
                    device_label(row.event.dev),
                    io_op_name(row.event.op),
                    row.event.sectors,
                    format_bytes(u64::from(row.event.sectors) * 512),
                    row.event.tid
                );
            }
        }
    } else {
        json::emit(
            args.format.format,
            &Envelope::new(
                pid,
                Some(process_name),
                collection.elapsed,
                collection.interrupted,
                collection.process_exited,
                crate::json_payloads::io_json(&stats, io_window.rchar, io_window.wchar),
            ),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn io_event(latency_ms: u64, dev: u32, op: u32, sectors: u32) -> IoEvent {
        IoEvent {
            latency_ns: latency_ms * 1_000_000,
            tid: 1,
            dev,
            sectors,
            op,
        }
    }

    #[test]
    fn counts_slow_and_device() {
        let mut s = IoStats::new(1_000_000);
        s.record(io_event(5, 0x0801, 0, 8));
        s.record(io_event(5, 0x0801, 0, 8));
        assert_eq!(s.slow, 2);
        assert_eq!(s.by_device.len(), 1);
        assert_eq!(s.latencies.len(), 2);

        let mut strict = IoStats::new(10_000_000);
        strict.record(io_event(5, 0x0801, 0, 8));
        assert_eq!(strict.slow, 0);
    }

    #[test]
    fn unmatched_requests_are_counted_without_polluting_latency_samples() {
        let mut stats = IoStats::new(10_000_000);
        stats.record(io_event(0, 0x0801, IO_OP_UNMATCHED, 0));

        assert_eq!(stats.unmatched(), 1);
        assert_eq!(stats.sample_count(), 0);
        assert!(stats.summary().is_none());
        assert!(stats.devices().is_empty());
        assert_eq!(stats.slow_count(), 0);
    }

    #[test]
    fn summary_computed() {
        let mut s = IoStats::new(100_000_000);
        for i in 1..=10u64 {
            s.record(io_event(i, 0, 0, 1));
        }
        let sum = s.summary().unwrap();
        assert!(sum.p50_ns > 0);
        assert_eq!(sum.max_ns, 10_000_000);
    }

    #[test]
    fn splits_operations_per_device() {
        let mut s = IoStats::new(1_000_000_000);
        s.record(io_event(1, 0x0801, 0, 8));
        s.record(io_event(1, 0x0801, 0, 8));
        s.record(io_event(1, 0x0801, 1, 16));
        s.record(io_event(1, 0x0801, 7, 4));
        s.record(io_event(1, 0x0802, 1, 32));

        let device = &s.by_device[&0x0801];
        assert_eq!(device.read.count, 2);
        assert_eq!(device.read.sectors, 16);
        assert_eq!(device.write.count, 1);
        assert_eq!(device.write.sectors, 16);
        assert_eq!(device.other.count, 1);
        assert_eq!(device.other.sectors, 4);
        assert_eq!(device.sectors(), 36);

        let (read, write, other) = s.op_summary();
        assert_eq!(read.count, 2);
        assert_eq!(write.count, 2);
        assert_eq!(write.sectors, 48);
        assert_eq!(other.count, 1);
    }

    #[test]
    fn slow_table_keeps_slowest_rows() {
        let mut s = IoStats::new(1_000_000);
        // 20 slow I/Os strictly above the 1 ms threshold: 2..=21 ms.
        for i in 2..=21u64 {
            s.record(io_event(i, 0x0801, 0, 8));
        }
        assert_eq!(s.slow, 20);
        let rows = s.slow_table();
        assert_eq!(rows.len(), SLOW_TABLE_ROWS);
        // The slowest (21 ms) first, truncated before the fastest (6 ms).
        assert_eq!(rows[0].latency_ns, 21_000_000);
        assert_eq!(rows[SLOW_TABLE_ROWS - 1].latency_ns, 6_000_000);
    }

    #[test]
    fn slow_top_is_longest_first() {
        let mut s = IoStats::new(1_000_000);
        // Recorded in ascending order: heap order would hand them back as-is.
        s.record(io_event(5, 0x0801, 0, 8));
        s.record(io_event(10, 0x0801, 0, 8));
        s.record(io_event(15, 0x0801, 0, 8));

        let latencies: Vec<u64> = s.slow_top().into_iter().map(|(_, _, ns)| ns).collect();
        assert_eq!(latencies, vec![15_000_000, 10_000_000, 5_000_000]);
        // The text table publishes the same order.
        let table: Vec<u64> = s.slow_table().into_iter().map(|r| r.latency_ns).collect();
        assert_eq!(table, latencies);
    }

    #[test]
    fn formats_bytes() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(512 * 1024), "512.0 KiB");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.0 MiB");
    }

    #[test]
    fn formats_seconds() {
        assert_eq!(format_ns(1_250_000_000), "1.25 s");
        assert_eq!(format_ns(2_000_000_000), "2.00 s");
    }

    #[test]
    fn proc_io_parsing_keeps_absent_keys_absent() {
        let io = parse_proc_io("rchar: 4096\nwchar: 0\nsyscr: 3\n");
        assert_eq!(io.rchar, Some(4096));
        // A zero the kernel recorded is a measurement, not a missing key.
        assert_eq!(io.wchar, Some(0));

        // A kernel built without CONFIG_TASK_IO_ACCOUNTING prints neither line.
        assert_eq!(parse_proc_io(""), ProcIo::default());
        assert_eq!(parse_proc_io("syscr: 0\nsyscw: 0\n"), ProcIo::default());
        // An unparsable counter is not a zero either.
        assert_eq!(parse_proc_io("rchar: n/a\nwchar: n/a\n"), ProcIo::default());
        // One missing key leaves the other counter readable on its own.
        assert_eq!(
            parse_proc_io("wchar: 17\n"),
            ProcIo {
                rchar: None,
                wchar: Some(17)
            }
        );
    }

    #[test]
    fn io_delta_requires_both_readings_and_both_keys() {
        let baseline = ProcIo {
            rchar: Some(100),
            wchar: Some(40),
        };
        let end = ProcIo {
            rchar: Some(250),
            wchar: Some(90),
        };

        // Both readings and both keys: the window's difference.
        assert_eq!(
            io_delta(Some(baseline), Some(end)),
            ProcIo {
                rchar: Some(150),
                wchar: Some(50)
            }
        );
        // A failed baseline read is not a zero baseline: differencing against it
        // would publish the process's lifetime counters as the window's I/O.
        assert_eq!(io_delta(None, Some(end)), ProcIo::default());
        // A failed end read is not the baseline re-read: that fabricates a zero.
        assert_eq!(io_delta(Some(baseline), None), ProcIo::default());
        assert_eq!(io_delta(None, None), ProcIo::default());
        // Equal readings mean the window really saw nothing: a measured zero
        // stays zero.
        assert_eq!(
            io_delta(Some(end), Some(end)),
            ProcIo {
                rchar: Some(0),
                wchar: Some(0)
            }
        );
        // A key the kernel did not print leaves only that counter unavailable.
        let partial_baseline = ProcIo {
            rchar: Some(100),
            wchar: None,
        };
        let partial_end = ProcIo {
            rchar: Some(250),
            wchar: None,
        };
        assert_eq!(
            io_delta(Some(partial_baseline), Some(partial_end)),
            ProcIo {
                rchar: Some(150),
                wchar: None
            }
        );
        // Counters only grow; a decrease saturates at zero rather than wrapping.
        assert_eq!(
            io_delta(Some(end), Some(baseline)),
            ProcIo {
                rchar: Some(0),
                wchar: Some(0)
            }
        );
    }

    #[test]
    fn unavailable_proc_io_counters_are_named_in_the_text_report() {
        assert_eq!(format_proc_bytes(Some(0)), "0 bytes");
        assert_eq!(format_proc_bytes(Some(4096)), "4096 bytes");
        assert_eq!(format_proc_bytes(None), "unavailable");
    }

    #[test]
    fn op_names() {
        assert_eq!(io_op_name(0), "read");
        assert_eq!(io_op_name(1), "write");
        assert_eq!(io_op_name(7), "other");
        assert_eq!(io_op_name(IO_OP_UNMATCHED), "unmatched");
    }

    fn nearest_rank_ns(sorted: &[u64], percentile: usize) -> u64 {
        let rank = sorted.len().saturating_mul(percentile).saturating_add(99) / 100;
        sorted[rank.saturating_sub(1)]
    }

    fn raw_io_event(latency_ns: u64, dev: u32, op: u32) -> IoEvent {
        IoEvent {
            latency_ns,
            tid: 1,
            dev,
            sectors: 8,
            op,
        }
    }

    #[test]
    fn short_run_percentiles_match_the_old_nearest_rank() {
        let mut s = IoStats::new(1_000_000);
        let values = [40_000u64, 10_000, 30_000, 20_000];
        for latency_ns in values {
            s.record(raw_io_event(latency_ns, 0x0801, 0));
        }
        let mut sorted = values.to_vec();
        sorted.sort_unstable();
        let summary = s.summary().unwrap();
        assert_eq!(summary.count, values.len());
        assert_eq!(summary.p50_ns, nearest_rank_ns(&sorted, 50));
        assert_eq!(summary.p95_ns, nearest_rank_ns(&sorted, 95));
        assert_eq!(summary.p99_ns, nearest_rank_ns(&sorted, 99));
        assert_eq!(summary.max_ns, 40_000);
        assert_eq!(
            (
                summary.p50_ns,
                summary.p95_ns,
                summary.p99_ns,
                summary.max_ns
            ),
            (20_000, 40_000, 40_000, 40_000)
        );

        let device = &s.by_device[&0x0801];
        let device_summary = device.summary().unwrap();
        assert_eq!(device_summary.count, values.len());
        assert_eq!(
            (
                device_summary.p50_ns,
                device_summary.p95_ns,
                device_summary.p99_ns,
                device_summary.max_ns,
            ),
            (20_000, 40_000, 40_000, 40_000)
        );
    }

    #[test]
    fn past_the_sample_bound_keeps_counts_totals_and_bucket_error() {
        let threshold = 1_000_000u64;
        let mut s = IoStats::new(threshold);
        let total = crate::latency::SINGLE_SHOT_EXACT_SAMPLE_LIMIT + 4_096;
        let mut values = Vec::with_capacity(total);
        let mut expected_slow = 0u64;
        for i in 0..total {
            let latency_ns = 1_000 + u64::try_from(i).unwrap() * 100;
            if latency_ns > threshold {
                expected_slow += 1;
            }
            values.push(latency_ns);
            s.record(raw_io_event(latency_ns, 0x0801, 0));
        }
        s.record_lost(5);

        assert_eq!(s.sample_count(), total);
        assert_eq!(s.slow_count(), expected_slow);
        assert_eq!(s.lost(), 5);
        let summary = s.summary().unwrap();
        assert_eq!(summary.count, total);
        assert_eq!(summary.max_ns, *values.iter().max().unwrap());

        let device = &s.by_device[&0x0801];
        assert_eq!(device.count(), total);
        assert_eq!(device.read.count, total as u64);
        let device_summary = device.summary().unwrap();
        assert_eq!(device_summary.count, total);
        assert_eq!(device_summary.max_ns, summary.max_ns);

        let mut sorted = values;
        sorted.sort_unstable();
        let actual = (
            nearest_rank_ns(&sorted, 50),
            nearest_rank_ns(&sorted, 95),
            nearest_rank_ns(&sorted, 99),
        );
        for (p50, p95, p99) in [
            (summary.p50_ns, summary.p95_ns, summary.p99_ns),
            (
                device_summary.p50_ns,
                device_summary.p95_ns,
                device_summary.p99_ns,
            ),
        ] {
            for (estimate, actual) in [(p50, actual.0), (p95, actual.1), (p99, actual.2)] {
                assert!(estimate > 0);
                assert!(estimate <= actual);
                assert!(
                    (u128::from(estimate) + 1) * 8 >= u128::from(actual) * 7,
                    "estimate {estimate} is more than 12.5% below {actual}"
                );
            }
        }
    }

    #[test]
    fn empty_io_reports_no_summary_or_samples() {
        let s = IoStats::new(10_000_000);
        assert_eq!(s.sample_count(), 0);
        assert!(s.summary().is_none());
        assert!(s.devices().is_empty());
    }
}
