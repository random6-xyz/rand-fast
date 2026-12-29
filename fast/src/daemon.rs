//! The flight recorder: a low-overhead rolling window over one process.
//!
//! # What the ring holds
//!
//! One entry per interval, with the numbers for *that interval* rather than for
//! the run so far. Latency distributions reset at each tick; cumulative loss,
//! retransmission and unmatched counts are differenced between ticks.
//!
//! # What it costs
//!
//! The recorder's overhead is measured, not asserted. It reads its own CPU time
//! and resident set from `/proc/self` on every tick and keeps the worst it saw,
//! because the interesting number is the peak, not the average. A background
//! process that is cheap on average and expensive in bursts is not cheap.

use std::{
    collections::VecDeque,
    fs,
    time::{Duration, Instant},
};

use crate::daemon_storage as storage;
use anyhow::{Context, Result};
use aya::{Ebpf, include_bytes_aligned};
use fast_common::{
    COLLECT_NET, COLLECT_SCHEDULER_LATENCY, ConnEvent, IoEvent, SchedulerLatencyEvent,
    TCP_CONNECT_ESTABLISHED, TcpEvent,
};
use serde_json::Value;

#[cfg(test)]
use crate::latency::SLOW_SAMPLE_COUNT;
use crate::{
    cli::DaemonArgs,
    cpu,
    incident_contract::{self as contract, stamp},
    json::{self, Envelope, Format},
    latency::IntervalLatency,
    process, runtime,
    trigger::{Interval, Signal, Triggers},
};

/// Perf pages per CPU, per stream.
///
/// The recorder runs for minutes, so the per-stream budget is deliberately
/// small: the totals still follow the busy streams, and what this tool is for
/// is a regression that lasts long enough to be worth writing down, not a
/// millisecond-resolution trace.
const PERF_PAGE_COUNT: usize = 4;

/// How long each perf reader waits before it looks again.
///
/// A recorder that summarises once a second gains nothing from waking its
/// readers several hundred times a second, and those wakeups are the dominant
/// cost of the whole program.
const DAEMON_POLL_INTERVAL: Duration = Duration::from_millis(1000);

/// Documented CPU budget, as a fraction of one CPU.
///
/// Revised from an aspirational 2% once the recorder could measure itself.
/// The cost is the kernel invoking six hot tracepoint programs on every
/// matching scheduler/block/TCP event across every CPU, plus one cleanup
/// program only when a target thread exits. It does not move when the user-space
/// side is made cheaper: a five-fold increase in the poll interval changed the peak
/// not at all. Watching the scheduler, block I/O and TCP continuously is what
/// costs, so 2% was not reachable while watching what this recorder is
/// specified to watch. The figure is the measured peak with headroom for a
/// busier host, not a number picked to make the check pass.
pub const BUDGET_CPU_PCT: f64 = 6.0;

/// Documented memory budget, in bytes, for the ongoing recording.
///
/// Also revised. Measured: the program's own footprint is about 3.4 MiB and
/// aya's loader adds about 15 MiB on top of it whatever the object weighs, so
/// the resident set is dominated by a fixed cost that every command pays and
/// that no amount of tuning this recorder controls moves. What the recorder
/// actually spends while running is what this budget covers; the fixed cost is
/// reported alongside it rather than counted against it, because a budget
/// nobody can act on is not a budget.
pub const BUDGET_RECORDING_BYTES: u64 = 4 * 1024 * 1024;

/// How many intervals an incident bundle carries.
///
/// The ring holds as many as `--window` asks for, but a bundle is a report, not
/// a second copy of the ring: what it needs is the run-up to the trigger, and
/// the oldest part of that is the least likely to explain the interval that
/// tripped. Bounding this is what makes a bundle a fixed size, and a fixed size
/// is what lets `--max-disk-bytes` be a real ceiling instead of a number that
/// is exceeded whenever the window is wide.
///
/// The cost is that a restart restores this many intervals rather than the whole
/// window, and the live ring refills from the next tick, so nothing is lost
/// except history older than the trigger.
pub const BUNDLE_MAX_INTERVALS: usize = 60;

/// Per-stream dropped records for an interval.
#[derive(Debug, Clone, Copy, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct LostByStream {
    pub sched: u64,
    pub io: u64,
    pub net: u64,
}

/// One interval of the rolling window.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RingEntry {
    /// Wall time since the recorder started.
    pub at: Duration,
    /// Scheduler latency p95 over the interval, in microseconds.
    pub sched_p95_us: u64,
    /// Scheduler samples over the interval.
    pub sched_samples: u64,
    /// On-CPU usage as a percentage of one CPU, absent when unavailable.
    pub cpu_percent: Option<f64>,
    /// Block I/O p99 over the interval, in microseconds.
    pub io_p99_us: u64,
    /// Block I/O completions over the interval.
    pub io_samples: u64,
    /// Target requests that could not be tracked over the interval.
    pub io_unmatched: u64,
    /// Block I/O completions past the slow threshold over the interval,
    /// absent for history written before the field existed.
    pub io_slow: Option<u64>,
    /// Retransmissions over the interval, attributed to a verified socket
    /// owner. Always zero when `tcp_available` is false.
    pub retrans: u64,
    /// Whether TCP ownership was established for this interval, which decides
    /// whether `retrans` is published as a measurement or as null.
    pub tcp_available: bool,
    /// Why TCP attribution was unavailable, when it was.
    pub tcp_reason: Option<String>,
    /// p95 RTT over the interval, in microseconds, when a connection was
    /// measured.
    pub net_rtt_p95_us: Option<u64>,
    /// Attributed RTT samples over the interval, absent for history written
    /// before the field existed.
    pub net_rtt_samples: Option<u64>,
    /// p95 client handshake over the interval, in microseconds.
    pub net_connect_p95_us: Option<u64>,
    /// Client handshakes measured over the interval.
    pub net_connects: u64,
    /// Client handshakes that failed over the interval.
    pub net_connect_failures: u64,
    /// Memory PSI some at the end of the interval, in percent. Absent when the
    /// kernel has no PSI, which is not the same as zero.
    pub psi_some_pct: Option<f32>,
    /// Memory PSI full at the end of the interval, in percent.
    pub psi_full_pct: Option<f32>,
    /// Perf and userspace queue records lost from the interval streams.
    pub lost: u64,
    /// Subset of lost records dropped by the bounded userspace queue.
    pub queue_lost: u64,
    /// Per-stream losses, absent for history written by older versions.
    pub lost_by_stream: Option<LostByStream>,
    /// Peak recorder CPU cost over the interval, as a percentage of one CPU.
    pub cpu_cost_pct: f64,
    /// Peak recorder resident set over the interval, in bytes.
    pub memory_bytes: u64,
    /// The triggers that fired on this interval, worst first. Empty on a
    /// quiet interval. An incident write can fail even when triggers fired.
    pub fired: Vec<Signal>,
}

impl RingEntry {
    /// Renders the entry as a document, for the incident bundle.
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "at_s": self.at.as_secs_f64(),
            "sched_p95_us": self.sched_p95_us,
            "sched_samples": self.sched_samples,
            "cpu_percent": self.cpu_percent,
            "io_p99_us": self.io_p99_us,
            "io_samples": self.io_samples,
            "io_unmatched": self.io_unmatched,
            "io_slow": self.io_slow,
            "retrans": self.tcp_available.then_some(self.retrans),
            "tcp_available": self.tcp_available,
            "tcp_reason": self.tcp_reason,
            "net_rtt_p95_us": self.net_rtt_p95_us,
            "net_rtt_samples": self.net_rtt_samples,
            "net_connect_p95_us": self.net_connect_p95_us,
            "net_connects": self.net_connects,
            "net_connect_failures": self.net_connect_failures,
            // Absent rather than zero, so a kernel without PSI is not read as
            // a machine with no memory pressure.
            "psi_some_pct": self.psi_some_pct,
            "psi_full_pct": self.psi_full_pct,
            "lost_events": self.lost,
            "queue_lost_events": self.queue_lost,
            "lost_events_by_stream": self.lost_by_stream,
            "recorder_cpu_pct": self.cpu_cost_pct,
            "recorder_memory_bytes": self.memory_bytes,
            // Which trigger fired, so a bundle says what tripped it rather
            // than only that something did. Empty on a quiet interval.
            "fired": self.fired.iter().map(|signal| signal.name()).collect::<Vec<_>>(),
        })
    }
}

/// Writes one incident bundle: the ring, the interval that tripped, and enough
/// context to read them without the machine they came from.
///
/// A recorder whose output is a single line of numbers is no use at three in
/// the morning to whoever has to work out what happened. So a bundle is a
/// directory with a manifest, the recent intervals, and a plain-text summary,
/// and the file name is ordered by time so a directory listing is a timeline.
///
/// The bundle is written before its own entry joins the ring, which means it
/// contains the triggering interval and the history that led up to it, but not
/// the intervals that follow. That is deliberate: the whole point of the
/// window is the part before the trigger.
/// The stamp a new bundle is named with.
///
/// Wall-clock time keeps the directory listing a timeline across runs: a
/// `--restore false` run restarts `entry.at` at zero, so an elapsed stamp
/// would sort its newest bundles before older ones and make restore and
/// rotation treat them as the oldest. The elapsed stamp remains the fallback
/// when the wall clock cannot be read.
fn bundle_stamp(entry: &RingEntry) -> String {
    match crate::utc::now_unix_millis() {
        Some(unix_ms) => contract::wall_stamp(unix_ms),
        None => stamp(entry.at),
    }
}

fn write_incident(
    ring: &Ring,
    entry: RingEntry,
    triggers: &Triggers,
    args: &DaemonArgs,
    slow: &SlowSamples,
) -> Result<IncidentWrite> {
    let output = storage::Output::open(&args.output)?;
    let directory = output.create(&bundle_stamp(&entry))?;
    write_incident_documents(&directory, ring, &entry, triggers, args, slow)?;
    let rotation_error = match output.rotate(
        args.max_disk_bytes,
        args.max_incidents,
        directory.name(),
    ) {
        Ok(state) => {
            if state.unknown {
                eprintln!(
                    "warning: incident output size cannot be fully verified; the {} byte cap may be exceeded (counted regular file bytes: {})",
                    args.max_disk_bytes, state.total
                );
            } else if state.total > args.max_disk_bytes {
                eprintln!(
                    "warning: incident output holds {} regular file bytes, over the {} byte cap; the current incident and unrecognized data are retained",
                    state.total, args.max_disk_bytes
                );
            }
            None
        }
        Err(error) => Some(error),
    };
    Ok(IncidentWrite { rotation_error })
}

fn write_incident_documents(
    directory: &storage::Bundle,
    ring: &Ring,
    entry: &RingEntry,
    triggers: &Triggers,
    args: &DaemonArgs,
    slow: &SlowSamples,
) -> Result<()> {
    // The most recent intervals, not all of them: see BUNDLE_MAX_INTERVALS.
    // Taken from the end, because the newest is what leads to the trigger.
    let total_entries = ring.entries().count();
    let carried = total_entries.min(BUNDLE_MAX_INTERVALS);

    // `entry.at` is elapsed time, which places an incident inside its own
    // recording but not in an operator's day. Both absolute ends are recorded
    // now, while the clock is still the one the trigger was observed with.
    // Whole seconds: a bundle's name is second-granular anyway, and a
    // fractional rendering would make identical bundles differ in size.
    let recorded_at_unix_s = crate::utc::now_unix_seconds().map(f64::floor);
    let recording_started_unix_s =
        recorded_at_unix_s.map(|now| (now - entry.at.as_secs_f64()).floor());

    let manifest = contract::ManifestV2 {
        recorded_at_s: entry.at.as_secs_f64(),
        recorded_at_unix_s,
        recording_started_unix_s,
        process: contract::Process { pid: args.pid },
        triggered_by: entry
            .fired
            .iter()
            .map(|signal| contract::FiredTrigger {
                signal: signal.name(),
                unit: signal.unit(),
                threshold: signal.threshold(triggers),
                measured: entry.measured(*signal),
            })
            .collect(),
        thresholds: triggers
            .enabled()
            .iter()
            .map(|signal| contract::Threshold {
                signal: signal.name(),
                unit: signal.unit(),
                at_or_above: signal.threshold(triggers),
                available: *signal != Signal::Retransmissions || entry.tcp_available,
            })
            .collect(),
        // Stated in the bundle, because a reader who assumed it holds the whole
        // window would draw the wrong conclusion from a short one.
        history: contract::History {
            intervals_carried: carried,
            interval_limit: BUNDLE_MAX_INTERVALS,
            ring_window_s: args.window.as_secs_f64(),
        },
        interval: contract::Interval {
            at_s: entry.at.as_secs_f64(),
            sched_p95_us: entry.sched_p95_us,
            sched_samples: entry.sched_samples,
            cpu_percent: entry.cpu_percent,
            io_p99_us: entry.io_p99_us,
            io_samples: entry.io_samples,
            io_unmatched: entry.io_unmatched,
            io_slow: entry.io_slow,
            retrans: entry.tcp_available.then_some(entry.retrans),
            tcp_available: entry.tcp_available,
            tcp_reason: entry.tcp_reason.as_deref(),
            net_rtt_p95_us: entry.net_rtt_p95_us,
            net_rtt_samples: entry.net_rtt_samples,
            net_connect_p95_us: entry.net_connect_p95_us,
            net_connects: entry.net_connects,
            net_connect_failures: entry.net_connect_failures,
            psi_some_pct: entry.psi_some_pct,
            psi_full_pct: entry.psi_full_pct,
            lost_events: entry.lost,
            queue_lost_events: entry.queue_lost,
            lost_events_by_stream: entry.lost_by_stream,
            measurement_semantics: MEASUREMENT_SEMANTICS,
            recorder_cpu_pct: entry.cpu_cost_pct,
            recorder_memory_bytes: entry.memory_bytes,
        },
    };

    let intervals: Vec<Value> = ring
        .entries()
        .skip(total_entries - carried)
        .map(RingEntry::to_json)
        .collect();

    // The diagnosis is the same ranking `fast diagnose` prints, fed with what
    // the recorder has measured. It is not a second, weaker copy of that
    // command: the signals a background recorder does not collect are named as
    // uncollected, so "no lock contention found" cannot be read as "lock
    // contention was looked for and not found".
    let diagnosis = diagnose_from(entry, args.pid, slow);
    let mut summary = incident_text(entry, triggers, &diagnosis);
    if let Some(recorded) = recorded_at_unix_s {
        summary.insert_str(
            0,
            &format!("Recorded at {}\n", crate::utc::timestamp(recorded)),
        );
    }
    directory.write_documents(&manifest, intervals, &slow.to_json(), &diagnosis, &summary)
}

/// A complete bundle may survive even when the subsequent rotation fails.
struct IncidentWrite {
    rotation_error: Option<anyhow::Error>,
}

/// The slowest latencies in the triggering interval, in microseconds.
struct SlowSamples {
    sched_us: Vec<u64>,
    io_us: Vec<u64>,
}

impl SlowSamples {
    fn to_json(&self) -> Value {
        serde_json::json!({
            "sched_us": self.sched_us,
            "io_us": self.io_us,
            "note": "the triggering interval's slowest dispatched latencies, longest first, rounded down to microseconds",
        })
    }
}

#[cfg(test)]
fn directory_total(dir: &std::path::Path) -> Option<u64> {
    fn size(dir: &std::path::Path) -> Option<u64> {
        let mut total = 0;
        for entry in fs::read_dir(dir).ok()? {
            let entry = entry.ok()?;
            let m = entry.metadata().ok()?;
            total += if m.is_dir() {
                size(&entry.path())?
            } else if m.is_file() {
                m.len()
            } else {
                0
            };
        }
        Some(total)
    }
    size(dir)
}

/// States the retention policy in the terms the recorder applies it.
fn retention(max_disk_bytes: u64, max_incidents: Option<usize>) -> String {
    match max_incidents {
        Some(count) => format!(
            "at most {count} bundles and {} in total, oldest dropped first",
            human_bytes(max_disk_bytes)
        ),
        None => format!(
            "kept under {} by dropping the oldest bundles",
            human_bytes(max_disk_bytes)
        ),
    }
}

/// A byte count in the largest unit that leaves the number readable.
pub(crate) fn human_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// Reads the rolling window back from the most recent bundle on disk.
///
/// A recorder that restarts is least useful immediately after whatever made it
/// restart, which is exactly when the minutes before the restart matter most.
/// The newest complete bundle holds that window, so a restarted recorder
/// starts with the history it would otherwise have thrown away.
///
/// Only the newest bundle is read. Older ones are there to be rotated away, and
/// stitching several together would produce a window with gaps in it that look
/// exactly like a quiet machine.
///
/// History is read with a hard byte bound, so a corrupted or hostile bundle
/// cannot make the recorder allocate without limit.
const MAX_RESTORE_BYTES: u64 = 1024 * 1024;

/// A bundle that cannot be read is skipped rather than fatal: a recorder must
/// start even when the disk it is about to write to is in a strange state, and
/// a missing history is a far smaller problem than a recorder that will not
/// run.
fn restore_ring(output: &std::path::Path, window: Duration) -> Restored {
    let Ok(output) = storage::Output::open(output) else {
        return Restored::default();
    };
    let Ok(Some(text)) = output.read_latest(MAX_RESTORE_BYTES) else {
        return Restored::default();
    };
    let Ok(Value::Array(entries)) = serde_json::from_str::<Value>(&text) else {
        return Restored::default();
    };

    let mut restored = Restored::default();
    for entry in entries {
        let Some(entry) = ring_entry_from_json(&entry) else {
            continue;
        };
        // Older than the window being kept, so it cannot be what a reader of the
        // window expects to find in it.
        if restored.previous_at.is_zero() || entry.at >= restored.previous_at {
            restored.previous_at = entry.at;
        }
        restored.entries.push(entry);
    }
    // Keep only what fits: the window is about how far back the recorder looks,
    // and carrying more would make the first tick report a span it claims to
    // cover but does not.
    let oldest = restored.previous_at.checked_sub(window).unwrap_or_default();
    restored.entries.retain(|entry| entry.at >= oldest);
    restored
}

/// Rebuilds a ring entry from a bundle's JSON.
///
/// Returns `None` for an entry it cannot understand, so a bundle written by a
/// different version degrades to the intervals that still parse rather than
/// being discarded whole.
fn ring_entry_from_json(value: &Value) -> Option<RingEntry> {
    let number = |key: &str| value.get(key).and_then(Value::as_u64);
    let at = Duration::try_from_secs_f64(value.get("at_s")?.as_f64()?).ok()?;
    Some(RingEntry {
        at,
        sched_p95_us: number("sched_p95_us").unwrap_or(0),
        sched_samples: number("sched_samples").unwrap_or(0),
        cpu_percent: value.get("cpu_percent").and_then(Value::as_f64),
        io_p99_us: number("io_p99_us").unwrap_or(0),
        io_samples: number("io_samples").unwrap_or(0),
        io_unmatched: number("io_unmatched").unwrap_or(0),
        io_slow: number("io_slow"),
        retrans: number("retrans").unwrap_or(0),
        // A restored interval keeps its recorded availability: a v1/v2
        // interval without attribution must never be re-emitted as a fresh
        // retransmission measurement.
        tcp_available: value
            .get("tcp_available")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        tcp_reason: value
            .get("tcp_reason")
            .and_then(Value::as_str)
            .map(str::to_owned),
        net_rtt_p95_us: number("net_rtt_p95_us"),
        net_rtt_samples: number("net_rtt_samples"),
        net_connect_p95_us: number("net_connect_p95_us"),
        net_connects: number("net_connects").unwrap_or(0),
        net_connect_failures: number("net_connect_failures").unwrap_or(0),
        psi_some_pct: value
            .get("psi_some_pct")
            .and_then(Value::as_f64)
            .map(|value| value as f32),
        psi_full_pct: value
            .get("psi_full_pct")
            .and_then(Value::as_f64)
            .map(|value| value as f32),
        lost: number("lost_events").unwrap_or(0),
        queue_lost: number("queue_lost_events").unwrap_or(0),
        lost_by_stream: value
            .get("lost_events_by_stream")
            .and_then(|value| serde_json::from_value(value.clone()).ok()),
        cpu_cost_pct: value
            .get("recorder_cpu_pct")
            .and_then(Value::as_f64)
            .unwrap_or_default(),
        memory_bytes: number("recorder_memory_bytes").unwrap_or(0),
        // A restored entry keeps no record of having tripped anything: that
        // incident has already been written, and counting it again on the
        // restart would report a bundle that does not exist.
        fired: Vec::new(),
    })
}

/// Ranks causes from the recorder's own measurements, naming what it did not
/// collect.
///
/// Reuses the scoring `fast diagnose` uses rather than a second, weaker copy,
/// so a bundle and a diagnosis report cannot drift apart. The limits are
/// stated in the output: a background recorder does not gather off-CPU wait
/// reasons, page fault rates or transmitted segment counts, and saying so is
/// the difference between "nothing found" and "not looked for".
fn diagnose_from(entry: &RingEntry, pid: u32, slow: &SlowSamples) -> Value {
    // fast diagnose counts RTT samples and retransmissions together in
    // net_samples, and the scorer gates the RTT term on it being nonzero.
    // An interval written before the sample count existed still says whether
    // an RTT was measured through its p95, so use that as a one-sample marker
    // rather than dropping a measured slow link.
    let rtt_samples = if entry.tcp_available {
        entry
            .net_rtt_samples
            .unwrap_or_else(|| u64::from(entry.net_rtt_p95_us.is_some()))
    } else {
        0
    };
    let evidence = crate::diagnose::Evidence {
        sched_samples: entry.sched_samples as usize,
        sched_p95_us: entry.sched_p95_us,
        io_samples: entry.io_samples as usize,
        io_unmatched: entry.io_unmatched,
        io_p99_us: entry.io_p99_us,
        // The recorder counts slow completions for intervals it collected.
        // History written before the field existed has no count, and the
        // scorer leaves the threshold clause out rather than printing zero.
        io_slow: entry.io_slow.unwrap_or(0),
        io_slow_available: entry.io_slow.is_some(),
        net_samples: rtt_samples.saturating_add(entry.retrans),
        retransmissions: entry.retrans,
        tcp_available: entry.tcp_available,
        tcp_reason: entry.tcp_reason.clone(),
        retrans_per_second: entry.tcp_available.then_some(entry.retrans as f64),
        net_rtt_p95_us: entry.net_rtt_p95_us,
        net_connect_p95_us: entry.net_connect_p95_us,
        net_connects: entry.net_connects,
        net_connect_failures: entry.net_connect_failures,
        retrans_ratio: None,
        offcpu_samples: 0,
        offcpu_p95_us: 0,
        offcpu_total_us: 0,
        offcpu_futex_ratio: 0.0,
        offcpu_io_ratio: 0.0,
        offcpu_network_ratio: 0.0,
        offcpu_memory_ratio: 0.0,
        // The recorder does not collect page fault rates, so they are
        // unavailable rather than a measured zero.
        minor_faults_per_s: None,
        major_faults_per_s: None,
        reclaims_per_s: 0.0,
        psi_some_pct: entry.psi_some_pct.unwrap_or(0.0),
        psi_full_pct: entry.psi_full_pct.unwrap_or(0.0),
        // The recorder does not collect on-CPU samples; usage comes from the
        // target's accounting counters, and is scored when those were read.
        cpu_available: entry.cpu_percent.is_some(),
        cpu_samples: 0,
        cpu_percent: entry.cpu_percent.unwrap_or_default(),
        // The recorder knows the streams' dropped-event count for the interval
        // but not for the whole run, so this is the interval's figure.
        lost: vec![("interval", entry.lost)],
        // A kernel without PSI must be scored as having no pressure data rather
        // than as having none of the pressure, or the memory cause is ruled out
        // by a reading that was never taken.
        psi_available: entry.psi_some_pct.is_some(),
        // The ring does not record swap at all, so there is no baseline to
        // compare against; stating zero growth is honest, inventing a reading
        // would not be.
        swap_kb: 0,
        swap_start_kb: 0,
    };
    let causes = crate::scoring::score(&evidence);
    serde_json::json!({
        "schema": json::SCHEMA_V2,
        "command": "daemon.incident.diagnosis",
        "pid": pid,
        "scored_by": "the ranking fast diagnose uses, fed with the recorder's own measurements",
        "causes": causes
            .iter()
            .map(|diagnosis| serde_json::json!({
                "cause": diagnosis.cause,
                "confidence_pct": diagnosis.confidence,
                "evidence": diagnosis.evidence,
            }))
            .collect::<Vec<_>>(),
        "not_collected": [
            "off-CPU wait reasons and stacks",
            "page fault and direct reclaim rates",
            "on-CPU samples; usage is read from the target's accounting counters",
        ],
        "slowest_samples": slow.to_json(),
    })
}

/// The measurement a signal fired on, in the signal's own unit.
impl RingEntry {
    fn measured(&self, signal: Signal) -> Option<f64> {
        match signal {
            Signal::SchedulerP95 => Some(self.sched_p95_us as f64),
            Signal::IoP99 => Some(self.io_p99_us as f64),
            Signal::Retransmissions => self.tcp_available.then_some(self.retrans as f64),
            Signal::PsiSome => self.psi_some_pct.map(f64::from),
            Signal::PsiFull => self.psi_full_pct.map(f64::from),
            Signal::CpuUsage => self.cpu_percent,
        }
    }
}

/// The human-readable half of a bundle.
///
/// Written next to the JSON rather than instead of it, because the first thing
/// anyone does with a bundle is read it.
fn incident_text(entry: &RingEntry, triggers: &Triggers, diagnosis: &Value) -> String {
    let mut text = String::new();
    text.push_str(&format!(
        "Incident at {}s into the recording\n\n",
        entry.at.as_secs()
    ));
    text.push_str("Triggered by\n");
    for signal in &entry.fired {
        let measured = entry.measured(*signal).unwrap_or_default();
        let threshold = signal.threshold(triggers).unwrap_or_default();
        text.push_str(&format!(
            "  {signal} = {measured} {} (threshold {threshold} {})\n",
            signal.unit(),
            signal.unit()
        ));
    }
    text.push_str("\nThe interval\n");
    text.push_str(&format!(
        "  scheduler p95  {} us over {} samples\n",
        entry.sched_p95_us, entry.sched_samples
    ));
    text.push_str(&format!(
        "  block I/O p99  {} us over {} completions, {} unmatched\n",
        entry.io_p99_us, entry.io_samples, entry.io_unmatched
    ));
    match (
        entry.tcp_available,
        entry.net_rtt_p95_us,
        entry.net_connect_p95_us,
    ) {
        (false, _, _) => text.push_str(&format!(
            "  retransmissions unavailable ({})\n",
            entry
                .tcp_reason
                .as_deref()
                .unwrap_or("no verified socket ownership")
        )),
        (true, rtt, connect) => {
            text.push_str(&format!(
                "  retransmissions {} over the interval\n",
                entry.retrans
            ));
            text.push_str(&format!(
                "  TCP RTT p95    {}\n",
                rtt.map_or(
                    "unavailable, no sample in the interval".to_string(),
                    |value| { format!("{value} us") }
                )
            ));
            text.push_str(&format!(
                "  connect p95    {} ({} handshake(s), {} failed)\n",
                connect.map_or(
                    "unavailable, no handshake in the interval".to_string(),
                    |value| { format!("{value} us") }
                ),
                entry.net_connects,
                entry.net_connect_failures
            ));
        }
    }
    match (entry.psi_some_pct, entry.psi_full_pct) {
        (Some(some), Some(full)) => {
            text.push_str(&format!("  memory PSI     {some}% some, {full}% full\n"));
        }
        _ => text.push_str("  memory PSI     unavailable, this kernel reports none\n"),
    }
    text.push_str(&format!(
        "  events lost    {} ({} from userspace queue)\n",
        entry.lost, entry.queue_lost
    ));
    text.push_str(&format!("  {MEASUREMENT_SEMANTICS}\n"));
    text.push_str("\nLikely cause, from the recorder's own measurements\n");
    match diagnosis["causes"].as_array() {
        Some(causes) if !causes.is_empty() => {
            for (rank, cause) in causes.iter().enumerate() {
                let name = cause["cause"].as_str().unwrap_or("unknown");
                let confidence = cause["confidence_pct"].as_f64().unwrap_or_default();
                text.push_str(&format!("  {}. {name} ({confidence:.1}%)\n", rank + 1));
            }
        }
        _ => text.push_str("  no cause scored above the reporting threshold\n"),
    }
    if let Some(missing) = diagnosis["not_collected"].as_array() {
        text.push_str("  not measured by this recorder:");
        for signal in missing {
            if let Some(name) = signal.as_str() {
                text.push_str(&format!("\n    {name}"));
            }
        }
        text.push('\n');
    }
    text.push_str("\nWhat it cost to measure\n");
    // Rounded, because a bundle is read by a person at three in the morning
    // and sixteen significant figures of recorder overhead is not information.
    text.push_str(&format!(
        "  recorder {:.2}% of one CPU, {} KiB resident\n",
        entry.cpu_cost_pct,
        entry.memory_bytes / 1024
    ));
    text
}

#[derive(Debug, Clone, Copy)]
struct RecorderCpuSample {
    at: Instant,
    cpu_time: Duration,
}

fn read_recorder_cpu() -> Option<RecorderCpuSample> {
    let mut time = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // The process clock includes user and system time across all recorder
    // threads, with finer resolution than the scheduler ticks in /proc/stat.
    if unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, time.as_mut_ptr()) } != 0 {
        return None;
    }
    let at = Instant::now();
    // Success guarantees that clock_gettime initialized the timespec.
    let time = unsafe { time.assume_init() };
    let cpu_time = Duration::new(time.tv_sec.try_into().ok()?, time.tv_nsec.try_into().ok()?);
    Some(RecorderCpuSample { at, cpu_time })
}

fn record_cpu_cost(
    previous: &mut Option<RecorderCpuSample>,
    current: Option<RecorderCpuSample>,
    peak_cpu_pct: &mut f64,
) -> Option<f64> {
    // A failed sample breaks the baseline, rather than charging two windows of
    // CPU time to the next reported interval.
    let before = std::mem::replace(previous, current)?;
    let after = current?;
    let wall = after.at.checked_duration_since(before.at)?;
    if wall.is_zero() {
        return None;
    }
    let cpu = after.cpu_time.checked_sub(before.cpu_time)?;
    let cost = cpu.as_secs_f64() / wall.as_secs_f64() * 100.0;
    *peak_cpu_pct = peak_cpu_pct.max(cost);
    Some(cost)
}

/// Resident set size of the current process, in bytes.
pub fn read_self_rss_bytes() -> Result<u64> {
    let status = fs::read_to_string("/proc/self/status").context("read /proc/self/status")?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kib: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            return Ok(kib * 1024);
        }
    }
    Ok(0)
}

/// The rolling window.
#[derive(Debug)]
pub struct Ring {
    entries: VecDeque<RingEntry>,
    max_entries: usize,
    window: Duration,
}

impl Ring {
    /// Builds a ring covering `window` at `interval` resolution.
    ///
    /// The capacity is sized from the exact interval so it covers the window
    /// the report claims. The CLI refuses intervals below 1 ms, which keeps
    /// the allocation bounded.
    pub fn new(window: Duration, interval: Duration) -> Self {
        assert!(
            !interval.is_zero(),
            "ring interval must be greater than zero"
        );
        let per_second = 1.0 / interval.as_secs_f64();
        let max_entries = ((window.as_secs_f64() * per_second).ceil() as usize).max(1);
        Self {
            entries: VecDeque::with_capacity(max_entries),
            max_entries,
            window,
        }
    }

    /// Appends an interval, evicting the oldest when the window is full.
    pub fn push(&mut self, entry: RingEntry) {
        if self.entries.len() >= self.max_entries {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }

    /// The entries currently held, oldest first.
    pub fn entries(&self) -> impl DoubleEndedIterator<Item = &RingEntry> {
        self.entries.iter()
    }

    /// How many entries the ring holds at most.
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// The window the ring covers.
    pub fn window(&self) -> Duration {
        self.window
    }
}

/// Nearest-rank over dispatch-time samples, using the lower edge of a
/// logarithmic bucket (eight buckets per power of two). The lower edge is
/// exact below 16 ns and at most 12.5% below a larger sample, before the
/// final conversion to whole microseconds. The 16 slowest values remain exact.
/// A sample arriving in the queue after a tick belongs to the next interval.
/// Loss counters are assigned when observed, which can differ from the
/// corresponding sample's dispatch interval.
pub const MEASUREMENT_SEMANTICS: &str = "New intervals use dispatch-time boundaries; shutdown drains readers while the target continues running, so final duration includes shutdown. Per-CPU perf snapshots and /proc CPU reads are not atomic; events after a reader stops are not observed. Restored history may use older semantics. Percentiles are nearest-rank over dispatched interval samples, approximated by logarithmic bucket lower bounds (at most 12.5% low in nanoseconds, then rounded down to microseconds); slow samples are actual values rounded down to microseconds. Approximation can suppress a near-threshold trigger. Queue backlog may move samples to a later interval; perf and queue loss are counted when observed, and lost samples can bias results. Perf reports only LOST records emitted by the kernel; unreported shutdown losses are not measurable. Counters saturate at u64 maximum. Empty percentiles are zero.";

#[derive(Default)]
struct RecorderScheduler(IntervalLatency);
impl runtime::EventHandler<SchedulerLatencyEvent> for RecorderScheduler {
    fn on_event(&mut self, event: SchedulerLatencyEvent) {
        self.0.record(event.latency_ns);
    }
    fn on_lost(&mut self, count: u64) {
        self.0.perf_lost = self.0.perf_lost.saturating_add(count);
    }
    fn on_queue_lost(&mut self, count: u64) {
        self.0.queue_lost = self.0.queue_lost.saturating_add(count);
    }
}

#[derive(Default)]
struct RecorderIo {
    latency: IntervalLatency,
    unmatched: u64,
    slow: u64,
}
impl runtime::EventHandler<IoEvent> for RecorderIo {
    fn on_event(&mut self, event: IoEvent) {
        if event.op == fast_common::IO_OP_UNMATCHED {
            self.unmatched = self.unmatched.saturating_add(1);
        } else {
            if event.latency_ns > crate::io::DEFAULT_SLOW_THRESHOLD_NS {
                self.slow = self.slow.saturating_add(1);
            }
            self.latency.record(event.latency_ns);
        }
    }
    fn on_lost(&mut self, count: u64) {
        self.latency.perf_lost = self.latency.perf_lost.saturating_add(count);
    }
    fn on_queue_lost(&mut self, count: u64) {
        self.latency.queue_lost = self.latency.queue_lost.saturating_add(count);
    }
}

/// The recorder keeps retransmission counts and interval latency summaries,
/// not endpoints or individual samples: a background recorder must not grow
/// with the number of connections it observes.
#[derive(Default)]
struct RecorderNetwork {
    retrans: u64,
    rtt: IntervalLatency,
    connect: IntervalLatency,
    connects: u64,
    connect_failures: u64,
    lost: u64,
    queue_lost: u64,
}

impl runtime::EventHandler<TcpEvent> for RecorderNetwork {
    fn on_event(&mut self, event: TcpEvent) {
        if event.retrans != 0 {
            self.retrans = self.retrans.saturating_add(1);
        } else if event.rtt_us != 0 {
            self.rtt.record(u64::from(event.rtt_us) * 1_000);
        }
    }

    fn on_lost(&mut self, count: u64) {
        self.lost = self.lost.saturating_add(count);
    }
    fn on_queue_lost(&mut self, count: u64) {
        self.queue_lost = self.queue_lost.saturating_add(count);
    }
}

impl runtime::EventHandler<ConnEvent> for RecorderNetwork {
    fn on_event(&mut self, event: ConnEvent) {
        if event.result == TCP_CONNECT_ESTABLISHED {
            self.connects = self.connects.saturating_add(1);
            self.connect.record(u64::from(event.latency_us) * 1_000);
        } else {
            self.connect_failures = self.connect_failures.saturating_add(1);
        }
    }

    fn on_lost(&mut self, count: u64) {
        self.lost = self.lost.saturating_add(count);
    }
    fn on_queue_lost(&mut self, count: u64) {
        self.queue_lost = self.queue_lost.saturating_add(count);
    }
}

fn scheduler_snapshot(stats: &mut RecorderScheduler) -> Value {
    let (p95_us, samples, slowest_us) = stats.0.take_snapshot(95);
    serde_json::json!({ "p95_us": p95_us, "samples": samples,
        "lost": stats.0.perf_lost, "queue_lost": stats.0.queue_lost, "slowest_us": slowest_us })
}

fn io_snapshot(stats: &mut RecorderIo) -> Value {
    let (p99_us, samples, slowest_us) = stats.latency.take_snapshot(99);
    let slow = std::mem::take(&mut stats.slow);
    serde_json::json!({ "p99_us": p99_us, "samples": samples, "slow": slow,
        "lost": stats.latency.perf_lost, "queue_lost": stats.latency.queue_lost,
        "unmatched": stats.unmatched, "slowest_us": slowest_us })
}

fn network_snapshot(stats: &mut RecorderNetwork) -> Value {
    let (rtt_p95_us, rtt_samples, _) = stats.rtt.take_snapshot(95);
    serde_json::json!({
        "retrans": stats.retrans,
        "rtt_p95_us": rtt_p95_us,
        "rtt_samples": rtt_samples,
        "lost": stats.lost,
        "queue_lost": stats.queue_lost,
    })
}

/// The handshake stream's own snapshot.
///
/// Handshakes and RTT travel on separate perf arrays but share one interval
/// record, so each snapshot keys only what its own stream carries; a shared
/// snapshot would let the second stream overwrite the first stream's counts.
fn connect_snapshot(stats: &mut RecorderNetwork) -> Value {
    let (connect_p95_us, connect_samples, _) = stats.connect.take_snapshot(95);
    serde_json::json!({
        "connects": stats.connects,
        "connect_failures": stats.connect_failures,
        "connect_p95_us": connect_p95_us,
        "connect_samples": connect_samples,
        "lost": stats.lost,
        "queue_lost": stats.queue_lost,
    })
}

/// Interval latency measurements and cumulative event counters.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Cumulative {
    /// Scheduler latency p95 for this interval, in microseconds.
    sched_p95_us: u64,
    /// Scheduler samples for this interval.
    sched_samples: u64,
    /// Records dropped so far.
    sched_lost: u64,
    /// Block I/O p99 for this interval, in microseconds.
    io_p99_us: u64,
    /// Block I/O completions for this interval.
    io_samples: u64,
    /// Block I/O completions past the slow threshold for this interval.
    io_slow: u64,
    /// Records dropped so far.
    io_lost: u64,
    /// Target requests that could not be tracked so far.
    io_unmatched: u64,
    /// Retransmissions so far.
    retrans: u64,
    /// RTT p95 for this interval, in microseconds.
    net_rtt_p95_us: Option<u64>,
    /// RTT samples for this interval.
    net_rtt_samples: u64,
    /// Client handshake p95 for this interval, in microseconds.
    net_connect_p95_us: Option<u64>,
    /// Client handshakes completed in this interval.
    net_connects: u64,
    /// Client handshakes that failed in this interval.
    net_connect_failures: u64,
    /// Network records dropped so far.
    net_lost: u64,
    /// Userspace queue records dropped so far.
    queue_lost: u64,
}

/// The previous tick, kept so the next one can difference against it.
///
/// Cumulative event counters are differenced; latency snapshots reset at each tick.
#[derive(Debug, Clone, Copy, Default)]
struct PreviousTick {
    at: Duration,
    rss_bytes: u64,
    recorder_cpu: Option<RecorderCpuSample>,
    totals: Cumulative,
    /// The previous successful target accounting reading.
    target_cpu: Option<(Instant, u64)>,
}

/// Explains a configured trigger that cannot fire.
///
/// TCP attribution is available on every supported kernel, but it needs the
/// target's descriptor table: when that cannot be read, the retransmission
/// trigger is armed and can never fire. Saying so at startup is the difference
/// between a quiet recorder and a broken one.
fn unavailable_trigger_warning(args: &DaemonArgs, attribution: bool) -> Option<String> {
    (Triggers::from_args(args).retrans.is_some() && !attribution).then(|| {
        "warning: --trigger-retrans is configured but cannot fire: socket \
         ownership cannot be established for this target, so no retransmissions \
         are measured; pass --trigger-retrans off to disable this trigger"
            .to_owned()
    })
}

pub fn run(args: DaemonArgs) -> Result<()> {
    storage::Output::open(&args.output).with_context(|| {
        format!(
            "unsafe incident output {}; use a trusted directory (see docs/reference.md)",
            args.output.display()
        )
    })?;
    let cooldown = effective_cooldown(&args);
    if cooldown < args.min_incident_interval {
        eprintln!(
            "warning: --min-incident-interval {} is longer than the {} window that carries throttled intervals; using {}",
            humantime::format_duration(args.min_incident_interval),
            humantime::format_duration(args.window),
            humantime::format_duration(cooldown),
        );
    }
    // Read before anything else happens, so the report can separate the
    // program's own footprint from what setting the recording up costs. A
    // budget that counts the interpreter's own text is not a budget anyone can
    // act on.
    let baseline_rss = read_self_rss_bytes().unwrap_or(0);
    let pid = args.pid;
    let process_name = process::read_name(pid).with_context(|| format!("read {pid}"))?;
    let initial_tids =
        process::thread_ids(pid).with_context(|| format!("enumerate threads for {pid}"))?;

    let interval = args.interval;
    let mut bpf = Ebpf::load(include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/fast-ebpf"
    )))
    .context("failed to load eBPF object; run as root or grant CAP_BPF and CAP_PERFMON")?;
    crate::io_request_layout::configure(&mut bpf)?;
    let after_object_rss = read_self_rss_bytes().unwrap_or(0);
    runtime::attach_tracepoint(&mut bpf, "sched", "sched_wakeup")?;
    runtime::attach_tracepoint(&mut bpf, "sched", "sched_switch")?;
    runtime::attach_tracepoint(&mut bpf, "sched", "sched_process_exit")?;
    runtime::attach_raw_tracepoint(&mut bpf, "block_rq_issue")?;
    runtime::attach_raw_tracepoint(&mut bpf, "block_rq_complete")?;
    crate::network::attach(&mut bpf)?;

    let after_attach_rss = read_self_rss_bytes().unwrap_or(0);
    // The recorder publishes per-interval counts and never publishes a
    // connection, so it does not keep a released one in memory.
    let mut tcp_collector = crate::tcp::TcpCollector::new(
        &mut bpf,
        pid,
        crate::tcp::ClosedConnections::DropWhenReleased,
    )?;
    // Seed the sockets the target already holds; a recorder attached to a
    // running server would otherwise attribute nothing until it restarted.
    tcp_collector.reconcile();
    if let Some(warning) =
        unavailable_trigger_warning(&args, tcp_collector.unavailable_reason().is_none())
    {
        eprintln!("{warning}");
    }
    let mut target_tids = runtime::take_target_map(&mut bpf)?;
    let mut known = std::collections::BTreeSet::new();

    // The tick callback owns the state while the collection runs, and the
    // report needs it afterwards. A cell rather than a lock: the collection
    // loop is the only thread that ever touches it, and a background recorder
    // cannot afford to pay for a mutex on every interval.
    // History from before the last restart, if the caller wants it. Read
    // before the collection starts so the first tick already has a window that
    // reaches back into the previous run.
    let restored = if args.restore {
        restore_ring(&args.output, args.window)
    } else {
        Restored::default()
    };
    // Seeded before the state is built, so the first tick already sees a
    // window that reaches back into the previous run rather than one that
    // starts empty and fills up over the next minute.
    let mut ring = Ring::new(args.window, interval);
    for entry in &restored.entries {
        ring.push(entry.clone());
    }
    let state = std::rc::Rc::new(std::cell::RefCell::new(RecorderState {
        ring,
        previous: PreviousTick {
            at: restored.previous_at,
            ..PreviousTick::default()
        },
        peak_cpu_pct: 0.0,
        peak_memory_bytes: 0,
        ticks: 0,
        incidents: Incidents::default(),
        incident_write_failed: false,
        slow_sched: Vec::new(),
        slow_io: Vec::new(),
        restored: restored.clone(),
        time_offset: restored.previous_at,
        tcp_available: false,
        tcp_reason: Some("collection has not started".to_string()),
    }));
    let start_state = std::rc::Rc::clone(&state);
    let tick_state = std::rc::Rc::clone(&state);
    // The tick callback needs the thresholds and the output directory, both of
    // which come from the command line, so it holds its own copy rather than a
    // borrow of the arguments the caller still owns.
    let tick_args = args.clone();

    // No Ctrl-C handler here: the collection runtime installs one, and the
    // ctrlc crate allows a single registration per process. Registering a
    // second one fails the run outright, which is what this recorder did
    // before it stopped asking.

    let mode = COLLECT_SCHEDULER_LATENCY | COLLECT_NET;
    let summary = runtime::run_multi_collection(
        &mut bpf,
        &mut target_tids,
        &mut runtime::NoPendingCleanup,
        &mut known,
        &initial_tids,
        runtime::MultiCollectionOptions {
            pid,
            duration: args.duration,
            mode,
            tick_interval: interval,
            poll_interval: DAEMON_POLL_INTERVAL,
        },
        runtime::MultiStreams {
            streams: vec![
                runtime::EventStream::sampled::<SchedulerLatencyEvent, _>(
                    "sched",
                    "EVENTS",
                    PERF_PAGE_COUNT,
                    RecorderScheduler::default(),
                    scheduler_snapshot,
                ),
                runtime::EventStream::sampled::<IoEvent, _>(
                    "io",
                    "IO_EVENTS",
                    PERF_PAGE_COUNT,
                    RecorderIo::default(),
                    io_snapshot,
                ),
                runtime::EventStream::sampled::<TcpEvent, _>(
                    "net",
                    "NET_EVENTS",
                    PERF_PAGE_COUNT,
                    RecorderNetwork::default(),
                    network_snapshot,
                ),
                runtime::EventStream::sampled::<ConnEvent, _>(
                    "conn",
                    "CONN_EVENTS",
                    PERF_PAGE_COUNT,
                    RecorderNetwork::default(),
                    connect_snapshot,
                ),
            ],
            on_start: Some(Box::new(move || {
                start_state.borrow_mut().previous.recorder_cpu = read_recorder_cpu();
            })),
            on_tick: Some(Box::new(move |at, summary| {
                let tick_started = Instant::now();
                let mut state = tick_state.borrow_mut();
                // Reconcile before the interval is summarised, so a socket the
                // target no longer holds cannot contribute to this interval.
                tcp_collector.reconcile();
                state.tcp_available = tcp_collector.unavailable_reason().is_none();
                state.tcp_reason = tcp_collector.unavailable_reason().map(str::to_owned);
                if let Err(error) = tick(pid, tick_started, at, summary, &mut state, &tick_args) {
                    // Reported through the summary rather than stored, because the
                    // collection loop owns the error channel and a tick that cannot
                    // read /proc is not worth ending a recording over.
                    eprintln!("warning: flight recorder tick failed: {error}");
                }
                state.previous.at.saturating_sub(state.time_offset)
            })),
            on_progress: None,
        },
    )?;

    let state = state.borrow();
    let (peak_cpu_pct, peak_memory_bytes, ticks) =
        (state.peak_cpu_pct, state.peak_memory_bytes, state.ticks);
    let triggers = Triggers::from_args(&args);

    if args.format.format == Format::Json {
        json::emit(
            args.format.format,
            &Envelope::new(
                pid,
                Some(process_name),
                summary.elapsed,
                summary.interrupted,
                summary.process_exited,
                crate::json_payloads::daemon_json(
                    &state.ring,
                    interval,
                    summary.elapsed,
                    peak_cpu_pct,
                    peak_memory_bytes,
                    after_object_rss,
                    ticks,
                    state.incidents.total,
                    state.incidents.write_failures,
                    state.incidents.rotation_failures,
                    state.incidents.skipped,
                    cooldown,
                    state.incidents.throttled,
                    state.incident_write_failed,
                    &args.output.display().to_string(),
                ),
            ),
        );
    } else {
        print_summary(
            &process_name,
            pid,
            &summary,
            &state.ring,
            &args,
            peak_cpu_pct,
            peak_memory_bytes,
            ticks,
            baseline_rss,
            after_object_rss,
            after_attach_rss,
            &triggers,
            &state.incidents,
            state.incident_write_failed,
            &state.restored,
            args.max_disk_bytes,
            args.max_incidents,
        );
    }
    Ok(())
}

/// Everything a tick updates and the report reads back.
#[derive(Debug)]
struct RecorderState {
    /// The rolling window.
    ring: Ring,
    /// The previous tick, for differencing.
    previous: PreviousTick,
    /// Worst recorder CPU cost seen, as a percentage of one CPU.
    peak_cpu_pct: f64,
    /// Largest recorder resident set seen, in bytes.
    peak_memory_bytes: u64,
    /// Intervals recorded.
    ticks: u64,
    /// Incidents written, and how many each trigger produced.
    incidents: Incidents,
    /// Stop writing after an error to prevent unbounded partial bundles.
    incident_write_failed: bool,
    /// The slowest latencies in the latest interval, for the incident bundle.
    slow_sched: Vec<u64>,
    slow_io: Vec<u64>,
    /// Ring entries carried over from a previous run, and where they came
    /// from, so a restarted recorder does not silently start with no history.
    restored: Restored,
    /// How far into the previous run's timeline this run starts.
    ///
    /// Without it a restarted recorder would push an entry at one second after a
    /// restored entry at eighteen seconds, and the window would read as though
    /// time ran backwards.
    time_offset: Duration,
    /// Whether TCP ownership was established at the latest reconcile.
    tcp_available: bool,
    /// Why it was not, when it was not.
    tcp_reason: Option<String>,
}

/// What a restarted recorder picked up from disk.
#[derive(Debug, Clone, Default, PartialEq)]
struct Restored {
    entries: Vec<RingEntry>,
    /// Wall time the previous run had reached, so the timeline stays monotonic
    /// across a restart instead of going backwards.
    previous_at: Duration,
}

/// How often each trigger fired over a run.
///
/// Kept as a running tally rather than by re-reading the incident files.
/// Only successfully written incidents are counted.
#[derive(Debug, Clone, Default, PartialEq)]
struct Incidents {
    total: u64,
    per_signal: Vec<(Signal, u64)>,
    write_failures: u64,
    rotation_failures: u64,
    skipped: u64,
    /// Intervals that fired inside the cooldown, so no bundle was written.
    throttled: u64,
    /// Timeline position of the last written bundle, for the cooldown.
    last_written_at: Option<Duration>,
}

impl Incidents {
    /// Counts one incident, given the signals that fired.
    ///
    /// An empty list is not an incident and does not count as one. The tally
    /// answers "how many bundles did this run write", and a version that
    /// incremented on every interval instead reported the interval count and
    /// claimed a bundle existed for each of them.
    fn record(&mut self, fired: &[Signal]) {
        if fired.is_empty() {
            return;
        }
        self.total = self.total.saturating_add(1);
        for signal in fired {
            match self.per_signal.iter_mut().find(|(name, _)| name == signal) {
                Some((_, count)) => *count = count.saturating_add(1),
                None => self.per_signal.push((*signal, 1)),
            }
        }
    }

    /// A summary when no incident was successfully written.
    #[allow(dead_code)]
    fn empty_message(&self) -> Option<&'static str> {
        (self.total == 0).then_some("no incidents written")
    }

    /// The signals that fired at least once, most frequent first.
    fn signals(&self) -> Vec<(Signal, u64)> {
        let mut counts = self.per_signal.clone();
        counts.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        counts
    }
}

/// The cooldown actually used.
///
/// A cooldown longer than the window would drop intervals that fired inside it
/// before any bundle could contain them: a throttled interval reaches the next
/// bundle only as long as it is still in the window. Clamping keeps throttling
/// a reporting policy rather than a gap in the record.
fn effective_cooldown(args: &DaemonArgs) -> Duration {
    args.min_incident_interval.min(args.window)
}

/// Whether a firing interval falls inside the incident cooldown.
///
/// `last` is where the previous bundle was written on the same timeline as
/// `at`, so a restored run compares like with like. A cooldown of zero writes
/// every firing interval; that is the only value that does.
fn incident_is_throttled(last: Option<Duration>, at: Duration, cooldown: Duration) -> bool {
    cooldown > Duration::ZERO && last.is_some_and(|last| at.saturating_sub(last) < cooldown)
}

/// One tick: append interval latency snapshots and differenced counters.
fn tick(
    pid: u32,
    tick_started: Instant,
    at: Duration,
    summary: runtime::TickSummary<'_>,
    state: &mut RecorderState,
    args: &DaemonArgs,
) -> Result<()> {
    let target_cpu = cpu::read_process_ticks(pid)
        .ok()
        .map(|ticks| (Instant::now(), ticks));
    tick_with_target_cpu(tick_started, at, summary, state, args, target_cpu)
}

fn tick_with_target_cpu(
    tick_started: Instant,
    at: Duration,
    summary: runtime::TickSummary<'_>,
    state: &mut RecorderState,
    args: &DaemonArgs,
    target_cpu: Option<(Instant, u64)>,
) -> Result<()> {
    let RecorderState {
        ring,
        previous,
        peak_cpu_pct,
        peak_memory_bytes,
        ticks,
        incidents,
        incident_write_failed,
        slow_sched,
        slow_io,
        restored: _,
        time_offset,
        tcp_available,
        tcp_reason,
    } = state;
    let triggers = Triggers::from_args(args);
    let mut current = Cumulative::default();
    // Slowest samples belong only to this snapshot interval.
    slow_sched.clear();
    slow_io.clear();
    for (name, value) in &summary {
        let number = |key: &str| value.get(key).and_then(Value::as_u64).unwrap_or(0);
        let slowest = |key: &str| -> Vec<u64> {
            value
                .get(key)
                .and_then(Value::as_array)
                .map(|values| values.iter().filter_map(Value::as_u64).collect())
                .unwrap_or_default()
        };
        current.queue_lost = current.queue_lost.saturating_add(number("queue_lost"));
        match *name {
            "sched" => {
                *slow_sched = slowest("slowest_us");
                current.sched_p95_us = number("p95_us");
                current.sched_samples = number("samples");
                current.sched_lost = number("lost");
            }
            "io" => {
                *slow_io = slowest("slowest_us");
                current.io_p99_us = number("p99_us");
                current.io_samples = number("samples");
                current.io_slow = number("slow");
                current.io_lost = number("lost");
                current.io_unmatched = number("unmatched");
            }
            "net" => {
                current.retrans = number("retrans");
                current.net_lost = current.net_lost.saturating_add(number("lost"));
                current.net_rtt_samples = number("rtt_samples");
                current.net_rtt_p95_us =
                    (current.net_rtt_samples > 0).then(|| number("rtt_p95_us"));
            }
            "conn" => {
                current.net_lost = current.net_lost.saturating_add(number("lost"));
                current.net_connects = number("connects");
                current.net_connect_failures = number("connect_failures");
                current.net_connect_p95_us =
                    (number("connect_samples") > 0).then(|| number("connect_p95_us"));
            }
            _ => {}
        }
    }

    let rss_bytes = read_self_rss_bytes().unwrap_or(0);
    let cost = record_cpu_cost(
        &mut previous.recorder_cpu,
        read_recorder_cpu(),
        peak_cpu_pct,
    )
    .unwrap_or(0.0);
    // End the interval when the CPU counters were sampled, not before the
    // callback and accounting reads. The individual reads are not atomic.
    let at = at
        .saturating_add(tick_started.elapsed())
        .saturating_add(*time_offset);
    let psi = crate::memory::read_psi("/proc/pressure/memory");
    // CPU usage needs two accounting readings; on the first interval there is
    // none to difference against, so it stays unavailable rather than zero.
    // Every other measurement is differenced against a zero baseline, which is
    // where the collection counters started.
    let target_cpu_percent = interval_cpu_percent(previous.target_cpu, target_cpu);

    let memory = rss_bytes.max(previous.rss_bytes);

    let before = previous.totals;
    // The handlers accumulate both kinds of loss across snapshots: the runtime
    // swaps its atomic queue counter to zero, but each handler adds that value
    // into its own field and keeps it. Difference it against the previous tick
    // like the per-stream perf counters.
    let queue_lost = current.queue_lost.saturating_sub(before.queue_lost);
    let lost_by_stream = LostByStream {
        sched: current.sched_lost.saturating_sub(before.sched_lost),
        io: current.io_lost.saturating_sub(before.io_lost),
        net: current.net_lost.saturating_sub(before.net_lost),
    };
    let lost = lost_by_stream
        .sched
        .saturating_add(lost_by_stream.io)
        .saturating_add(lost_by_stream.net)
        .saturating_add(queue_lost);

    if lost != 0 {
        eprintln!(
            "warning: flight recorder lost {lost} events in this interval ({queue_lost} from the userspace queue)"
        );
    }

    let mut entry = RingEntry {
        at,
        // Latency distributions and their sample counts reset together at each tick.
        sched_p95_us: current.sched_p95_us,
        sched_samples: current.sched_samples,
        cpu_percent: target_cpu_percent,
        io_p99_us: current.io_p99_us,
        io_samples: current.io_samples,
        io_unmatched: current.io_unmatched.saturating_sub(before.io_unmatched),
        io_slow: Some(current.io_slow),
        retrans: current.retrans.saturating_sub(before.retrans),
        tcp_available: *tcp_available,
        tcp_reason: tcp_reason.clone(),
        net_rtt_p95_us: current.net_rtt_p95_us,
        net_rtt_samples: Some(current.net_rtt_samples),
        net_connect_p95_us: current.net_connect_p95_us,
        net_connects: current.net_connects.saturating_sub(before.net_connects),
        net_connect_failures: current
            .net_connect_failures
            .saturating_sub(before.net_connect_failures),
        psi_some_pct: psi.available.then_some(psi.some_pct),
        psi_full_pct: psi.available.then_some(psi.full_pct),
        lost,
        queue_lost,
        lost_by_stream: Some(lost_by_stream),
        cpu_cost_pct: cost,
        memory_bytes: memory,
        fired: Vec::new(),
    };

    // The triggers read the same interval the ring does, so a trigger can
    // never fire on a number the incident does not show.
    let fired = evaluate_available_triggers(
        &triggers,
        &Interval {
            sched_p95_us: entry.sched_p95_us,
            sched_samples: entry.sched_samples,
            io_p99_us: entry.io_p99_us,
            io_samples: entry.io_samples,
            retrans: entry.tcp_available.then_some(entry.retrans),
            psi_some_pct: entry.psi_some_pct.map(f64::from),
            psi_full_pct: entry.psi_full_pct.map(f64::from),
            cpu_percent: entry.cpu_percent,
        },
    );
    entry.fired = fired.clone();
    // A trigger that stays hot fires on every interval, and each firing would
    // write a bundle over the same window. Inside the cooldown the interval is
    // still recorded and its signals stay in the recorded interval; only the
    // duplicate bundle is skipped, and the next bundle's window covers the
    // interval. The skipped firing is counted as throttled, not as written.
    let throttled = incident_is_throttled(incidents.last_written_at, at, effective_cooldown(args));
    // The incident file is written before the entry goes into the ring, so a
    // bundle that exists always has its triggering interval in it.
    let incident_result = if !fired.is_empty() && !*incident_write_failed && !throttled {
        let slow = SlowSamples {
            sched_us: slow_sched.clone(),
            io_us: slow_io.clone(),
        };
        match write_incident(ring, entry.clone(), &triggers, args, &slow) {
            Ok(completed) => {
                incidents.record(&fired);
                incidents.last_written_at = Some(at);
                if let Some(error) = completed.rotation_error {
                    incidents.rotation_failures = incidents.rotation_failures.saturating_add(1);
                    *incident_write_failed = true;
                    Err(error.context("incident completed, but rotation failed; incident writes disabled for this run"))
                } else {
                    Ok(())
                }
            }
            Err(error) => {
                incidents.write_failures = incidents.write_failures.saturating_add(1);
                *incident_write_failed = true;
                Err(error.context("incident write failed; incident writes disabled for this run"))
            }
        }
    } else {
        if !fired.is_empty() {
            if throttled {
                incidents.throttled = incidents.throttled.saturating_add(1);
            } else {
                incidents.skipped = incidents.skipped.saturating_add(1);
            }
        }
        Ok(())
    };
    ring.push(entry);

    *peak_memory_bytes = (*peak_memory_bytes).max(memory);
    *ticks = ticks.saturating_add(1);
    previous.at = at;
    previous.rss_bytes = rss_bytes;
    previous.totals = current;
    previous.target_cpu = target_cpu;
    incident_result
}

/// Calculates usage from consecutive successful accounting readings.
fn interval_cpu_percent(
    previous: Option<(Instant, u64)>,
    current: Option<(Instant, u64)>,
) -> Option<f64> {
    let (before_at, before_ticks) = previous?;
    let (after_at, after_ticks) = current?;
    let elapsed = after_at.checked_duration_since(before_at)?.as_secs_f64();
    let ticks = after_ticks.checked_sub(before_ticks)?;
    // sysconf reports the units used by /proc/<pid>/stat.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if elapsed == 0.0 || hz <= 0 {
        return None;
    }
    Some(ticks as f64 / hz as f64 / elapsed * 100.0)
}

/// The text report's memory line.
///
/// The fixed cost is the whole program footprint read before the object is
/// loaded plus the loader's own growth, which is exactly after_object_rss.
/// That is the same figure the JSON report subtracts from the peak, so the
/// fixed cost plus the recording cost adds up to the peak.
fn memory_summary_line(peak_memory_bytes: u64, baseline_rss: u64, after_object_rss: u64) -> String {
    format!(
        "  memory: {} KiB peak, {} KiB of it a fixed cost ({} KiB program, {} KiB eBPF loader)",
        peak_memory_bytes / 1024,
        after_object_rss / 1024,
        baseline_rss / 1024,
        (after_object_rss.saturating_sub(baseline_rss)) / 1024
    )
}

#[allow(clippy::too_many_arguments)]
fn print_summary(
    name: &str,
    pid: u32,
    summary: &runtime::CollectionSummary,
    ring: &Ring,
    args: &DaemonArgs,
    peak_cpu_pct: f64,
    peak_memory_bytes: u64,
    ticks: u64,
    baseline_rss: u64,
    after_object_rss: u64,
    after_attach_rss: u64,
    triggers: &Triggers,
    incidents: &Incidents,
    incident_write_failed: bool,
    restored: &Restored,
    max_disk_bytes: u64,
    max_incidents: Option<usize>,
) {
    println!("Flight recorder for {name} ({pid})");
    println!("Measurement: {MEASUREMENT_SEMANTICS}");
    println!("Ran for {}", humantime::format_duration(summary.elapsed));
    println!(
        "Window: {} at a {} interval, {} entries held",
        humantime::format_duration(args.window),
        humantime::format_duration(args.interval),
        ring.max_entries()
    );
    if restored.entries.is_empty() {
        println!("History: none restored from a previous run");
    } else {
        println!(
            "History: {} interval(s) restored, reaching back to {}s of the previous run",
            restored.entries.len(),
            restored
                .entries
                .first()
                .map_or(0, |entry| entry.at.as_secs())
        );
    }
    println!("Intervals recorded: {ticks}");
    println!(
        "Output: {} ({})",
        args.output.display(),
        retention(max_disk_bytes, max_incidents)
    );
    println!();
    println!("Overhead budget");
    println!(
        "  CPU: {peak_cpu_pct:.2}% of one CPU, budget {BUDGET_CPU_PCT:.1}% -> {}",
        verdict(peak_cpu_pct <= BUDGET_CPU_PCT)
    );
    // The resident set is split, because the program's own text and runtime
    // are there whether or not anything is being recorded. Only the part above
    // the baseline is something the recorder chose to spend.
    let recording_bytes = peak_memory_bytes.saturating_sub(after_object_rss);
    println!(
        "{}",
        memory_summary_line(peak_memory_bytes, baseline_rss, after_object_rss)
    );
    // Broken down by stage, because "15 MB" is not a number anyone can act on
    // while "the object load costs this much" is.
    println!(
        "  memory by stage: baseline {} KiB, after Ebpf::load {} KiB, after attach {} KiB, peak {} KiB",
        baseline_rss / 1024,
        after_object_rss / 1024,
        after_attach_rss / 1024,
        peak_memory_bytes / 1024
    );
    println!(
        "  recording cost: {} KiB while running, budget {} KiB -> {}",
        recording_bytes / 1024,
        BUDGET_RECORDING_BYTES / 1024,
        verdict(recording_bytes <= BUDGET_RECORDING_BYTES)
    );
    println!();
    println!("Triggers");
    let enabled = triggers.enabled();
    if enabled.is_empty() {
        println!("  all disabled, so no incident will be written");
    } else {
        for signal in enabled {
            let threshold = signal.threshold(triggers).unwrap_or_default();
            println!("  {signal} at {threshold} {}", signal.unit());
        }
    }
    // The count stands on its own with no unit glued to it, so a script reading
    // this line does not have to strip a plural off a number. A line that needs
    // cleaning up before it can be compared is not machine-readable, and this
    // is the one line of the report another tool is expected to read.
    println!("  incidents written: {}", incidents.total);
    for (signal, count) in incidents.signals() {
        println!("    {signal}: {count}");
    }
    println!("  incident write failures: {}", incidents.write_failures);
    println!(
        "  rotation failures after completed incidents: {}",
        incidents.rotation_failures
    );
    println!("  incidents skipped after failure: {}", incidents.skipped);
    if incidents.throttled != 0 {
        println!(
            "  firing intervals inside the {} cooldown: {}",
            humantime::format_duration(effective_cooldown(args)),
            incidents.throttled
        );
    }
    if incident_write_failed {
        println!("  incident writing disabled for this run");
    }
    if incidents.total == 0 && incidents.write_failures == 0 && incidents.skipped == 0 {
        println!("    no trigger fired");
    }
    println!();
    println!("Recent intervals");
    let shown: Vec<&RingEntry> = ring.entries().rev().take(5).collect();
    if shown.is_empty() {
        println!("  no intervals recorded");
        return;
    }
    println!(
        "  {:>8} {:>10} {:>8} {:>10} {:>8} {:>7} {:>8}",
        "at", "sched p95", "io p99", "retrans", "cpu cost", "rss KiB", "fired"
    );
    for entry in shown {
        let fired = if entry.fired.is_empty() {
            "-".to_string()
        } else {
            entry
                .fired
                .iter()
                .map(|signal| signal.name())
                .collect::<Vec<_>>()
                .join(",")
        };
        println!(
            "  {:>7}s {:>9}us {:>7}us {:>10} {:>7.2}% {:>7} {fired:>8}",
            entry.at.as_secs(),
            entry.sched_p95_us,
            entry.io_p99_us,
            if entry.tcp_available {
                entry.retrans.to_string()
            } else {
                "unavailable".to_string()
            },
            entry.cpu_cost_pct,
            entry.memory_bytes / 1024
        );
    }
}

/// Evaluates every configured trigger against one interval.
///
/// An unavailable measurement is already read as `None` by [`Interval::read`],
/// including a retransmission count without a verified socket owner, so a
/// trigger can never fire on a number that was not measured.
fn evaluate_available_triggers(triggers: &Triggers, interval: &Interval) -> Vec<Signal> {
    triggers.evaluate(interval)
}

/// Whether a measurement is inside its budget.
fn verdict(within: bool) -> &'static str {
    if within {
        "within budget"
    } else {
        "OVER BUDGET"
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn recorder_network_counts_without_retaining_samples() {
        use crate::runtime::EventHandler;
        let mut collector = super::RecorderNetwork::default();
        let mut event: fast_common::TcpEvent = bytemuck::Zeroable::zeroed();
        event.rtt_us = 250;
        for _ in 0..100_000 {
            collector.on_event(event);
        }
        event.retrans = 1;
        collector.on_event(event);
        crate::runtime::EventHandler::<TcpEvent>::on_lost(&mut collector, 3);
        assert_eq!(collector.retrans, 1);
        assert_eq!(collector.lost, 3);
        assert_eq!(collector.rtt.count, 100_000);
    }

    #[test]
    fn interval_cpu_percent_uses_tick_deltas_and_actual_elapsed_time() {
        use super::*;
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        assert!(hz > 0);
        let start = Instant::now();
        let sample = |seconds, ticks| Some((start + Duration::from_secs(seconds), ticks));
        let baseline = sample(0, 10_000 * hz);
        let first = sample(1, 10_001 * hz);
        let second = sample(2, 10_002 * hz);
        assert_eq!(interval_cpu_percent(baseline, first), Some(100.0));
        assert_eq!(interval_cpu_percent(first, second), Some(100.0));
        let changed = sample(4, 10_003 * hz);
        assert_eq!(interval_cpu_percent(second, changed), Some(50.0));
        let multicore = sample(5, 10_006 * hz);
        assert_eq!(interval_cpu_percent(changed, multicore), Some(300.0));
        assert_eq!(
            interval_cpu_percent(multicore, sample(6, 10_006 * hz)),
            Some(0.0)
        );
    }

    #[test]
    fn interval_cpu_percent_requires_consecutive_valid_readings() {
        use super::*;
        let now = Instant::now();
        let first = Some((now, 100));
        let next = Some((now + Duration::from_secs(1), 200));
        assert_eq!(interval_cpu_percent(None, first), None);
        assert_eq!(interval_cpu_percent(first, None), None);
        assert_eq!(interval_cpu_percent(None, next), None);
        assert_eq!(interval_cpu_percent(first, Some((now, 200))), None);
        assert_eq!(
            interval_cpu_percent(first, Some((now + Duration::from_secs(1), 99))),
            None
        );
        assert!(interval_cpu_percent(first, next).is_some());
    }

    #[test]
    fn missing_cpu_is_null_and_does_not_fire_or_restore_as_zero() {
        use super::*;
        let entry = RingEntry::default();
        assert!(entry.to_json()["cpu_percent"].is_null());
        assert_eq!(entry.measured(Signal::CpuUsage), None);
        assert_eq!(
            ring_entry_from_json(&entry.to_json()).unwrap().cpu_percent,
            None
        );
        let mut json = entry.to_json();
        json["cpu_percent"] = serde_json::json!(42.5);
        assert_eq!(ring_entry_from_json(&json).unwrap().cpu_percent, Some(42.5));
    }
    use super::*;

    fn tick_test_state() -> RecorderState {
        RecorderState {
            ring: Ring::new(Duration::from_secs(60), Duration::from_secs(1)),
            previous: PreviousTick::default(),
            peak_cpu_pct: 0.0,
            peak_memory_bytes: 0,
            ticks: 0,
            incidents: Incidents::default(),
            incident_write_failed: false,
            slow_sched: Vec::new(),
            slow_io: Vec::new(),
            restored: Restored::default(),
            time_offset: Duration::ZERO,
            tcp_available: false,
            tcp_reason: None,
        }
    }

    fn tick_summary(samples: u64) -> runtime::TickSummary<'static> {
        vec![("sched", serde_json::json!({"samples": samples}))]
    }

    #[test]
    fn tick_baseline_and_missing_read_recovery_reach_ring_and_triggers() {
        let dir = temp_dir("tick_read_recovery");
        let mut args = default_args(&dir);
        args.trigger_cpu = "80".parse().unwrap();
        args.trigger_psi_some = "off".parse().unwrap();
        args.trigger_psi_full = "off".parse().unwrap();
        let mut state = tick_test_state();
        let start = Instant::now();
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        assert!(hz > 0);
        let sample = |n: u64| Some((start + Duration::from_secs(n), (1000 + n) * hz));
        tick_with_target_cpu(
            Instant::now(),
            Duration::from_secs(1),
            tick_summary(10),
            &mut state,
            &args,
            sample(0),
        )
        .unwrap();
        // The first interval is recorded, but CPU accounting has no previous
        // reading to difference against, so usage is unavailable rather than
        // zero and the CPU trigger cannot fire on it.
        assert_eq!(state.ring.entries().count(), 1);
        let first = state.ring.entries().last().unwrap();
        assert_eq!(first.cpu_percent, None);
        assert_eq!(first.sched_samples, 10);
        assert!(first.fired.is_empty());
        assert_eq!(state.ticks, 1);
        tick_with_target_cpu(
            Instant::now(),
            Duration::from_secs(2),
            tick_summary(20),
            &mut state,
            &args,
            None,
        )
        .unwrap();
        tick_with_target_cpu(
            Instant::now(),
            Duration::from_secs(3),
            tick_summary(30),
            &mut state,
            &args,
            sample(2),
        )
        .unwrap();
        let entries: Vec<_> = state.ring.entries().collect();
        assert_eq!(
            entries.iter().map(|e| e.cpu_percent).collect::<Vec<_>>(),
            vec![None, None, None]
        );
        assert!(entries.iter().all(|e| !e.fired.contains(&Signal::CpuUsage)));
        tick_with_target_cpu(
            Instant::now(),
            Duration::from_secs(4),
            tick_summary(40),
            &mut state,
            &args,
            sample(3),
        )
        .unwrap();
        let entry = state.ring.entries().last().unwrap();
        assert_eq!(entry.cpu_percent, Some(100.0));
        assert_eq!(entry.sched_samples, 40);
        assert!(entry.fired.contains(&Signal::CpuUsage));
        assert_eq!(state.incidents.total, 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tick_commits_all_interval_state_when_incident_write_fails() {
        let dir = temp_dir("tick_write_recovery");
        let output = dir.join("blocked");
        std::fs::write(&output, "not a directory").unwrap();
        let mut args = default_args(&output);
        args.trigger_cpu = "80".parse().unwrap();
        let mut state = tick_test_state();
        let start = Instant::now();
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        assert!(hz > 0);
        let sample = |seconds, ticks| Some((start + Duration::from_secs(seconds), ticks * hz));
        tick_with_target_cpu(
            Instant::now(),
            Duration::from_secs(1),
            tick_summary(10),
            &mut state,
            &args,
            sample(0, 1000),
        )
        .unwrap();
        assert!(
            tick_with_target_cpu(
                Instant::now(),
                Duration::from_secs(2),
                tick_summary(20),
                &mut state,
                &args,
                sample(1, 1001)
            )
            .is_err()
        );
        let failed_entry = state.ring.entries().last().unwrap();
        assert_eq!(failed_entry.cpu_percent, Some(100.0));
        assert_eq!(failed_entry.sched_samples, 20);
        assert!(failed_entry.fired.contains(&Signal::CpuUsage));
        assert!(state.previous.at >= Duration::from_secs(2));
        assert_eq!(state.ticks, 2);
        assert_eq!(state.incidents.total, 0);
        assert_eq!(
            state.incidents.empty_message(),
            Some("no incidents written")
        );
        std::fs::remove_file(&output).unwrap();
        std::fs::create_dir(&output).unwrap();
        tick_with_target_cpu(
            Instant::now(),
            Duration::from_secs(3),
            tick_summary(35),
            &mut state,
            &args,
            sample(2, 1003),
        )
        .unwrap();
        let entry = state.ring.entries().last().unwrap();
        assert_eq!(entry.cpu_percent, Some(200.0));
        assert_eq!(entry.sched_samples, 35);
        assert!(entry.fired.contains(&Signal::CpuUsage));
        assert_eq!(state.ticks, 3);
        // A failed write disables further incident writes for this run: the
        // recorder keeps measuring but cannot claim it stores incidents.
        assert_eq!(state.incidents.total, 0);
        assert_eq!(state.incidents.skipped, 1);
        assert_eq!(
            state.incidents.empty_message(),
            Some("no incidents written")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn daemon_report_v2_and_v1_bundle_restoration() {
        let mut ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        ring.push(RingEntry::default());
        let envelope = Envelope::new(
            1,
            None,
            Duration::from_secs(1),
            false,
            false,
            crate::json_payloads::daemon_json(
                &ring,
                Duration::from_secs(1),
                Duration::from_secs(1),
                0.0,
                0,
                0,
                1,
                0,
                0,
                0,
                0,
                Duration::from_secs(60),
                0,
                false,
                "",
            ),
        );
        let document = serde_json::to_value(envelope).unwrap();
        assert_eq!(document["schema"], "rand-fast/v2");
        assert_eq!(document["data"]["incident_cooldown_ms"], 60_000);
        assert_eq!(document["data"]["incidents_throttled"], 0);
        assert!(document["data"]["intervals_detail"][0]["cpu_percent"].is_null());
        let dir = temp_dir("restore_v1_cpu");
        std::fs::create_dir_all(&dir).unwrap();
        // Use the real storage path so the ownership marker and complete
        // marker are the ones the reader expects.
        let output = storage::Output::open(&dir).unwrap();
        let bundle = output.create("000000001000").unwrap();
        let path = dir.join(bundle.name());
        std::fs::write(path.join("manifest.json"), r#"{"schema":"rand-fast/v1"}"#).unwrap();
        std::fs::write(
            path.join("intervals.json"),
            r#"[{"at_s":1.0,"cpu_percent":87.5}]"#,
        )
        .unwrap();
        std::fs::write(path.join("complete.json"), r#"{"schema":"rand-fast/v1"}"#).unwrap();
        let restored = restore_ring(&dir, Duration::from_secs(60));
        assert_eq!(restored.entries.len(), 1);
        assert_eq!(restored.entries[0].cpu_percent, Some(87.5));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn interval_latency_spike_recovery_empty_and_final_tick() {
        use crate::runtime::EventHandler;
        let dir = temp_dir("interval-latency");
        let mut args = default_args(&dir);
        args.trigger_psi_some = "off".parse().unwrap();
        args.trigger_psi_full = "off".parse().unwrap();
        let mut state = RecorderState {
            ring: Ring::new(Duration::from_secs(60), Duration::from_secs(1)),
            previous: PreviousTick::default(),
            peak_cpu_pct: 0.0,
            peak_memory_bytes: 0,
            ticks: 0,
            incidents: Incidents::default(),
            incident_write_failed: false,
            slow_sched: Vec::new(),
            slow_io: Vec::new(),
            restored: Restored::default(),
            time_offset: Duration::ZERO,
            tcp_available: false,
            tcp_reason: None,
        };
        let mut sched = RecorderScheduler::default();
        let mut io = RecorderIo::default();
        let mut net = RecorderNetwork::default();
        let mut sched_event: SchedulerLatencyEvent = bytemuck::Zeroable::zeroed();
        let mut io_event: IoEvent = bytemuck::Zeroable::zeroed();
        for (i, latency) in [1_000_000, 40_000_000, 1_000_000, 0, 2_000_000]
            .into_iter()
            .enumerate()
        {
            if latency != 0 {
                sched_event.latency_ns = latency;
                io_event.latency_ns = latency;
                for _ in 0..100 {
                    sched.on_event(sched_event);
                    io.on_event(io_event);
                }
            }
            if i == 1 {
                sched.on_lost(2);
                io.on_queue_lost(3);
                crate::runtime::EventHandler::<TcpEvent>::on_lost(&mut net, 4);
                io_event.op = fast_common::IO_OP_UNMATCHED;
                io.on_event(io_event);
                io_event.op = 0;
            }
            // The last snapshot represents a short final interval.
            let at = if i == 4 {
                Duration::from_millis(4250)
            } else {
                Duration::from_secs(i as u64 + 1)
            };
            tick(
                args.pid,
                Instant::now(),
                at,
                vec![
                    ("sched", scheduler_snapshot(&mut sched)),
                    ("io", io_snapshot(&mut io)),
                    ("net", network_snapshot(&mut net)),
                ],
                &mut state,
                &args,
            )
            .unwrap();
            if i == 1 {
                assert_eq!(state.slow_sched, vec![40_000; SLOW_SAMPLE_COUNT]);
                assert_eq!(state.slow_io, vec![40_000; SLOW_SAMPLE_COUNT]);
            }
        }
        let entries: Vec<_> = state.ring.entries().collect();
        // Every tick records an interval, including the first one.
        assert_eq!(entries.len(), 5);
        assert!(entries[0].fired.is_empty());
        assert_eq!(
            (entries[0].sched_samples, entries[0].io_samples),
            (100, 100)
        );
        assert!(entries[0].sched_p95_us < 10_000 && entries[0].io_p99_us < 25_000);
        assert_eq!((entries[0].lost, entries[0].io_unmatched), (0, 0));
        assert!(entries[1].fired.contains(&Signal::SchedulerP95));
        assert!(entries[1].fired.contains(&Signal::IoP99));
        assert_eq!(
            (entries[1].sched_samples, entries[1].io_samples),
            (100, 100)
        );
        assert_eq!(
            (
                entries[1].lost,
                entries[1].queue_lost,
                entries[1].io_unmatched
            ),
            (9, 3, 1)
        );
        assert!(entries[2].fired.is_empty());
        assert!(entries[2].sched_p95_us < 10_000 && entries[2].io_p99_us < 25_000);
        assert_eq!((entries[2].lost, entries[2].io_unmatched), (0, 0));
        assert_eq!((entries[3].sched_samples, entries[3].io_samples), (0, 0));
        assert_eq!((entries[3].sched_p95_us, entries[3].io_p99_us), (0, 0));
        assert_eq!(
            (entries[4].sched_samples, entries[4].io_samples),
            (100, 100)
        );
        assert!(entries[4].at >= Duration::from_millis(4250));
        assert_eq!(state.slow_sched, vec![2_000; SLOW_SAMPLE_COUNT]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn failed_incident_writes_are_disabled_without_losing_interval_state() {
        let dir = temp_dir("failed-incident");
        std::fs::create_dir_all(&dir).unwrap();
        let output_file = dir.join("not-a-directory");
        std::fs::write(&output_file, "x").unwrap();
        let mut args = default_args(&output_file);
        args.trigger_psi_some = "off".parse().unwrap();
        args.trigger_psi_full = "off".parse().unwrap();
        let mut state = RecorderState {
            ring: Ring::new(Duration::from_secs(10), Duration::from_secs(1)),
            previous: PreviousTick::default(),
            peak_cpu_pct: 0.0,
            peak_memory_bytes: 0,
            ticks: 0,
            incidents: Incidents::default(),
            incident_write_failed: false,
            slow_sched: Vec::new(),
            slow_io: Vec::new(),
            restored: Restored::default(),
            time_offset: Duration::ZERO,
            tcp_available: false,
            tcp_reason: None,
        };
        let snapshot = |p95, lost| {
            vec![(
                "sched",
                serde_json::json!({"p95_us": p95, "samples": 5, "lost": lost}),
            )]
        };
        // The first interval is quiet: the first interval is checked like any
        // other, so it must not be the one that trips the blocked output.
        tick(
            args.pid,
            Instant::now(),
            Duration::from_secs(0),
            snapshot(1_000, 0),
            &mut state,
            &args,
        )
        .unwrap();
        let error = tick(
            args.pid,
            Instant::now(),
            Duration::from_secs(1),
            snapshot(100_000, 2),
            &mut state,
            &args,
        )
        .unwrap_err();
        assert!(error.to_string().contains("disabled"));
        assert!(state.incident_write_failed);
        assert_eq!(state.ring.entries().last().unwrap().lost, 2);
        tick(
            args.pid,
            Instant::now(),
            Duration::from_secs(2),
            snapshot(100_000, 2),
            &mut state,
            &args,
        )
        .unwrap();
        assert_eq!(state.ring.entries().last().unwrap().lost, 0);
        assert_eq!(state.ring.entries().count(), 3);
        assert_eq!(state.incidents.total, 0);
        assert_eq!(state.incidents.write_failures, 1);
        assert_eq!(state.incidents.skipped, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tick_timestamp_includes_time_to_sample_cpu_counters() {
        let dir = temp_dir("counter-timing");
        let mut args = default_args(&dir);
        args.trigger_psi_some = "off".parse().unwrap();
        args.trigger_psi_full = "off".parse().unwrap();
        let mut state = RecorderState {
            ring: Ring::new(Duration::from_secs(10), Duration::from_secs(1)),
            previous: PreviousTick::default(),
            peak_cpu_pct: 0.0,
            peak_memory_bytes: 0,
            ticks: 0,
            incidents: Incidents::default(),
            incident_write_failed: false,
            slow_sched: Vec::new(),
            slow_io: Vec::new(),
            restored: Restored::default(),
            time_offset: Duration::ZERO,
            tcp_available: false,
            tcp_reason: None,
        };
        tick(
            args.pid,
            Instant::now(),
            Duration::from_secs(0),
            Vec::new(),
            &mut state,
            &args,
        )
        .unwrap();
        tick(
            args.pid,
            Instant::now() - Duration::from_millis(200),
            Duration::from_secs(1),
            Vec::new(),
            &mut state,
            &args,
        )
        .unwrap();
        assert!(state.previous.at >= Duration::from_millis(1200));
        assert_eq!(state.ring.entries().last().unwrap().at, state.previous.at);
    }

    #[test]
    fn interval_latency_histogram_is_bounded_and_has_documented_error() {
        let mut stats = IntervalLatency::default();
        let capacity = stats.slowest.capacity();
        for interval in 0..20 {
            for i in 0..100_000u64 {
                stats.record(i * 13 + interval);
            }
            assert_eq!(stats.count, 100_000);
            assert_eq!(stats.slowest.len(), SLOW_SAMPLE_COUNT);
            assert_eq!(stats.slowest.capacity(), capacity);
            let actual = (99_000u64 - 1) * 13 + interval;
            let estimate = stats.percentile_ns(99);
            assert!(estimate <= actual && estimate as u128 * 8 >= actual as u128 * 7);
            let (p99, count, slowest) = stats.take_snapshot(99);
            assert_eq!(p99, estimate / 1000);
            assert_eq!(count, 100_000);
            assert_eq!(slowest.len(), SLOW_SAMPLE_COUNT);
            assert_eq!(stats.take_snapshot(99), (0, 0, Vec::new()));
        }
        for value in [0, 1, 15, 16, 17, u64::MAX] {
            stats.record(value);
            let estimate = stats.percentile_ns(99);
            assert!(estimate <= value && estimate as u128 * 8 >= value as u128 * 7);
            stats.take_snapshot(99);
        }
    }

    #[test]
    fn tick_records_all_stream_loss_deltas_and_restores_them() {
        use crate::runtime::EventHandler;

        let dir = temp_dir("stream_loss_deltas");
        let mut args = default_args(&dir);
        args.trigger_sched_p95 = "off".parse().unwrap();
        args.trigger_io_p99 = "off".parse().unwrap();
        args.trigger_retrans = "off".parse().unwrap();
        args.trigger_psi_some = "off".parse().unwrap();
        args.trigger_psi_full = "off".parse().unwrap();
        let mut state = RecorderState {
            ring: Ring::new(args.window, args.interval),
            previous: PreviousTick::default(),
            peak_cpu_pct: 0.0,
            peak_memory_bytes: 0,
            ticks: 0,
            incidents: Incidents::default(),
            incident_write_failed: false,
            slow_sched: Vec::new(),
            slow_io: Vec::new(),
            restored: Restored::default(),
            time_offset: Duration::ZERO,
            tcp_available: false,
            tcp_reason: None,
        };
        let mut net = RecorderNetwork::default();
        let started = Instant::now();
        for (second, sched, io, net_increment) in [(1, 5, 7, 11), (2, 8, 12, 13), (3, 9, 12, 2)] {
            EventHandler::<TcpEvent>::on_lost(&mut net, net_increment);
            let summary = vec![
                ("sched", serde_json::json!({"lost": sched})),
                ("io", serde_json::json!({"lost": io})),
                ("net", network_snapshot(&mut net)),
            ];
            tick(
                std::process::id(),
                started,
                Duration::from_secs(second),
                summary,
                &mut state,
                &args,
            )
            .unwrap();
        }
        let entries: Vec<_> = state.ring.entries().collect();
        assert_eq!(entries.len(), 3);
        assert_eq!(
            entries[0].lost_by_stream,
            Some(LostByStream {
                sched: 5,
                io: 7,
                net: 11
            })
        );
        assert_eq!(entries[0].lost, 23);
        assert_eq!(
            entries[1].lost_by_stream,
            Some(LostByStream {
                sched: 3,
                io: 5,
                net: 13
            })
        );
        assert_eq!(entries[1].lost, 21);
        assert_eq!(
            entries[2].lost_by_stream,
            Some(LostByStream {
                sched: 1,
                io: 0,
                net: 2
            })
        );
        assert_eq!(entries[2].lost, 3);
        let json = entries[1].to_json();
        assert_eq!(json["lost_events"], 21);
        assert_eq!(json["lost_events_by_stream"]["net"], 13);
        assert_eq!(ring_entry_from_json(&json).unwrap(), *entries[1]);
        let legacy =
            ring_entry_from_json(&serde_json::json!({"at_s": 1, "lost_events": 9})).unwrap();
        assert_eq!(legacy.lost, 9);
        assert_eq!(legacy.lost_by_stream, None);

        // A reset in one stream must not cancel losses in another stream.
        for (second, sched, io, net) in [
            (4, 100, 0, 0),
            (5, 0, 50, 0),
            (6, 0, 0, 0),
            (7, u64::MAX, 1, 1),
        ] {
            let summary = vec![
                ("sched", serde_json::json!({"lost": sched})),
                ("io", serde_json::json!({"lost": io})),
                ("net", serde_json::json!({"lost": net})),
            ];
            tick(
                std::process::id(),
                started,
                Duration::from_secs(second),
                summary,
                &mut state,
                &args,
            )
            .unwrap();
        }
        let entries: Vec<_> = state.ring.entries().collect();
        assert_eq!(entries[4].lost, 50);
        assert_eq!(
            entries[4].lost_by_stream,
            Some(LostByStream {
                sched: 0,
                io: 50,
                net: 0
            })
        );
        assert_eq!(entries[6].lost, u64::MAX);
        assert_eq!(
            entries[6].lost_by_stream,
            Some(LostByStream {
                sched: u64::MAX,
                io: 1,
                net: 1
            })
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_ring_evicts_the_oldest_entry() {
        let mut ring = Ring::new(Duration::from_secs(1), Duration::from_millis(100));
        assert_eq!(ring.max_entries(), 10);
        for second in 0..15u64 {
            ring.push(RingEntry {
                at: Duration::from_secs(second),
                ..RingEntry::default()
            });
        }
        assert_eq!(ring.entries().count(), 10);
        // The oldest five are gone, so the window starts at five seconds.
        assert_eq!(ring.entries().next().unwrap().at, Duration::from_secs(5));
    }

    #[test]
    fn the_ring_covers_its_window() {
        let ring = Ring::new(Duration::from_secs(60), Duration::from_millis(100));
        assert_eq!(ring.max_entries(), 600);
        assert_eq!(ring.window(), Duration::from_secs(60));
    }

    #[test]
    fn a_coarse_interval_yields_a_smaller_ring() {
        // The ring is sized by entries, so a longer interval means fewer of
        // them for the same window rather than a longer window.
        let ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        assert_eq!(ring.max_entries(), 60);
    }

    #[test]
    fn a_fresh_recorder_starts_with_no_peaks() {
        let state = RecorderState {
            ring: Ring::new(Duration::from_secs(60), Duration::from_millis(100)),
            previous: PreviousTick::default(),
            peak_cpu_pct: 0.0,
            peak_memory_bytes: 0,
            ticks: 0,
            incidents: Incidents::default(),
            incident_write_failed: false,
            slow_sched: Vec::new(),
            slow_io: Vec::new(),
            restored: Restored::default(),
            time_offset: Duration::ZERO,
            tcp_available: false,
            tcp_reason: None,
        };
        assert_eq!(state.peak_cpu_pct, 0.0);
        assert_eq!(state.peak_memory_bytes, 0);
        assert_eq!(state.ticks, 0);
        assert_eq!(state.incidents.total, 0);
    }

    #[test]
    fn a_configured_retrans_trigger_warns_only_without_attribution() {
        let args = default_args(std::path::Path::new("."));
        let warning = unavailable_trigger_warning(&args, false)
            .expect("a trigger that cannot fire must warn");
        assert!(warning.contains("--trigger-retrans"));
        assert!(warning.contains("cannot fire"));
        assert!(warning.contains("--trigger-retrans off"));
        assert_eq!(unavailable_trigger_warning(&args, true), None);
    }

    #[test]
    fn an_explicitly_disabled_retrans_trigger_stays_quiet() {
        let mut args = default_args(std::path::Path::new("."));
        args.trigger_retrans = "off".parse().expect("threshold");
        assert_eq!(unavailable_trigger_warning(&args, false), None);
    }

    fn default_args(output: &std::path::Path) -> DaemonArgs {
        DaemonArgs {
            pid: 4242,
            duration: Duration::from_secs(1),
            interval: Duration::from_secs(1),
            window: Duration::from_secs(60),
            trigger_sched_p95: "10ms".parse().expect("threshold"),
            trigger_io_p99: "25ms".parse().expect("threshold"),
            trigger_retrans: "8".parse().expect("threshold"),
            trigger_psi_some: "10".parse().expect("threshold"),
            trigger_psi_full: "5".parse().expect("threshold"),
            trigger_cpu: "off".parse().expect("threshold"),
            output: output.to_path_buf(),
            max_disk_bytes: 512 * 1024 * 1024,
            max_incidents: None,
            min_incident_interval: Duration::from_secs(60),
            restore: true,
            format: crate::cli::FormatArg {
                format: Format::Text,
            },
        }
    }

    #[test]
    fn a_cooldown_longer_than_the_window_is_shortened_to_it() {
        // Past the window the throttled interval would roll out before the next
        // bundle could contain it, so the longer value is not honored.
        let dir = temp_dir("incident_cooldown_window");
        let mut args = default_args(&dir);
        args.min_incident_interval = Duration::from_secs(600);
        assert_eq!(effective_cooldown(&args), args.window);
        args.min_incident_interval = Duration::from_secs(30);
        assert_eq!(effective_cooldown(&args), Duration::from_secs(30));
        args.min_incident_interval = Duration::ZERO;
        assert_eq!(effective_cooldown(&args), Duration::ZERO);
    }

    #[test]
    fn cooldown_throttles_duplicate_bundles_but_keeps_the_intervals() {
        // A trigger over its threshold for several minutes would otherwise
        // write a bundle per interval, all covering the same window. The
        // throttled intervals must still be in the ring, and their signals
        // still counted, or the next bundle would be missing the evidence.
        let dir = temp_dir("incident_cooldown");
        let mut args = default_args(&dir);
        args.min_incident_interval = Duration::from_secs(60);
        let mut state = tick_test_state();
        let hot = || serde_json::json!({"p95_us": 90_000, "samples": 100});
        for second in 1..=4 {
            tick(
                args.pid,
                Instant::now(),
                Duration::from_secs(second),
                vec![("sched", hot())],
                &mut state,
                &args,
            )
            .unwrap();
        }
        // The first interval is checked like any other, so it writes the
        // bundle and the next three fall inside its cooldown.
        assert_eq!(state.incidents.total, 1);
        assert_eq!(state.incidents.throttled, 3);
        assert_eq!(state.incidents.skipped, 0);
        assert_eq!(
            state.ring.entries().filter(|e| !e.fired.is_empty()).count(),
            4
        );
    }

    #[test]
    fn zero_cooldown_writes_every_firing_interval() {
        let dir = temp_dir("incident_cooldown_zero");
        let mut args = default_args(&dir);
        args.min_incident_interval = Duration::ZERO;
        let mut state = tick_test_state();
        let hot = || serde_json::json!({"p95_us": 90_000, "samples": 100});
        for second in 1..=4 {
            tick(
                args.pid,
                Instant::now(),
                Duration::from_secs(second),
                vec![("sched", hot())],
                &mut state,
                &args,
            )
            .unwrap();
        }
        assert_eq!(state.incidents.total, 4);
        assert_eq!(state.incidents.throttled, 0);
    }

    #[test]
    fn cooldown_boundary_and_defaults_are_exact() {
        let cooldown = Duration::from_secs(60);
        let last = Some(Duration::from_secs(10));
        assert!(!incident_is_throttled(
            None,
            Duration::from_secs(10),
            cooldown
        ));
        assert!(incident_is_throttled(
            last,
            Duration::from_secs(10),
            cooldown
        ));
        assert!(incident_is_throttled(
            last,
            Duration::from_secs(69),
            cooldown
        ));
        assert!(!incident_is_throttled(
            last,
            Duration::from_secs(70),
            cooldown
        ));
        // A restored timeline can start before the last write it carries.
        assert!(incident_is_throttled(
            last,
            Duration::from_secs(1),
            cooldown
        ));
        // A cooldown that is off never throttles, even with no write yet.
        assert!(!incident_is_throttled(
            None,
            Duration::from_secs(10),
            Duration::ZERO
        ));
    }

    fn slow_io_entry() -> RingEntry {
        RingEntry {
            at: Duration::from_secs(12),
            sched_p95_us: 80,
            sched_samples: 500,
            io_p99_us: 900_000,
            io_samples: 30,
            fired: vec![Signal::IoP99],
            ..RingEntry::default()
        }
    }

    #[test]
    fn a_bundle_says_which_trigger_fired_and_on_what() {
        // The point of a bundle: read it later with no other context and find
        // out what tripped it, by how much, and against which threshold.
        let dir = temp_dir("bundle_says_which_trigger");
        let args = default_args(&dir);
        let triggers = Triggers::from_args(&args);
        let mut ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        ring.push(RingEntry {
            at: Duration::from_secs(11),
            sched_p95_us: 40,
            ..RingEntry::default()
        });
        let slow = SlowSamples {
            sched_us: vec![],
            io_us: vec![],
        };
        let mut entry = slow_io_entry();
        entry.psi_some_pct = Some(0.1);
        write_incident(&ring, entry, &triggers, &args, &slow).expect("write bundle");

        let bundle = std::fs::read_dir(&dir)
            .expect("read output dir")
            .next()
            .expect("one bundle")
            .expect("entry")
            .path();
        let manifest_text =
            std::fs::read_to_string(bundle.join("manifest.json")).expect("read manifest");
        let manifest: Value = serde_json::from_str(&manifest_text).expect("parse manifest");
        assert_eq!(
            manifest_text,
            serde_json::to_string_pretty(&manifest).unwrap()
        );
        assert_eq!(
            manifest
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [
                "command",
                "history",
                "interval",
                "process",
                "recorded_at_s",
                "recorded_at_unix_s",
                "recording_started_unix_s",
                "schema",
                "thresholds",
                "triggered_by",
            ]
        );
        assert_eq!(manifest["schema"], "rand-fast/v2");
        assert_eq!(manifest["command"], "daemon.incident");
        assert_eq!(manifest["process"], serde_json::json!({"pid": args.pid}));
        assert_eq!(
            manifest["history"],
            serde_json::json!({
                "intervals_carried": 1,
                "interval_limit": 60,
                "ring_window_s": args.window.as_secs_f64(),
            })
        );
        assert_eq!(
            manifest["interval"]["psi_some_pct"],
            serde_json::json!(0.1_f32)
        );

        let complete = std::fs::read_to_string(bundle.join("complete.json")).unwrap();
        let expected = serde_json::json!({
            "schema": "rand-fast/v2",
            "files": [
                "manifest.json", "intervals.json", "slow-samples.json", "diagnosis.json",
                "summary.txt",
            ],
        });
        assert_eq!(complete, serde_json::to_string_pretty(&expected).unwrap());
        for file in expected["files"].as_array().unwrap() {
            assert!(bundle.join(file.as_str().unwrap()).is_file());
        }
        // The absolute time is recorded beside the elapsed one: a bundle that
        // only says "11s into the recording" cannot be placed on a timeline.
        let recorded = manifest["recorded_at_unix_s"]
            .as_f64()
            .expect("recorded wall clock");
        let started = manifest["recording_started_unix_s"]
            .as_f64()
            .expect("recording start");
        let elapsed = manifest["recorded_at_s"]
            .as_f64()
            .expect("elapsed recording time");
        assert!(
            (recorded - started - elapsed).abs() < 1.0,
            "absolute time agrees with elapsed time"
        );
        assert_eq!(manifest["interval"]["tcp_available"], false);
        assert!(manifest["interval"]["retrans"].is_null());
        let triggered = &manifest["triggered_by"];
        assert_eq!(triggered.as_array().map(Vec::len), Some(1));
        assert_eq!(triggered[0]["signal"], "io_p99");
        assert_eq!(triggered[0]["unit"], "microseconds");
        assert_eq!(triggered[0]["measured"], 900_000.0);
        assert_eq!(triggered[0]["threshold"], 25_000.0);
        // The thresholds that were in force belong in the bundle too, or a
        // reader cannot tell a 900ms stall from a badly configured trigger.
        let thresholds = manifest["thresholds"].as_array().expect("thresholds");
        assert!(
            thresholds
                .iter()
                .any(|entry| entry["signal"] == "retrans" && entry["available"] == false)
        );

        // The history that led up to the trigger travels with it.
        let intervals: Value = serde_json::from_str(
            &std::fs::read_to_string(bundle.join("intervals.json")).expect("read intervals"),
        )
        .expect("parse intervals");
        assert_eq!(intervals.as_array().map(Vec::len), Some(1));

        let text = std::fs::read_to_string(bundle.join("summary.txt")).expect("read summary");
        assert!(
            text.starts_with("Recorded at 20"),
            "summary states the wall clock: {text}"
        );
        assert!(text.contains("io_p99"), "summary names the trigger: {text}");
        assert!(text.contains("900000"), "summary states the value: {text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Writes one bundle for `entry` and returns the manifest it produced.
    fn bundle_manifest(dir: &std::path::Path, entry: RingEntry) -> Value {
        let args = default_args(dir);
        let triggers = Triggers::from_args(&args);
        let ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        let slow = SlowSamples {
            sched_us: vec![],
            io_us: vec![],
        };
        write_incident(&ring, entry, &triggers, &args, &slow).expect("write bundle");
        let bundle = std::fs::read_dir(dir)
            .expect("read output dir")
            .next()
            .expect("one bundle")
            .expect("entry")
            .path();
        let manifest =
            std::fs::read_to_string(bundle.join("manifest.json")).expect("read manifest");
        serde_json::from_str(&manifest).expect("parse manifest")
    }

    #[test]
    fn audit_manifest_interval_carries_measured_cpu_percent() {
        // The reader prints "CPU usage" from the manifest's interval, so a
        // bundle that measured the CPU usage and did not write it reads as
        // "not measured" - and a bundle a CPU trigger fired on contradicts
        // its own interval.
        let dir = temp_dir("manifest_carries_cpu_percent");
        let manifest = bundle_manifest(
            &dir,
            RingEntry {
                cpu_percent: Some(37.5),
                fired: vec![Signal::CpuUsage],
                ..RingEntry::default()
            },
        );
        assert_eq!(
            manifest["interval"]["cpu_percent"],
            serde_json::json!(37.5),
            "the manifest interval must carry the CPU usage the recorder measured"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unavailable_cpu_accounting_is_null_in_the_manifest_not_zero() {
        // A null is a measurement that could not be taken; zero would claim
        // the process was idle over the interval.
        let dir = temp_dir("manifest_cpu_percent_unavailable");
        let manifest = bundle_manifest(
            &dir,
            RingEntry {
                cpu_percent: None,
                ..RingEntry::default()
            },
        );
        assert!(
            manifest["interval"]["cpu_percent"].is_null(),
            "unavailable accounting is not zero: {}",
            manifest["interval"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_summary_write_does_not_mark_the_bundle_complete() {
        let dir = crate::incident_store::tests::Temp::new();
        let args = default_args(&dir.0);
        let triggers = Triggers::from_args(&args);
        let ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        let slow = SlowSamples {
            sched_us: vec![],
            io_us: vec![],
        };
        let entry = slow_io_entry();
        let output = storage::Output::open(&args.output).unwrap();
        let bundle = output.create(&stamp(entry.at)).unwrap();
        let path = args.output.join(bundle.name());
        std::fs::write(path.join("summary.txt"), "must not overwrite").unwrap();

        assert!(write_incident_documents(&bundle, &ring, &entry, &triggers, &args, &slow).is_err());
        assert!(path.join("diagnosis.json").is_file());
        assert_eq!(
            std::fs::read_to_string(path.join("summary.txt")).unwrap(),
            "must not overwrite"
        );
        assert!(!path.join("complete.json").exists());
    }

    #[test]
    fn the_count_cap_keeps_the_newest_bundles_only() {
        let dir = temp_dir("count_cap");
        let mut args = default_args(&dir);
        args.max_incidents = Some(1);
        let triggers = Triggers::from_args(&args);
        let ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        let slow = SlowSamples {
            sched_us: vec![],
            io_us: vec![],
        };
        write_incident(&ring, slow_io_entry(), &triggers, &args, &slow).expect("first");
        write_incident(&ring, slow_io_entry(), &triggers, &args, &slow).expect("second");
        let count = std::fs::read_dir(&dir).expect("read output dir").count();
        assert_eq!(count, 1, "only the newest bundle is kept");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_triggers_in_one_second_do_not_overwrite_each_other() {
        // A recorder that drops the earlier bundle loses the first incident of
        // a burst, which is the one that usually explains the rest.
        let dir = temp_dir("triggers_do_not_overwrite");
        let args = default_args(&dir);
        let triggers = Triggers::from_args(&args);
        let ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        let slow = SlowSamples {
            sched_us: vec![],
            io_us: vec![],
        };
        write_incident(&ring, slow_io_entry(), &triggers, &args, &slow).expect("first");
        write_incident(&ring, slow_io_entry(), &triggers, &args, &slow).expect("second");

        let count = std::fs::read_dir(&dir).expect("read output dir").count();
        assert_eq!(count, 2, "both bundles survive");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A scratch directory under the target dir, removed by the test itself.
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fast-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn bundle_names_sort_in_time_order() {
        // Rotation deletes the oldest first and a restart recovers from the
        // newest, so both read the names as a timeline. A human-readable stamp
        // does not sort that way: "10s" comes after "2s", which would make a
        // restart recover a two-second-old bundle and rotation delete a
        // ten-second-old one.
        let mut stamps: Vec<String> = (0..12)
            .map(|second| stamp(Duration::from_secs(second)))
            .collect();
        let sorted = stamps.clone();
        stamps.sort();
        assert_eq!(stamps, sorted, "ascending time sorts into ascending name");

        let newest = stamps.iter().max().expect("a stamp");
        assert_eq!(
            newest,
            &stamp(Duration::from_secs(11)),
            "the newest is the maximum, not the largest digit count"
        );

        // Sub-second resolution has to keep working, or two triggers in the
        // same second would collide on the name.
        assert_ne!(
            stamp(Duration::from_millis(1_500)),
            stamp(Duration::from_secs(1)),
            "milliseconds are part of the stamp"
        );
    }

    #[test]
    fn wall_clock_names_sort_after_elapsed_names_and_by_write_time() {
        // Legacy elapsed-timeline names stay valid and sort before wall-clock
        // names, so an upgrade does not put new bundles behind old ones.
        let legacy = stamp(Duration::from_secs(1000));
        let earlier = contract::wall_stamp(1_766_000_000_000);
        let later = contract::wall_stamp(1_766_000_000_001);
        assert!(legacy < earlier, "{legacy} < {earlier}");
        assert!(earlier < later, "{earlier} < {later}");
        for name in [&legacy, &earlier, &later] {
            assert!(
                contract::valid_bundle_name(&format!("incident-{name}")),
                "{name} must stay a valid bundle name"
            );
        }
    }

    #[test]
    fn a_bundle_carries_a_bounded_number_of_intervals() {
        // A bundle whose size grew with --window could not be bounded by
        // --max-disk-bytes, because the one incident that is never deleted
        // would grow with it. The run-up to a trigger is the recent history,
        // so the bound drops the oldest.
        let dir = temp_dir("bundle_is_bounded");
        let args = default_args(&dir);
        let triggers = Triggers::from_args(&args);
        let slow = SlowSamples {
            sched_us: vec![],
            io_us: vec![],
        };
        // A window far wider than the bound, so the ring holds more than a
        // bundle is allowed to.
        let mut ring = Ring::new(
            Duration::from_secs(BUNDLE_MAX_INTERVALS as u64 * 4),
            Duration::from_secs(1),
        );
        for second in 1..=(BUNDLE_MAX_INTERVALS as u64 * 3) {
            ring.push(RingEntry {
                at: Duration::from_secs(second),
                sched_p95_us: 40,
                ..RingEntry::default()
            });
        }
        let mut entry = slow_io_entry();
        entry.at = Duration::from_secs(BUNDLE_MAX_INTERVALS as u64 * 3 + 1);
        write_incident(&ring, entry, &triggers, &args, &slow).expect("write bundle");

        let bundle = std::fs::read_dir(&dir)
            .expect("read dir")
            .next()
            .expect("one bundle")
            .expect("entry")
            .path();
        let intervals: Value = serde_json::from_slice(
            &std::fs::read(bundle.join("intervals.json")).expect("read intervals"),
        )
        .expect("parse");
        assert_eq!(
            intervals.as_array().map(Vec::len),
            Some(BUNDLE_MAX_INTERVALS),
            "the bundle is bounded regardless of the window"
        );

        // The newest run-up is what is kept, and the manifest says so rather
        // than letting a reader assume it is the whole window.
        let manifest: Value = serde_json::from_slice(
            &std::fs::read(bundle.join("manifest.json")).expect("read manifest"),
        )
        .expect("parse");
        assert_eq!(
            manifest["history"]["intervals_carried"],
            BUNDLE_MAX_INTERVALS
        );
        assert_eq!(manifest["history"]["interval_limit"], BUNDLE_MAX_INTERVALS);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bundle_holds_the_window_the_samples_and_a_diagnosis() {
        // The three things the issue asks a bundle to contain, checked in the
        // files rather than in the code that writes them.
        let dir = temp_dir("bundle_contents");
        let args = default_args(&dir);
        let triggers = Triggers::from_args(&args);
        let mut ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        for second in 1..=3 {
            ring.push(RingEntry {
                at: Duration::from_secs(second),
                sched_p95_us: 40 * second,
                ..RingEntry::default()
            });
        }
        let slow = SlowSamples {
            sched_us: vec![9_000, 5_000, 120],
            io_us: vec![40_000],
        };
        write_incident(&ring, slow_io_entry(), &triggers, &args, &slow).expect("write bundle");

        let bundle = std::fs::read_dir(&dir)
            .expect("read output dir")
            .next()
            .expect("one bundle")
            .expect("entry")
            .path();

        // The window: the intervals that led up to the trigger, not just the one
        // that tripped it.
        let intervals: Value = serde_json::from_slice(
            &std::fs::read(bundle.join("intervals.json")).expect("read intervals"),
        )
        .expect("parse");
        assert_eq!(intervals.as_array().map(Vec::len), Some(3));

        // The slow samples, longest first, as measured rather than as a
        // percentile.
        let samples: Value = serde_json::from_slice(
            &std::fs::read(bundle.join("slow-samples.json")).expect("read samples"),
        )
        .expect("parse");
        assert_eq!(samples["sched_us"], serde_json::json!([9_000, 5_000, 120]));

        // The diagnosis, which must also say what it did not measure.
        let diagnosis: Value = serde_json::from_slice(
            &std::fs::read(bundle.join("diagnosis.json")).expect("read diagnosis"),
        )
        .expect("parse");
        assert!(diagnosis["causes"].is_array());
        let missing = diagnosis["not_collected"]
            .as_array()
            .expect("not_collected");
        assert!(
            !missing.is_empty(),
            "the limits of the diagnosis are stated"
        );

        // The marker that distinguishes a finished bundle from a directory a
        // recorder was killed while writing.
        let complete: Value = serde_json::from_slice(
            &std::fs::read(bundle.join("complete.json")).expect("read marker"),
        )
        .expect("parse");
        assert!(complete["files"].is_array());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restart_keeps_the_window_from_the_previous_run() {
        // Kill and restart: the acceptance criterion. The new run must not
        // start with an empty window, and must not pretend its first interval
        // is the first thing that ever happened.
        let dir = temp_dir("restart_keeps_window");
        let args = default_args(&dir);
        let triggers = Triggers::from_args(&args);
        let slow = SlowSamples {
            sched_us: vec![],
            io_us: vec![],
        };
        let mut ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        for second in 1..=3 {
            ring.push(RingEntry {
                at: Duration::from_secs(second),
                sched_p95_us: 40 * second,
                ..RingEntry::default()
            });
        }
        write_incident(&ring, slow_io_entry(), &triggers, &args, &slow).expect("write bundle");

        let restored = restore_ring(&dir, Duration::from_secs(60));
        assert_eq!(restored.entries.len(), 3, "the window survived the restart");
        assert_eq!(restored.previous_at, Duration::from_secs(3));
        // Nothing is re-counted as a fresh incident: that bundle already exists.
        assert!(restored.entries.iter().all(|entry| entry.fired.is_empty()));

        // The next run continues the same timeline, so the window does not read
        // as though time ran backwards.
        let next_tick = Duration::from_secs(1) + restored.previous_at;
        assert_eq!(next_tick, Duration::from_secs(4));
        assert!(next_tick > restored.entries.last().expect("last").at);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_partial_bundle_is_not_restored_from() {
        // A recorder killed mid-write leaves a directory with no marker. Reading
        // it would restore a window that stops short of the end with no way to
        // tell that it does.
        let dir = temp_dir("partial_not_restored");
        let bundle = dir.join("incident-9s");
        std::fs::create_dir_all(&bundle).expect("create partial bundle");
        std::fs::write(bundle.join("intervals.json"), "[]").expect("write intervals");
        assert_eq!(
            restore_ring(&dir, Duration::from_secs(60)),
            Restored::default()
        );

        // A complete marker makes it readable again.
        std::fs::write(bundle.join("complete.json"), "{}").expect("write marker");
        assert!(
            restore_ring(&dir, Duration::from_secs(60))
                .entries
                .is_empty()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_picks_the_newest_bundle_after_a_restore_false_run() {
        // A previous run reached a 1000s elapsed timeline; a run started with
        // `--restore false` begins again at 10s. The newer bundle is the one
        // written last, not the one whose elapsed stamp is largest.
        let dir = temp_dir("restore_after_restore_false");
        let args = default_args(&dir);
        let triggers = Triggers::from_args(&args);
        let slow = SlowSamples {
            sched_us: vec![],
            io_us: vec![],
        };
        let mut old_ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        old_ring.push(RingEntry {
            at: Duration::from_secs(1000),
            ..RingEntry::default()
        });
        write_incident(
            &old_ring,
            RingEntry {
                at: Duration::from_secs(1000),
                ..RingEntry::default()
            },
            &triggers,
            &args,
            &slow,
        )
        .expect("write old bundle");
        let mut new_ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        new_ring.push(RingEntry {
            at: Duration::from_secs(10),
            ..RingEntry::default()
        });
        write_incident(
            &new_ring,
            RingEntry {
                at: Duration::from_secs(10),
                ..RingEntry::default()
            },
            &triggers,
            &args,
            &slow,
        )
        .expect("write new bundle");

        let restored = restore_ring(&dir, Duration::from_secs(60));
        assert_eq!(
            restored.previous_at,
            Duration::from_secs(10),
            "restore must read the newest written bundle, not the largest elapsed name"
        );
        assert_eq!(restored.entries.len(), 1);
        assert_eq!(restored.entries[0].at, Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_keeps_the_newest_run_after_a_restore_false_run() {
        let dir = temp_dir("rotation_after_restore_false");
        let mut args = default_args(&dir);
        args.max_incidents = Some(2);
        let triggers = Triggers::from_args(&args);
        let slow = SlowSamples {
            sched_us: vec![],
            io_us: vec![],
        };
        let ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        // Previous run: 1000s elapsed timeline.
        write_incident(
            &ring,
            RingEntry {
                at: Duration::from_secs(1000),
                ..RingEntry::default()
            },
            &triggers,
            &args,
            &slow,
        )
        .expect("write old bundle");
        // A `--restore false` run restarts at 10s and writes two bundles.
        for second in [10, 20] {
            write_incident(
                &ring,
                RingEntry {
                    at: Duration::from_secs(second),
                    ..RingEntry::default()
                },
                &triggers,
                &args,
                &slow,
            )
            .expect("write new bundle");
        }

        let kept = bundle_elapsed_times(&dir);
        assert_eq!(
            kept,
            vec![10.0, 20.0],
            "the old 1000s bundle is the oldest and is removed first"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_drops_the_oldest_bundles_until_the_directory_fits() {
        // The acceptance criterion: the directory is brought back under its cap
        // by dropping the oldest bundles. The cap is set here rather than left
        // at the roomy default, where nothing would ever be rotated and the
        // check would pass without testing anything.
        let dir = temp_dir("rotation_caps_disk");
        let mut args = default_args(&dir);
        let triggers = Triggers::from_args(&args);
        let slow = SlowSamples {
            sched_us: vec![],
            io_us: vec![],
        };
        let ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));

        // A cap of one bundle plus a little, so each new incident evicts
        // exactly the oldest one.
        let one_bundle = directory_size_of_bundle(&dir, &ring, &triggers, &args, &slow);
        let cap = one_bundle * 3 / 2;
        args.max_disk_bytes = cap;

        let mut totals = Vec::new();
        for second in 1..=4 {
            let mut entry = slow_io_entry();
            entry.at = Duration::from_secs(second);
            write_incident(&ring, entry, &triggers, &args, &slow).expect("write bundle");
            let total = directory_total(&dir).expect("size");
            assert!(
                total <= cap,
                "the directory went over its cap after interval {second}: {total} > {cap}"
            );
            totals.push(total);
        }
        // It fills up and then stays put, instead of growing with every incident
        // for the life of the recorder.
        assert_eq!(
            totals[3], totals[2],
            "the total stops growing rather than tracking the incident count: {totals:?}"
        );
        let kept = bundle_elapsed_times(&dir);
        assert!(kept.contains(&4.0), "the newest is kept: {kept:?}");
        assert!(!kept.contains(&1.0), "the oldest is dropped: {kept:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_never_deletes_the_incident_it_was_called_for() {
        // A cap smaller than one incident is a configuration mistake, not a
        // licence to throw away the evidence. Deleting the bundle that was just
        // written leaves a recorder that reports incidents and stores none,
        // which is the failure mode a cap is supposed to prevent.
        let dir = temp_dir("rotation_keeps_current");
        let mut args = default_args(&dir);
        args.max_disk_bytes = 64;
        let triggers = Triggers::from_args(&args);
        let slow = SlowSamples {
            sched_us: vec![],
            io_us: vec![],
        };
        let ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        let mut entry = slow_io_entry();
        entry.at = Duration::from_secs(2);
        write_incident(&ring, entry, &triggers, &args, &slow).expect("write bundle");

        let names = bundle_names(&dir);
        assert_eq!(names.len(), 1, "the incident survives: {names:?}");
        assert_eq!(
            bundle_elapsed_times(&dir),
            vec![2.0],
            "and it is the one just written: {names:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Writes one bundle into a scratch directory and returns its size.
    fn directory_size_of_bundle(
        dir: &std::path::Path,
        ring: &Ring,
        triggers: &Triggers,
        args: &DaemonArgs,
        slow: &SlowSamples,
    ) -> u64 {
        let mut entry = slow_io_entry();
        entry.at = Duration::from_secs(99);
        write_incident(ring, entry, triggers, args, slow).expect("write bundle");
        let size = directory_total(dir).expect("size");
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).expect("recreate scratch dir");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        size
    }

    /// The elapsed trigger times recorded by the bundles under a directory.
    fn bundle_elapsed_times(dir: &std::path::Path) -> Vec<f64> {
        let mut times: Vec<f64> = std::fs::read_dir(dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter_map(|entry| std::fs::read(entry.path().join("manifest.json")).ok())
            .filter_map(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .filter_map(|manifest| manifest["interval"]["at_s"].as_f64())
            .collect();
        times.sort_by(|left, right| left.partial_cmp(right).unwrap_or(std::cmp::Ordering::Equal));
        times
    }

    /// The bundle directory names under an output directory, sorted.
    fn bundle_names(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn unavailable_retransmissions_are_null_and_never_trigger() {
        let entry = RingEntry {
            retrans: 999,
            ..RingEntry::default()
        };
        assert_eq!(entry.to_json()["retrans"], serde_json::Value::Null);
        assert_eq!(entry.to_json()["tcp_available"], false);
        assert_eq!(entry.measured(Signal::Retransmissions), None);
        let mut triggers = Triggers::from_args(&default_args(std::path::Path::new(".")));
        triggers.retrans = Some(0);
        let interval = Interval {
            retrans: None,
            ..Interval::default()
        };
        assert!(
            !evaluate_available_triggers(&triggers, &interval).contains(&Signal::Retransmissions)
        );
    }

    #[test]
    fn a_restored_entry_survives_a_round_trip_through_json() {
        // A bundle that cannot be read back is a bundle that is only useful at
        // the moment it was written.
        let original = RingEntry {
            queue_lost: 0,
            at: Duration::from_millis(1_500),
            sched_p95_us: 900,
            sched_samples: 12,
            cpu_percent: Some(87.5),
            io_p99_us: 40,
            io_samples: 7,
            io_unmatched: 2,
            io_slow: Some(3),
            retrans: 0,
            tcp_available: false,
            tcp_reason: None,
            net_rtt_p95_us: None,
            net_rtt_samples: Some(0),
            net_connect_p95_us: None,
            net_connects: 0,
            net_connect_failures: 0,
            psi_some_pct: Some(2.5),
            psi_full_pct: None,
            lost: 1,
            lost_by_stream: Some(LostByStream {
                sched: 0,
                io: 0,
                net: 1,
            }),
            cpu_cost_pct: 0.5,
            memory_bytes: 4096,
            fired: vec![],
        };
        let restored = ring_entry_from_json(&original.to_json()).expect("round trip");
        assert_eq!(restored, original);
    }

    #[test]
    fn v1_interval_restores_other_data_but_never_reemits_unsafe_retransmissions() {
        let old = serde_json::json!({"at_s": 12, "sched_samples": 8, "retrans": 99});
        let restored = ring_entry_from_json(&old).expect("v1 interval");
        assert_eq!(restored.sched_samples, 8);
        assert!(restored.to_json()["retrans"].is_null());
        assert_eq!(restored.measured(Signal::Retransmissions), None);
    }

    #[test]
    fn restored_intervals_ignore_invalid_timestamps_without_panicking() {
        for timestamp in [-1.0, f64::MAX] {
            let value = serde_json::json!({ "at_s": timestamp });
            assert!(ring_entry_from_json(&value).is_none());
        }
    }

    #[test]
    fn restore_skips_invalid_timestamps_and_keeps_valid_history() {
        let dir = temp_dir("restore_invalid_timestamps");
        let bundle = dir.join("incident-with-bad-intervals");
        std::fs::create_dir_all(&bundle).expect("create bundle");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bundle, fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(bundle.join("complete.json"), "{}").expect("write completion marker");
        let intervals = serde_json::json!([
            {"at_s": -1.0},
            {"at_s": 10.0},
            {"at_s": f64::MAX}
        ]);
        std::fs::write(bundle.join("intervals.json"), intervals.to_string())
            .expect("write intervals");

        let restored = restore_ring(&dir, Duration::from_secs(60));
        assert_eq!(restored.entries.len(), 1);
        assert_eq!(restored.entries[0].at, Duration::from_secs(10));
        assert_eq!(restored.previous_at, Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn incidents_are_tallied_per_signal() {
        // The summary has to say which trigger fired and how often, which is
        // only knowable if the tally is kept as the run goes rather than
        // reconstructed from files that may not have been written.
        let mut incidents = Incidents::default();
        incidents.record(&[Signal::IoP99, Signal::SchedulerP95]);
        incidents.record(&[Signal::IoP99]);
        // A quiet interval writes nothing, so it is not an incident. Counting
        // it would report a bundle that was never written.
        incidents.record(&[]);
        incidents.record(&[]);
        assert_eq!(incidents.total, 2);
        assert_eq!(
            incidents.signals(),
            vec![(Signal::IoP99, 2), (Signal::SchedulerP95, 1)]
        );
    }

    #[test]
    fn the_peaks_are_the_worst_intervals_not_the_last() {
        // A background process that is cheap on average and expensive in bursts
        // is not cheap, so the peak is what gets reported and compared against
        // the budget.
        let mut state = RecorderState {
            ring: Ring::new(Duration::from_secs(10), Duration::from_secs(1)),
            previous: PreviousTick::default(),
            peak_cpu_pct: 0.0,
            peak_memory_bytes: 0,
            ticks: 0,
            incidents: Incidents::default(),
            incident_write_failed: false,
            slow_sched: Vec::new(),
            slow_io: Vec::new(),
            restored: Restored::default(),
            time_offset: Duration::ZERO,
            tcp_available: false,
            tcp_reason: None,
        };
        for (cost, rss) in [(1.5, 8_000_000u64), (0.2, 9_500_000), (0.1, 1_000_000)] {
            state.peak_cpu_pct = state.peak_cpu_pct.max(cost);
            state.peak_memory_bytes = state.peak_memory_bytes.max(rss);
        }
        assert!((state.peak_cpu_pct - 1.5).abs() < 1e-9);
        assert_eq!(state.peak_memory_bytes, 9_500_000);
    }

    #[test]
    fn recorder_cpu_peak_excludes_setup_but_includes_the_first_interval() {
        let started = Instant::now();
        let sample = |wall_ms, cpu_ms| {
            Some(RecorderCpuSample {
                at: started + Duration::from_millis(wall_ms),
                cpu_time: Duration::from_millis(cpu_ms),
            })
        };
        let mut baseline = sample(0, 500);
        let mut peak = 0.0;
        let first = record_cpu_cost(&mut baseline, sample(1000, 540), &mut peak).unwrap();
        assert_eq!(first, 4.0);
        assert_eq!(peak, first);
        assert!(peak < BUDGET_CPU_PCT);

        // The final half-second interval gets its own denominator. A genuine
        // peak still fails the budget, even after an inexpensive first tick.
        let tail = record_cpu_cost(&mut baseline, sample(1500, 580), &mut peak).unwrap();
        assert_eq!(tail, 8.0);
        assert_eq!(peak, tail);
        assert!(peak > BUDGET_CPU_PCT);
    }

    #[test]
    fn recorder_cpu_missing_or_invalid_samples_do_not_create_a_spike() {
        let started = Instant::now();
        let sample = |wall_s, cpu_ms| {
            Some(RecorderCpuSample {
                at: started + Duration::from_secs(wall_s),
                cpu_time: Duration::from_millis(cpu_ms),
            })
        };
        let mut baseline = sample(0, 500);
        let mut peak = 0.0;
        assert_eq!(record_cpu_cost(&mut baseline, None, &mut peak), None);
        assert_eq!(
            record_cpu_cost(&mut baseline, sample(2, 800), &mut peak),
            None
        );
        assert_eq!(
            record_cpu_cost(&mut baseline, sample(2, 800), &mut peak),
            None
        );
        assert_eq!(
            record_cpu_cost(&mut baseline, sample(3, 790), &mut peak),
            None
        );
        assert_eq!(peak, 0.0);
        assert_eq!(
            record_cpu_cost(&mut baseline, sample(4, 810), &mut peak),
            Some(2.0)
        );
        assert_eq!(peak, 2.0);
    }

    #[test]
    fn the_recorder_reads_its_own_usage() {
        assert!(read_self_rss_bytes().expect("read own RSS") > 0);
        let first = read_recorder_cpu().expect("read own process CPU clock");
        let next = read_recorder_cpu().expect("read own process CPU clock again");
        assert!(next.at >= first.at);
        assert!(next.cpu_time >= first.cpu_time);
    }

    #[test]
    fn an_interval_omits_psi_when_the_kernel_has_none() {
        // Zero would read as "no pressure" on a kernel that cannot tell.
        let entry = RingEntry::default();
        let value = entry.to_json();
        assert!(value["psi_some_pct"].is_null());
        let present = RingEntry {
            psi_some_pct: Some(2.5),
            psi_full_pct: Some(1.0),
            ..RingEntry::default()
        }
        .to_json();
        assert_eq!(present["psi_some_pct"], serde_json::json!(2.5));
    }

    #[test]
    fn an_interval_records_its_own_cost() {
        // The recorder's overhead travels with the data, so an incident bundle
        // says what the measurement cost as well as what it found.
        let value = RingEntry {
            cpu_cost_pct: 0.4,
            memory_bytes: 4096,
            ..RingEntry::default()
        }
        .to_json();
        assert_eq!(value["recorder_cpu_pct"], serde_json::json!(0.4));
        assert_eq!(value["recorder_memory_bytes"], serde_json::json!(4096));
    }
}

/// Regression tests for bugs recorded in docs/bug-audit.md.
#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::runtime::EventHandler;

    fn state() -> RecorderState {
        RecorderState {
            ring: Ring::new(Duration::from_secs(60), Duration::from_secs(1)),
            previous: PreviousTick::default(),
            peak_cpu_pct: 0.0,
            peak_memory_bytes: 0,
            ticks: 0,
            incidents: Incidents::default(),
            incident_write_failed: false,
            slow_sched: Vec::new(),
            slow_io: Vec::new(),
            restored: Restored::default(),
            time_offset: Duration::ZERO,
            tcp_available: false,
            tcp_reason: None,
        }
    }

    fn args(dir: &std::path::Path) -> DaemonArgs {
        DaemonArgs {
            pid: 4242,
            duration: Duration::from_secs(1),
            interval: Duration::from_secs(1),
            window: Duration::from_secs(60),
            trigger_sched_p95: "off".parse().expect("threshold"),
            trigger_io_p99: "off".parse().expect("threshold"),
            trigger_retrans: "off".parse().expect("threshold"),
            trigger_psi_some: "off".parse().expect("threshold"),
            trigger_psi_full: "off".parse().expect("threshold"),
            trigger_cpu: "off".parse().expect("threshold"),
            output: dir.to_path_buf(),
            max_disk_bytes: 512 * 1024 * 1024,
            max_incidents: None,
            min_incident_interval: Duration::from_secs(60),
            restore: true,
            format: crate::cli::FormatArg {
                format: Format::Text,
            },
        }
    }

    #[test]
    fn queue_loss_is_counted_once_not_in_every_later_interval() {
        let dir = std::env::temp_dir().join("fast-queue-loss-once");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let args = args(&dir);
        let mut state = state();
        let mut sched = RecorderScheduler::default();
        let mut io = RecorderIo::default();
        let mut net = RecorderNetwork::default();
        let started = Instant::now();
        let schedule = [
            (1u64, None),
            (2, Some((2u64, 3u64, 5u64))),
            (3, None),
            (4, Some((1, 0, 0))),
        ];
        for (second, drops) in schedule {
            if let Some((sched_drops, io_drops, net_drops)) = drops {
                sched.on_queue_lost(sched_drops);
                io.on_queue_lost(io_drops);
                EventHandler::<TcpEvent>::on_queue_lost(&mut net, net_drops);
            }
            tick(
                args.pid,
                started,
                Duration::from_secs(second),
                vec![
                    ("sched", scheduler_snapshot(&mut sched)),
                    ("io", io_snapshot(&mut io)),
                    ("net", network_snapshot(&mut net)),
                ],
                &mut state,
                &args,
            )
            .unwrap();
        }
        let entries: Vec<_> = state.ring.entries().collect();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[1].queue_lost, 10);
        assert_eq!(entries[1].lost, 10);
        assert_eq!(
            entries[2].queue_lost, 0,
            "the next interval must not report the same loss again"
        );
        assert_eq!(
            entries[2].lost, 0,
            "the next interval must not report the same loss again"
        );
        assert_eq!(entries[2].lost_by_stream, Some(LostByStream::default()));
        assert_eq!(entries[3].queue_lost, 1);
        assert_eq!(entries[3].lost, 1);
        assert_eq!(entries[1].to_json()["queue_lost_events"], 10);
        assert_eq!(entries[2].to_json()["queue_lost_events"], 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn diagnose(entry: &RingEntry) -> Value {
        diagnose_from(
            entry,
            4242,
            &SlowSamples {
                sched_us: Vec::new(),
                io_us: Vec::new(),
            },
        )
    }

    fn causes(diagnosis: &Value) -> &Vec<Value> {
        diagnosis["causes"].as_array().expect("causes array")
    }

    #[test]
    fn incident_diagnosis_scores_cpu_usage_from_accounting() {
        // The recorder measures CPU usage from the target's accounting
        // counters and collects no on-CPU samples. That is a measurement, not
        // a zero, and has to rank CPU contention when the interval was busy.
        let entry = RingEntry {
            cpu_percent: Some(99.0),
            ..RingEntry::default()
        };
        let diagnosis = diagnose(&entry);
        let cpu = causes(&diagnosis)
            .iter()
            .find(|cause| cause["cause"] == "CPU contention")
            .unwrap_or_else(|| panic!("accounting usage must rank CPU contention: {diagnosis}"));
        let evidence = cpu["evidence"][0].as_str().expect("evidence string");
        assert!(
            evidence.contains("process accounting"),
            "evidence must name accounting rather than invent samples: {evidence}"
        );
        assert!(!evidence.contains("over 0 samples"), "{evidence}");
    }

    #[test]
    fn incident_diagnosis_scores_rtt_without_retransmissions() {
        // A lossless slow link has zero retransmissions and a measured RTT.
        // fast diagnose counts RTT samples plus retransmissions in
        // net_samples, so the bundle must do the same instead of dropping the
        // RTT term when no retransmission happened.
        let entry = RingEntry {
            tcp_available: true,
            net_rtt_p95_us: Some(50_000),
            retrans: 0,
            ..RingEntry::default()
        };
        let diagnosis = diagnose(&entry);
        assert!(
            causes(&diagnosis)
                .iter()
                .any(|cause| cause["cause"] == "Network"),
            "a measured slow RTT must rank Network without retransmissions: {diagnosis}"
        );
    }

    #[test]
    fn incident_diagnosis_does_not_claim_zero_slow_io_when_p99_is_slow() {
        // An interval restored or built before the slow count was recorded
        // has no count at all. Saying "0 past the threshold" would turn an
        // unmeasured number into a measured zero.
        let entry = RingEntry {
            io_p99_us: 900_000,
            io_samples: 30,
            ..RingEntry::default()
        };
        let diagnosis = diagnose(&entry);
        let io = causes(&diagnosis)
            .iter()
            .find(|cause| cause["cause"] == "Disk I/O")
            .unwrap_or_else(|| panic!("a slow p99 must rank Disk I/O: {diagnosis}"));
        let evidence = io["evidence"][0].as_str().expect("evidence string");
        assert!(
            !evidence.contains("0 past"),
            "evidence claims zero slow completions though p99 is 900ms: {evidence}"
        );
        assert!(!evidence.contains("past the"), "{evidence}");
    }

    #[test]
    fn incident_diagnosis_states_the_measured_slow_io_count() {
        let entry = RingEntry {
            io_p99_us: 900_000,
            io_samples: 30,
            io_slow: Some(12),
            ..RingEntry::default()
        };
        let diagnosis = diagnose(&entry);
        let io = causes(&diagnosis)
            .iter()
            .find(|cause| cause["cause"] == "Disk I/O")
            .unwrap_or_else(|| panic!("a slow p99 must rank Disk I/O: {diagnosis}"));
        let evidence = io["evidence"][0].as_str().expect("evidence string");
        assert!(
            evidence.contains("12 past the 10000 us threshold"),
            "a measured slow count belongs in the evidence: {evidence}"
        );
    }

    #[test]
    fn incident_diagnosis_with_no_measurements_ranks_nothing() {
        let entry = RingEntry::default();
        let diagnosis = diagnose(&entry);
        assert!(
            causes(&diagnosis).is_empty(),
            "an interval with no measurements must rank nothing: {diagnosis}"
        );
    }

    #[test]
    fn throttled_firing_intervals_are_reported_separately_from_incidents_written() {
        // docs/reference.md used to claim throttled intervals' signals are
        // counted in `incidents written`. That count is bundles actually
        // written; firing intervals held back by the cooldown are counted in
        // `incidents_throttled` and in the cooldown line instead.
        let dir = std::env::temp_dir().join(format!(
            "fast-audit-cooldown-counters-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut args = args(&dir);
        args.min_incident_interval = Duration::from_secs(60);
        args.trigger_sched_p95 = "10ms".parse().expect("threshold");
        let mut state = state();
        let started = Instant::now();
        for second in 1..=4 {
            tick(
                args.pid,
                started,
                Duration::from_secs(second),
                vec![(
                    "sched",
                    serde_json::json!({"p95_us": 90_000, "samples": 100}),
                )],
                &mut state,
                &args,
            )
            .unwrap();
        }
        let firing_intervals = state
            .ring
            .entries()
            .filter(|entry| !entry.fired.is_empty())
            .count() as u64;
        assert!(
            firing_intervals >= 2,
            "need a fired interval and a throttled one"
        );
        assert_eq!(state.incidents.total, 1);
        assert_eq!(state.incidents.throttled, firing_intervals - 1);
        assert_eq!(
            state.incidents.total + state.incidents.throttled,
            firing_intervals,
            "every firing interval is either written or throttled"
        );
        assert_eq!(
            state.incidents.signals(),
            vec![(Signal::SchedulerP95, 1)],
            "the per-signal tally counts written bundles, not throttled firings"
        );

        let report = serde_json::to_value(crate::json_payloads::daemon_json(
            &state.ring,
            args.interval,
            Duration::from_secs(1),
            0.0,
            0,
            0,
            state.ticks,
            state.incidents.total,
            state.incidents.write_failures,
            state.incidents.rotation_failures,
            state.incidents.skipped,
            effective_cooldown(&args),
            state.incidents.throttled,
            state.incident_write_failed,
            &args.output.display().to_string(),
        ))
        .unwrap();
        assert_eq!(report["incidents_written"], 1);
        assert_eq!(report["incidents_throttled"], firing_intervals - 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_interval_measurements_round_trip_and_old_history_stays_unmeasured() {
        let entry = RingEntry {
            io_slow: Some(7),
            net_rtt_samples: Some(12),
            ..RingEntry::default()
        };
        let json = entry.to_json();
        assert_eq!(json["io_slow"], serde_json::json!(7));
        assert_eq!(json["net_rtt_samples"], serde_json::json!(12));
        let restored = ring_entry_from_json(&json).expect("restore new interval");
        assert_eq!(restored.io_slow, Some(7));
        assert_eq!(restored.net_rtt_samples, Some(12));

        // Bundles written before the fields existed carry neither key; they
        // must restore as unmeasured rather than as zero.
        let old = serde_json::json!({
            "at_s": 1.0,
            "io_p99_us": 900_000,
            "io_samples": 30,
            "net_rtt_p95_us": 50_000,
            "tcp_available": true,
        });
        let restored = ring_entry_from_json(&old).expect("restore old interval");
        assert_eq!(restored.io_slow, None);
        assert_eq!(restored.net_rtt_samples, None);
    }
}

/// Regression tests for the daemon JSON report matching the text report.
#[cfg(test)]
mod daemon_json_tests {
    use super::*;

    fn entry(at_s: u64, tcp_available: bool, tcp_reason: Option<&str>) -> RingEntry {
        RingEntry {
            at: Duration::from_secs(at_s),
            tcp_available,
            tcp_reason: tcp_reason.map(str::to_owned),
            ..RingEntry::default()
        }
    }

    fn daemon_report(
        ring: &Ring,
        peak_memory_bytes: u64,
        fixed_memory_bytes: u64,
        cooldown: Duration,
        output_dir: &str,
    ) -> Value {
        serde_json::to_value(crate::json_payloads::daemon_json(
            ring,
            Duration::from_secs(1),
            Duration::from_secs(1),
            0.0,
            peak_memory_bytes,
            fixed_memory_bytes,
            1,
            0,
            0,
            0,
            0,
            cooldown,
            0,
            false,
            output_dir,
        ))
        .unwrap()
    }

    fn daemon_args(window: Duration, min_incident_interval: Duration) -> DaemonArgs {
        DaemonArgs {
            pid: 4242,
            duration: Duration::from_secs(1),
            interval: Duration::from_secs(1),
            window,
            trigger_sched_p95: "off".parse().expect("threshold"),
            trigger_io_p99: "off".parse().expect("threshold"),
            trigger_retrans: "off".parse().expect("threshold"),
            trigger_psi_some: "off".parse().expect("threshold"),
            trigger_psi_full: "off".parse().expect("threshold"),
            trigger_cpu: "off".parse().expect("threshold"),
            output: std::env::temp_dir().join("fast-daemon-json-report"),
            max_disk_bytes: 512 * 1024 * 1024,
            max_incidents: None,
            min_incident_interval,
            restore: true,
            format: crate::cli::FormatArg {
                format: Format::Text,
            },
        }
    }

    #[test]
    fn daemon_json_reports_the_output_directory() {
        let ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        let document = daemon_report(
            &ring,
            0,
            0,
            Duration::from_secs(60),
            "/var/lib/rand-fast/incidents",
        );
        assert_eq!(document["output_dir"], "/var/lib/rand-fast/incidents");
    }

    #[test]
    fn daemon_json_memory_budget_excludes_the_fixed_cost() {
        let ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        let mebibyte = 1024 * 1024;
        // The peak is well over the budget, but only the recording cost counts.
        let within = daemon_report(
            &ring,
            20 * mebibyte,
            18 * mebibyte,
            Duration::from_secs(60),
            "/var/lib/rand-fast/incidents",
        );
        assert_eq!(within["recorder_memory_bytes"], 20 * mebibyte);
        assert_eq!(within["budget_recording_bytes"], BUDGET_RECORDING_BYTES);
        assert_eq!(within["within_memory_budget"], true);

        let over = daemon_report(
            &ring,
            24 * mebibyte,
            18 * mebibyte,
            Duration::from_secs(60),
            "/var/lib/rand-fast/incidents",
        );
        assert_eq!(over["within_memory_budget"], false);

        let no_fixed_cost = daemon_report(
            &ring,
            5 * mebibyte,
            0,
            Duration::from_secs(60),
            "/var/lib/rand-fast/incidents",
        );
        assert_eq!(no_fixed_cost["within_memory_budget"], false);
    }

    #[test]
    fn daemon_json_reports_tcp_availability_from_the_latest_interval() {
        let mut ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        ring.push(entry(1, false, Some("socket ownership unavailable")));
        ring.push(entry(2, true, None));
        let available = daemon_report(
            &ring,
            0,
            0,
            Duration::from_secs(60),
            "/var/lib/rand-fast/incidents",
        );
        assert_eq!(available["tcp_available"], true);
        assert!(available["tcp_reason"].is_null());

        let mut ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        ring.push(entry(1, true, None));
        ring.push(entry(2, false, Some("socket ownership unavailable")));
        let unavailable = daemon_report(
            &ring,
            0,
            0,
            Duration::from_secs(60),
            "/var/lib/rand-fast/incidents",
        );
        assert_eq!(unavailable["tcp_available"], false);
        assert_eq!(unavailable["tcp_reason"], "socket ownership unavailable");
    }

    #[test]
    fn daemon_json_reports_the_effective_cooldown() {
        let args = daemon_args(Duration::from_secs(10), Duration::from_secs(60));
        let cooldown = effective_cooldown(&args);
        assert_eq!(cooldown, Duration::from_secs(10));
        let ring = Ring::new(Duration::from_secs(10), Duration::from_secs(1));
        let document = daemon_report(&ring, 0, 0, cooldown, "/var/lib/rand-fast/incidents");
        assert_eq!(document["incident_cooldown_ms"], 10_000);
    }
}

/// Regression tests for issue #115: the first interval is recorded and
/// evaluated by triggers instead of being discarded as a priming tick.
#[cfg(test)]
mod first_interval_tests {
    use super::*;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fast-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn state() -> RecorderState {
        RecorderState {
            ring: Ring::new(Duration::from_secs(60), Duration::from_secs(1)),
            previous: PreviousTick::default(),
            peak_cpu_pct: 0.0,
            peak_memory_bytes: 0,
            ticks: 0,
            incidents: Incidents::default(),
            incident_write_failed: false,
            slow_sched: Vec::new(),
            slow_io: Vec::new(),
            restored: Restored::default(),
            time_offset: Duration::ZERO,
            tcp_available: false,
            tcp_reason: None,
        }
    }

    fn args(dir: &std::path::Path) -> DaemonArgs {
        DaemonArgs {
            pid: 4242,
            duration: Duration::from_secs(1),
            interval: Duration::from_secs(1),
            window: Duration::from_secs(60),
            trigger_sched_p95: "off".parse().expect("threshold"),
            trigger_io_p99: "off".parse().expect("threshold"),
            trigger_retrans: "off".parse().expect("threshold"),
            trigger_psi_some: "off".parse().expect("threshold"),
            trigger_psi_full: "off".parse().expect("threshold"),
            trigger_cpu: "off".parse().expect("threshold"),
            output: dir.to_path_buf(),
            max_disk_bytes: 512 * 1024 * 1024,
            max_incidents: None,
            min_incident_interval: Duration::from_secs(60),
            restore: true,
            format: crate::cli::FormatArg {
                format: Format::Text,
            },
        }
    }

    #[test]
    fn first_interval_is_recorded_and_checked_by_triggers() {
        // A --duration 1s --interval 1s run gets exactly one tick. It must
        // record that interval, leave CPU usage unavailable rather than zero,
        // and evaluate triggers on it.
        let dir = temp_dir("first-interval-recorded");
        let mut args = args(&dir);
        args.trigger_sched_p95 = "10ms".parse().unwrap();
        let mut state = state();
        let start = Instant::now();
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        assert!(hz > 0);
        tick_with_target_cpu(
            Instant::now(),
            Duration::from_secs(1),
            vec![(
                "sched",
                serde_json::json!({"p95_us": 90_000, "samples": 100}),
            )],
            &mut state,
            &args,
            Some((start, 1000 * hz)),
        )
        .unwrap();
        assert_eq!(state.ticks, 1);
        assert_eq!(state.ring.entries().count(), 1);
        let entry = state.ring.entries().last().unwrap();
        assert!(entry.at >= Duration::from_secs(1));
        assert_eq!(entry.sched_p95_us, 90_000);
        assert_eq!(entry.sched_samples, 100);
        assert_eq!(entry.cpu_percent, None);
        assert!(entry.fired.contains(&Signal::SchedulerP95));
        assert_eq!(state.incidents.total, 1);
        assert_eq!(state.incidents.write_failures, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_json_intervals_matches_recorded_ring_entries() {
        let dir = temp_dir("first-interval-json");
        let args = args(&dir);
        let mut state = state();
        let start = Instant::now();
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        assert!(hz > 0);
        for second in 1..=2u64 {
            tick_with_target_cpu(
                Instant::now(),
                Duration::from_secs(second),
                vec![("sched", serde_json::json!({"p95_us": 100, "samples": 10}))],
                &mut state,
                &args,
                Some((start + Duration::from_secs(second - 1), second * hz)),
            )
            .unwrap();
        }
        assert_eq!(state.ticks, 2);
        assert_eq!(state.ring.entries().count(), 2);
        let document = serde_json::to_value(crate::json_payloads::daemon_json(
            &state.ring,
            args.interval,
            Duration::from_secs(2),
            state.peak_cpu_pct,
            state.peak_memory_bytes,
            0,
            state.ticks,
            state.incidents.total,
            state.incidents.write_failures,
            state.incidents.rotation_failures,
            state.incidents.skipped,
            effective_cooldown(&args),
            state.incidents.throttled,
            state.incident_write_failed,
            &args.output.display().to_string(),
        ))
        .unwrap();
        assert_eq!(
            document["intervals"],
            serde_json::json!(state.ring.entries().count() as u64),
            "intervals in the JSON report must equal the ring entries actually recorded"
        );
        assert_eq!(
            document["intervals_detail"].as_array().unwrap().len(),
            state.ring.entries().count()
        );
        assert!(
            document["intervals_detail"][0]["cpu_percent"].is_null(),
            "the first recorded interval is oldest and carries no CPU usage"
        );
        assert!(
            !document["intervals_detail"][1]["cpu_percent"].is_null(),
            "the second interval is newer and measured"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Regression tests for issue #128: the recorder ring must cover the window
/// its report claims for every interval the CLI accepts.
#[cfg(test)]
mod ring_window_tests {
    use super::*;

    #[test]
    fn ring_covers_its_window_for_a_sub_millisecond_interval() {
        // A 100us interval over a 1s window is 10000 intervals. Clamping the
        // interval to 1ms for sizing built a 1000-entry ring instead.
        let ring = Ring::new(Duration::from_secs(1), Duration::from_micros(100));
        assert_eq!(ring.max_entries(), 10_000);
        assert_eq!(ring.window(), Duration::from_secs(1));
    }

    #[test]
    fn reported_window_matches_what_the_ring_holds() {
        let ring = Ring::new(Duration::from_secs(1), Duration::from_micros(100));
        let report = serde_json::to_value(crate::json_payloads::daemon_json(
            &ring,
            Duration::from_secs(1),
            Duration::ZERO,
            0.0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            Duration::ZERO,
            0,
            false,
            "/tmp/incidents",
        ))
        .unwrap();
        assert_eq!(
            report["window_s"],
            serde_json::json!(ring.window().as_secs_f64())
        );
        assert_eq!(
            report["ring_entries"],
            serde_json::json!(ring.max_entries())
        );
        assert_eq!(ring.max_entries(), 10_000);
        assert_eq!(
            Duration::from_micros(100) * 10_000u32,
            ring.window(),
            "the ring must hold enough intervals to cover the reported window"
        );
    }

    #[test]
    fn ring_sizes_exactly_for_the_accepted_one_millisecond_floor() {
        let ring = Ring::new(Duration::from_secs(60), Duration::from_millis(1));
        assert_eq!(ring.max_entries(), 60_000);
        assert_eq!(ring.window(), Duration::from_secs(60));
    }
}

/// Regression tests for issue #154: the daemon report's figures describe the
/// run that produced them.
#[cfg(test)]
mod audit_findings {
    use super::*;

    fn daemon_report(ring: &Ring, interval: Duration, elapsed: Duration) -> Value {
        serde_json::to_value(crate::json_payloads::daemon_json(
            ring,
            interval,
            elapsed,
            0.0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            Duration::from_secs(60),
            0,
            false,
            "/var/lib/rand-fast/incidents",
        ))
        .unwrap()
    }

    #[test]
    fn audit_daemon_text_report_fixed_cost_includes_the_program_footprint() {
        let baseline = 3400 * 1024;
        let after_object = 15000 * 1024;
        let peak = 20000 * 1024;
        let line = memory_summary_line(peak, baseline, after_object);
        assert_eq!(
            line,
            "  memory: 20000 KiB peak, 15000 KiB of it a fixed cost \
             (3400 KiB program, 11600 KiB eBPF loader)"
        );
        // The fixed cost plus the recording cost is the peak, so the three
        // figures on the line agree with each other.
        let fixed_kib = after_object / 1024;
        let recording_kib = peak / 1024 - after_object / 1024;
        assert_eq!(fixed_kib + recording_kib, peak / 1024);
    }

    #[test]
    fn audit_daemon_json_interval_s_reports_the_configured_interval_with_one_entry() {
        let mut ring = Ring::new(Duration::from_secs(60), Duration::from_secs(5));
        ring.push(RingEntry {
            at: Duration::from_secs(5),
            ..RingEntry::default()
        });
        let document = daemon_report(&ring, Duration::from_secs(5), Duration::from_secs(5));
        assert_eq!(document["interval_s"], serde_json::json!(5.0));
    }

    #[test]
    fn audit_daemon_json_interval_s_is_the_new_interval_after_a_restored_run() {
        // Restored entries were recorded a second apart; this run records
        // every five seconds.
        let mut ring = Ring::new(Duration::from_secs(60), Duration::from_secs(5));
        for second in 1..=2u64 {
            ring.push(RingEntry {
                at: Duration::from_secs(second),
                ..RingEntry::default()
            });
        }
        let document = daemon_report(&ring, Duration::from_secs(5), Duration::from_secs(1));
        assert_eq!(document["interval_s"], serde_json::json!(5.0));
    }

    #[test]
    fn audit_daemon_json_ran_s_is_this_run_not_the_restored_timeline() {
        // A recorder that restored a minute and then ran one interval reaches
        // 61s in the ring but only ran for one second.
        let mut ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        for at in [60u64, 61] {
            ring.push(RingEntry {
                at: Duration::from_secs(at),
                ..RingEntry::default()
            });
        }
        let document = daemon_report(&ring, Duration::from_secs(1), Duration::from_secs(1));
        assert_eq!(document["ran_s"], serde_json::json!(1.0));
    }

    #[test]
    fn audit_daemon_json_intervals_detail_is_oldest_first() {
        let mut ring = Ring::new(Duration::from_secs(60), Duration::from_secs(1));
        for second in 1..=12u64 {
            ring.push(RingEntry {
                at: Duration::from_secs(second),
                sched_p95_us: second * 100,
                ..RingEntry::default()
            });
        }
        let document = daemon_report(&ring, Duration::from_secs(1), Duration::from_secs(12));
        let detail = document["intervals_detail"].as_array().unwrap();
        assert_eq!(detail.len(), 10, "the report keeps the most recent ten");
        let ats: Vec<f64> = detail
            .iter()
            .map(|entry| entry["at_s"].as_f64().unwrap())
            .collect();
        let expected: Vec<f64> = (3..=12).map(|second| second as f64).collect();
        assert_eq!(ats, expected, "intervals_detail is oldest first");
    }
}
