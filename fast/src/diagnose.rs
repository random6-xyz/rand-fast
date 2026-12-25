use std::collections::BTreeSet;

use anyhow::{Context, Result};
use aya::{Ebpf, include_bytes_aligned};
use fast_common::{
    COLLECT_CPU_SAMPLE, COLLECT_MEMORY, COLLECT_NET, COLLECT_OFFCPU, COLLECT_SCHEDULER_LATENCY,
    ConnEvent, CpuSampleEvent, IoEvent, OffCpuEvent, SchedulerLatencyEvent, TcpEvent, TcpKey,
};

use crate::{
    cli::DiagnoseArgs,
    cpu, io,
    json::{self, Envelope, Format},
    memory, network,
    offcpu::{self, WaitReason},
    process, runtime, stats,
};

/// Perf pages per CPU, per stream.
///
/// Diagnose watches five streams at once on every CPU, so the per-stream
/// budget is smaller than a dedicated command gets. The scheduler and CPU
/// streams dominate the totals regardless, and I/O and TCP are comparatively
/// sparse even under load.
const PERF_PAGE_COUNT: usize = 16;

/// On-CPU sampling frequency, in Hz.
///
/// The default matches `fast cpu`, so a p95 or a usage figure means the same
/// thing in both reports. Diagnose does not expose it as a flag: it is
/// watching six things at once, and a knob nobody should reach for is a knob
/// that makes two reports disagree.
const CPU_SAMPLE_HZ: u64 = 99;

/// Everything the collectors measured during one run.
///
/// The ranking consumes exactly this struct and nothing else, which is what
/// makes the ranking testable without an eBPF program, a kernel or root. It
/// also serializes straight into the diagnose document, so what a consumer
/// reads is exactly what the ranking used.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct Evidence {
    /// Scheduler samples collected.
    pub sched_samples: usize,
    /// Scheduler latency p95, in microseconds.
    pub sched_p95_us: u64,
    /// On-CPU samples collected.
    pub cpu_samples: usize,
    /// Whether CPU usage was measured from the target's accounting counters.
    /// A recorder interval has no on-CPU samples but does measure usage this
    /// way, so availability cannot be inferred from cpu_samples alone.
    pub cpu_available: bool,
    /// On-CPU usage as a percentage of one CPU.
    pub cpu_percent: f64,
    /// Block I/O completions collected.
    pub io_samples: usize,
    /// Target requests that could not be tracked.
    pub io_unmatched: u64,
    /// Block I/O latency p99, in microseconds.
    pub io_p99_us: u64,
    /// Block I/O samples above the slow threshold.
    pub io_slow: u64,
    /// Whether io_slow was actually counted. When false the slow count is
    /// unknown (for example, in recorder history written before the interval
    /// carried it) and is left out of the evidence rather than printed as zero.
    pub io_slow_available: bool,
    /// TCP events observed.
    pub net_samples: u64,
    /// Retransmissions observed, not a rate.
    pub retransmissions: u64,
    /// False when TCP ownership cannot be established.
    pub tcp_available: bool,
    /// Why TCP measurements are unavailable, when they are.
    pub tcp_reason: Option<String>,
    /// Retransmissions per second of collection time.
    pub retrans_per_second: Option<f64>,
    /// p95 RTT of the slowest attributed connection, in microseconds.
    pub net_rtt_p95_us: Option<u64>,
    /// p95 connection-establishment latency, in microseconds.
    pub net_connect_p95_us: Option<u64>,
    /// Connection attempts observed.
    pub net_connects: u64,
    /// Connection attempts that failed before establishing.
    pub net_connect_failures: u64,
    /// Always null: transmitted segment counts are not collected. Retained
    /// in v2; previous v1 numeric values were invalid.
    pub retrans_ratio: Option<f64>,
    /// Off-CPU waits collected.
    pub offcpu_samples: usize,
    /// Off-CPU wait p95, in microseconds.
    pub offcpu_p95_us: u64,
    /// Total off-CPU time, in microseconds.
    pub offcpu_total_us: u64,
    /// Share of off-CPU time spent waiting on a futex, from 0.0 to 1.0.
    pub offcpu_futex_ratio: f64,
    /// Share of off-CPU time spent waiting on disk, from 0.0 to 1.0.
    pub offcpu_io_ratio: f64,
    /// Share of off-CPU time spent waiting on a socket, from 0.0 to 1.0.
    pub offcpu_network_ratio: f64,
    /// Share of off-CPU time spent waiting on a page, from 0.0 to 1.0.
    pub offcpu_memory_ratio: f64,
    /// Minor faults per second over the collection window, from process
    /// accounting.
    ///
    /// `None` when the baseline or end reading of `/proc/<pid>/stat` failed:
    /// the counters are lifetime totals, so without both reads the window's
    /// rate is unknown rather than zero.
    pub minor_faults_per_s: Option<f64>,
    /// Major faults per second over the collection window, from process
    /// accounting. `None` when either reading failed.
    pub major_faults_per_s: Option<f64>,
    /// Direct reclaim attempts per second, from the kernel counters.
    pub reclaims_per_s: f64,
    /// Memory PSI some, in percent.
    pub psi_some_pct: f32,
    /// Memory PSI full, in percent.
    pub psi_full_pct: f32,
    /// Whether the kernel exposes PSI at all, which decides if a zero means
    /// "no pressure" or "cannot tell".
    pub psi_available: bool,
    /// Swap in use, in KiB.
    pub swap_kb: u64,
    /// Swap in use when the collection started, in KiB.
    ///
    /// Swap pressure is growth over the window, not the amount resident, so
    /// this baseline is what makes the evidence true: a machine that was
    /// already swapped out before the run was not "leaning on swap" during it.
    pub swap_start_kb: u64,
    /// Records the kernel dropped across the perf streams, with a note of
    /// which stream each count came from. A signal with losses is still
    /// reported, but the count says how far to trust it.
    pub lost: Vec<(&'static str, u64)>,
}

/// One cause and the share of the measured slowdown attributed to it.
#[derive(Debug, Clone, PartialEq)]
pub struct Diagnosis {
    /// Stable cause name, used for sorting and for tests.
    pub cause: &'static str,
    /// Share of the slowdown attributed to this cause, 0 to 100.
    pub confidence: f32,
    /// Measurements behind the number, one entry per line in the report.
    pub evidence: Vec<String>,
}

impl Diagnosis {
    /// Renders one ranked line of the report.
    pub fn render(&self, rank: usize) -> String {
        format!(
            "{rank}. {:<17}{:>5.1}%  {}",
            self.cause,
            self.confidence,
            self.evidence.join("; ")
        )
    }
}

impl Evidence {
    /// Formats the fault rates for a report, naming an unavailable pair
    /// instead of printing zeroes.
    pub fn describe_fault_rates(&self) -> String {
        match (self.minor_faults_per_s, self.major_faults_per_s) {
            (Some(minor), Some(major)) => format!("{minor:.0} minor and {major:.1} major faults/s"),
            _ => "fault rates unavailable".to_string(),
        }
    }
}

pub fn run(args: DiagnoseArgs) -> Result<()> {
    let pid = args.pid;
    let process_name =
        process::read_name(pid).with_context(|| format!("cannot read process {pid}"))?;
    let initial_tids =
        process::thread_ids(pid).with_context(|| format!("cannot enumerate threads for {pid}"))?;

    let mut progress = args
        .progress
        .then(|| crate::progress::ProgressReporter::new(std::io::stderr(), args.duration));

    // One object and one load. Every collector below shares the same target
    // thread map and the same stop handling, so loading once and sharing one
    // reader loop is not just faster: it is the only way every signal is
    // attributed to the same process over the same window.
    let mut bpf = Ebpf::load(include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/fast-ebpf"
    )))
    .context("failed to load eBPF object; run as root or grant CAP_BPF and CAP_PERFMON")?;
    crate::io_request_layout::configure(&mut bpf)?;

    runtime::attach_tracepoint(&mut bpf, "sched", "sched_wakeup")?;
    runtime::attach_tracepoint(&mut bpf, "sched", "sched_switch")?;
    runtime::attach_tracepoint(&mut bpf, "sched", "sched_process_exit")?;
    runtime::attach_raw_tracepoint(&mut bpf, "block_rq_issue")?;
    runtime::attach_raw_tracepoint(&mut bpf, "block_rq_complete")?;
    runtime::attach_tracepoint(&mut bpf, "exceptions", "page_fault_user")?;
    runtime::attach_tracepoint(&mut bpf, "vmscan", "mm_vmscan_direct_reclaim_begin")?;
    // TCP ownership and measurement. The collector seeds the sockets the
    // target already holds before the first event can arrive.
    network::attach(&mut bpf)?;

    // The on-CPU sampler is a perf event program rather than a tracepoint, so
    // it is attached separately. Without it the CPU signal collects nothing
    // and the ranking silently omits the one bottleneck a busy process has.
    let (cpu_links, mut cpu_stats) = cpu::attach_cpu_sampler(&mut bpf, pid, CPU_SAMPLE_HZ)?;

    let mut target_tids = runtime::take_target_map(&mut bpf)?;
    let tcp_collector = std::rc::Rc::new(std::cell::RefCell::new(crate::tcp::TcpCollector::new(
        &mut bpf,
        pid,
        crate::tcp::ClosedConnections::KeepForReport,
    )?));
    tcp_collector.borrow_mut().reconcile();
    let mut sched_stats = stats::Statistics::default();
    // The same default threshold `fast io` uses, so a p99 here means what it
    // means there.
    let mut io_stats = io::IoStats::new(io::DEFAULT_SLOW_THRESHOLD_NS);
    let net_stats = std::rc::Rc::new(std::cell::RefCell::new(network::NetStats::default()));
    let mut offcpu_stats = offcpu::OffCpuStats::default();

    let mode = COLLECT_SCHEDULER_LATENCY
        | COLLECT_CPU_SAMPLE
        | COLLECT_NET
        | COLLECT_OFFCPU
        | COLLECT_MEMORY;

    // The collection loop owns the clock, so progress rides its tick timer
    // instead of starting a second timer that could disagree with it. With
    // progress off the tick stays disabled, exactly as before.
    // The tick also reconciles socket ownership, so it runs even without a
    // progress display: a descriptor handed away must stop being attributed.
    let tick_interval = crate::progress::UPDATE_INTERVAL;

    // Announce only once every program is attached, so the start line and the
    // update clock describe the same window. A setup failure produces the
    // ordinary error and no progress timeline that would imply collection ran.
    if let Some(progress) = progress.as_mut() {
        progress.started();
    }

    // Swap pressure is growth over the window, so the baseline is taken
    // before collection starts. Reading only the end value would make whatever
    // was already resident look like it appeared during the run.
    let swap_start_kb = memory::read_swap_used_kb();
    // The fault counters in /proc/<pid>/stat are lifetime totals too, so the
    // window's faults are the difference between this baseline and the end
    // reading. A failed read leaves the rate unknown rather than zero.
    let faults_start = memory::read_proc_faults(pid).ok();

    let collected = {
        let on_progress: Option<runtime::ProgressCallback<'_>> = progress
            .as_mut()
            .map(|reporter| Box::new(move |elapsed| reporter.update(elapsed)) as _);
        let collector = std::rc::Rc::clone(&tcp_collector);
        let stats_for_tick = std::rc::Rc::clone(&net_stats);
        let clock = std::time::Instant::now();
        runtime::run_multi_collection(
            &mut bpf,
            &mut target_tids,
            &mut runtime::NoPendingCleanup,
            &mut BTreeSet::new(),
            &initial_tids,
            runtime::MultiCollectionOptions {
                pid,
                duration: args.duration,
                mode,
                tick_interval,
                // A short report wants its events as soon as they arrive.
                poll_interval: runtime::DEFAULT_POLL_INTERVAL,
            },
            runtime::MultiStreams {
                streams: vec![
                    runtime::EventStream::of::<SchedulerLatencyEvent, _>(
                        "EVENTS",
                        PERF_PAGE_COUNT,
                        &mut sched_stats,
                    ),
                    runtime::EventStream::of::<CpuSampleEvent, _>(
                        "CPU_EVENTS",
                        PERF_PAGE_COUNT,
                        &mut cpu_stats,
                    ),
                    runtime::EventStream::of::<IoEvent, _>(
                        "IO_EVENTS",
                        PERF_PAGE_COUNT,
                        &mut io_stats,
                    ),
                    runtime::EventStream::of::<TcpEvent, _>(
                        "NET_EVENTS",
                        PERF_PAGE_COUNT,
                        network::SharedStats::new(std::rc::Rc::clone(&net_stats)),
                    ),
                    runtime::EventStream::of::<ConnEvent, _>(
                        "CONN_EVENTS",
                        PERF_PAGE_COUNT,
                        network::SharedStats::new(std::rc::Rc::clone(&net_stats)),
                    ),
                    runtime::EventStream::of::<OffCpuEvent, _>(
                        "OFFCPU_EVENTS",
                        PERF_PAGE_COUNT,
                        &mut offcpu_stats,
                    ),
                ],
                on_start: None,
                on_tick: Some(Box::new(move |_at, _summary| {
                    collector.borrow_mut().reconcile();
                    let tracked = {
                        let collector = collector.borrow();
                        let tracked: BTreeSet<TcpKey> =
                            stats_for_tick.borrow().tracked_keys().collect();
                        stats_for_tick
                            .borrow_mut()
                            .retain_live_untracked(|key| collector.is_held_or_just_released(key));
                        tracked
                    };
                    collector.borrow_mut().prune_verified(&tracked);
                    clock.elapsed()
                })),
                on_progress,
            },
        )
    };

    let summary = match collected {
        Ok(summary) => {
            if let Some(progress) = progress.as_mut() {
                if summary.interrupted {
                    progress.interrupted(summary.elapsed);
                } else if summary.process_exited {
                    progress.target_exited(summary.elapsed);
                } else {
                    progress.completed(summary.elapsed);
                }
            }
            summary
        }
        Err(error) => {
            if let Some(progress) = progress.as_mut() {
                progress.failed();
            }
            return Err(error);
        }
    };

    tcp_collector.borrow_mut().reconcile();
    let tracked: BTreeSet<TcpKey> = net_stats.borrow().tracked_keys().collect();
    tcp_collector.borrow_mut().prune_verified(&tracked);
    let tcp_counters = tcp_collector.borrow_mut().counters();
    let mut net_stats = std::mem::take(&mut *net_stats.borrow_mut());
    let tcp_unverified = {
        let collector = tcp_collector.borrow();
        net_stats.retain_verified(&collector)
    };
    cpu::detach_sampler(&mut bpf, cpu_links);
    // Usage is a difference between two readings, so the end-of-window
    // counters have to be read or every run reports zero.
    cpu_stats.finalize(pid);

    // Memory is counted in a map rather than streamed, so it is read after the
    // event loop instead of through it. The kernel counters give the fault and
    // reclaim totals; process accounting gives the exact minor and major split.
    let kernel_memory = memory::CounterReader::new(&mut bpf)
        .and_then(|reader| reader.totals())
        .unwrap_or_default();
    let faults_end = memory::read_proc_faults(pid).ok();
    let psi = memory::read_psi("/proc/pressure/memory");
    let swap_kb = memory::read_swap_used_kb();

    // Dropped records are collected rather than printed per stream, so the
    // report can say once which signals are incomplete.
    let mut lost = Vec::new();
    for (name, count) in [
        ("scheduler", sched_stats.lost_events()),
        ("cpu", cpu_stats.lost()),
        ("block io", io_stats.lost()),
        ("tcp", net_stats.lost()),
        ("off-cpu", offcpu_stats.lost()),
    ] {
        if count > 0 {
            lost.push((name, count));
        }
    }

    // The coarse reason the kernel task state gives lumps a futex wait in with
    // a timer sleep, so the same refinement `fast off-cpu` does is applied
    // here. Without it a futex-bound process would report zero percent on a
    // futex, which is a wrong number rather than a missing detail.
    if let Ok(stack_maps) = crate::symbolize::StackMaps::take(&mut bpf) {
        let mut symbolizer = crate::symbolize::StackSymbolizer::new(pid);
        offcpu::refine_reasons(&mut offcpu_stats, &stack_maps, &mut symbolizer);
    }

    let collector = tcp_collector.borrow();
    let tcp_report = network::NetReport::new(
        &net_stats,
        &collector,
        &tcp_counters,
        tcp_unverified,
        &summary,
    );
    let evidence = collect_evidence(
        &summary,
        &sched_stats,
        &cpu_stats,
        &io_stats,
        &tcp_report,
        &offcpu_stats,
        kernel_memory,
        faults_start,
        faults_end,
        psi,
        swap_kb,
        swap_start_kb,
        lost,
    );
    if args.format.format == Format::Json {
        json::emit(
            args.format.format,
            &Envelope::new(
                pid,
                Some(process_name),
                summary.elapsed,
                summary.interrupted,
                summary.process_exited,
                crate::json_payloads::diagnose_json(&evidence),
            ),
        );
    } else {
        print_report(&process_name, pid, &summary, &evidence);
    }
    Ok(())
}

/// Builds the evidence set from whatever the collectors gathered.
///
/// A collector that saw nothing contributes a zero sample count rather than a
/// zero value, so the two cases stay distinguishable: a quiet signal and an
/// unmeasured one must not look the same.
#[allow(clippy::too_many_arguments)]
fn collect_evidence(
    summary: &runtime::CollectionSummary,
    sched: &stats::Statistics,
    cpu_stats: &cpu::CpuStats,
    io_stats: &io::IoStats,
    net: &network::NetReport<'_>,
    offcpu: &offcpu::OffCpuStats,
    kernel_memory: memory::Totals,
    faults_start: Option<memory::ProcFaults>,
    faults_end: Option<memory::ProcFaults>,
    psi: memory::Psi,
    swap_kb: u64,
    swap_start_kb: u64,
    lost: Vec<(&'static str, u64)>,
) -> Evidence {
    // Rates need a window; a run shorter than a millisecond would divide by
    // zero, and its counters are too small to mean anything anyway.
    let seconds = summary.elapsed.as_secs_f64().max(0.001);
    let (minor_faults_per_s, major_faults_per_s) = fault_rates(faults_start, faults_end, seconds);

    let (offcpu_p50, offcpu_p95, _offcpu_p99) = offcpu.percentiles();
    let _ = offcpu_p50;
    let cpu_percent = cpu_stats.cpu_percent();

    Evidence {
        sched_samples: sched.sample_count(),
        sched_p95_us: sched.summary().map_or(0, |s| s.p95_ns / 1_000),
        cpu_samples: cpu_stats.sample_count(),
        cpu_available: cpu_percent.is_some(),
        cpu_percent: cpu_percent.unwrap_or(0.0),
        io_samples: io_stats.sample_count(),
        io_unmatched: io_stats.unmatched(),
        io_p99_us: io_stats.summary().map_or(0, |s| s.p99_ns / 1_000),
        io_slow: io_stats.slow_count(),
        io_slow_available: true,
        // Without attribution the kernel's records still cover connections
        // the target may not own, so they describe nothing about the target.
        // The document nulls them for publication; the ranking has to see the
        // same absence, or it acts on numbers the report says were not
        // measured.
        net_samples: if net.available {
            net.stats.samples() + net.stats.retrans()
        } else {
            0
        },
        retransmissions: if net.available {
            net.stats.retrans()
        } else {
            0
        },
        tcp_available: net.available,
        tcp_reason: net.reason.clone(),
        retrans_per_second: net.available.then(|| net.stats.retrans() as f64 / seconds),
        net_rtt_p95_us: if net.available {
            net.stats
                .slowest_endpoints()
                .first()
                .map(|endpoint| endpoint.rtt_percentiles().1 as u64)
        } else {
            None
        },
        net_connect_p95_us: if net.available && net.connect_available {
            Some(net.stats.connect_percentiles().1 as u64)
        } else {
            None
        },
        net_connects: net.stats.connects(),
        net_connect_failures: net.stats.connect_failures(),
        retrans_ratio: None,
        offcpu_samples: offcpu.sample_count(),
        offcpu_p95_us: offcpu_p95 / 1_000,
        offcpu_total_us: offcpu.total_ns() / 1_000,
        offcpu_futex_ratio: reason_share(offcpu, WaitReason::Futex),
        offcpu_io_ratio: reason_share(offcpu, WaitReason::Io),
        offcpu_network_ratio: reason_share(offcpu, WaitReason::Network),
        offcpu_memory_ratio: reason_share(offcpu, WaitReason::Memory),
        minor_faults_per_s,
        major_faults_per_s,
        reclaims_per_s: kernel_memory.reclaims as f64 / seconds,
        psi_some_pct: psi.some_pct,
        psi_full_pct: psi.full_pct,
        psi_available: psi.available,
        swap_kb,
        swap_start_kb,
        lost,
    }
}

/// Minor and major faults per second over the collection window.
///
/// `/proc/<pid>/stat` reports lifetime totals, so the window's faults are the
/// difference between the baseline and the end reading. A failed read on
/// either side leaves both rates unknown (`None`) rather than substituting
/// zero, which would claim the process took no faults during the window.
fn fault_rates(
    start: Option<memory::ProcFaults>,
    end: Option<memory::ProcFaults>,
    seconds: f64,
) -> (Option<f64>, Option<f64>) {
    match (start, end) {
        (Some(start), Some(end)) => {
            let delta = end.delta(&start);
            (
                Some(delta.minor as f64 / seconds),
                Some(delta.major as f64 / seconds),
            )
        }
        _ => (None, None),
    }
}

/// Share of off-CPU time spent in one wait reason, from 0.0 to 1.0.
fn reason_share(offcpu: &offcpu::OffCpuStats, want: offcpu::WaitReason) -> f64 {
    let total = offcpu.total_ns();
    if total == 0 {
        return 0.0;
    }
    let matched: u64 = offcpu
        .reasons_by_total_time()
        .into_iter()
        .filter(|(reason, _)| *reason == want)
        .map(|(_, totals)| totals.total_ns)
        .sum();
    matched as f64 / total as f64
}

/// Renders the TCP line, keeping "not measured" distinct from a zero.
fn describe_tcp(evidence: &Evidence) -> String {
    if !evidence.tcp_available {
        return format!(
            "unavailable ({})",
            evidence
                .tcp_reason
                .as_deref()
                .unwrap_or("socket ownership cannot be established")
        );
    }
    let rtt = evidence.net_rtt_p95_us.map_or_else(
        || "RTT p95 n/a".to_string(),
        |value| format!("RTT p95 {value} us"),
    );
    let connect = evidence.net_connect_p95_us.map_or_else(
        || "connect p95 n/a".to_string(),
        |value| format!("connect p95 {value} us"),
    );
    format!(
        "{} event(s), {} connection(s), {} retransmission(s), {rtt}, {connect}",
        evidence.net_samples, evidence.net_connects, evidence.retransmissions
    )
}

fn print_report(name: &str, pid: u32, summary: &runtime::CollectionSummary, evidence: &Evidence) {
    println!("PID: {name} ({pid})");
    println!("Duration: {}", humantime::format_duration(summary.elapsed));
    if summary.interrupted {
        println!("Status: interrupted");
    }
    if summary.process_exited {
        println!("Status: process exited");
    }
    println!();

    println!("Measured");
    println!(
        "  scheduler: {} samples, p95 {} us",
        evidence.sched_samples, evidence.sched_p95_us
    );
    println!(
        "  cpu: {} samples, {:.1}% of one CPU",
        evidence.cpu_samples, evidence.cpu_percent
    );
    println!(
        "  block io: {} completions, {} unmatched, p99 {} us, {} over the slow threshold",
        evidence.io_samples, evidence.io_unmatched, evidence.io_p99_us, evidence.io_slow
    );
    println!("  tcp: {}", describe_tcp(evidence));
    println!(
        "  off-cpu: {} waits, p95 {} us, {} us total, {:.0}% of it on a futex",
        evidence.offcpu_samples,
        evidence.offcpu_p95_us,
        evidence.offcpu_total_us,
        evidence.offcpu_futex_ratio * 100.0
    );
    println!(
        "  memory: {}, {:.1} direct reclaims/s",
        evidence.describe_fault_rates(),
        evidence.reclaims_per_s
    );
    println!("  memory psi: {}", describe_psi(evidence));
    println!(
        "  swap used: {} KiB ({} KiB when collection started)",
        evidence.swap_kb, evidence.swap_start_kb
    );
    println!("  lost events: {}", describe_lost(evidence));

    println!();
    println!("Ranked causes");
    print!("{}", render_ranked_causes(evidence));
    println!();
    println!("Confidence is each cause's share of the measured slowdown, not a probability.");
    println!("The signals are measured; the weighting between them is a judgement, and the");
    println!("thresholds behind each verdict are documented in fast/src/scoring.rs.");
}

/// Renders the ranking, including the explanation when no signal is scorable.
fn render_ranked_causes(evidence: &Evidence) -> String {
    let ranked = crate::scoring::score(evidence);
    if ranked.is_empty() {
        return "  insufficient scorable evidence to rank causes\n".to_string();
    }
    ranked
        .iter()
        .enumerate()
        .map(|(index, diagnosis)| format!("  {}\n", diagnosis.render(index + 1)))
        .collect()
}

/// Renders the dropped-record line, naming the streams it came from.
fn describe_lost(evidence: &Evidence) -> String {
    if evidence.lost.is_empty() {
        return "none".to_string();
    }
    let detail = evidence
        .lost
        .iter()
        .map(|(name, count)| format!("{name} {count}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{detail} (those signals are incomplete)")
}

/// Renders the PSI line, naming the absence rather than printing a zero.
fn describe_psi(evidence: &Evidence) -> String {
    if !evidence.psi_available {
        return "unavailable (kernel built without CONFIG_PSI)".to_string();
    }
    format!(
        "some {:.1}%  full {:.1}%",
        evidence.psi_some_pct, evidence.psi_full_pct
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An evidence set for a process that is doing nothing measurable, which
    /// is what every collector reports for a quiet target.
    fn quiet() -> Evidence {
        Evidence::default()
    }

    #[test]
    fn a_cpu_bound_process_shows_high_cpu_and_no_waits() {
        let evidence = Evidence {
            sched_samples: 1_000,
            sched_p95_us: 4_000,
            cpu_samples: 3_900,
            cpu_percent: 99.0,
            offcpu_samples: 0,
            offcpu_total_us: 0,
            ..quiet()
        };
        assert_eq!(evidence.cpu_percent, 99.0);
        assert_eq!(evidence.offcpu_total_us, 0);
        assert_eq!(evidence.offcpu_futex_ratio, 0.0);
    }

    #[test]
    fn retransmissions_without_scorable_evidence_do_not_claim_nothing_was_measured() {
        let evidence = Evidence {
            net_samples: 12,
            retransmissions: 12,
            ..quiet()
        };
        assert_eq!(
            render_ranked_causes(&evidence),
            "  insufficient scorable evidence to rank causes\n"
        );
    }

    #[test]
    fn every_reason_share_is_zero_without_offcpu_time() {
        // No waits means no share, whatever the reason.
        let offcpu = offcpu::OffCpuStats::default();
        for reason in [
            WaitReason::Futex,
            WaitReason::Io,
            WaitReason::Network,
            WaitReason::Memory,
            WaitReason::Sleep,
        ] {
            assert_eq!(reason_share(&offcpu, reason), 0.0);
        }
    }

    #[test]
    fn an_unavailable_fault_rate_is_named_instead_of_printed_as_zero() {
        let evidence = Evidence::default();
        assert_eq!(evidence.describe_fault_rates(), "fault rates unavailable");
        let evidence = Evidence {
            minor_faults_per_s: Some(12.0),
            major_faults_per_s: Some(1.5),
            ..evidence
        };
        assert_eq!(
            evidence.describe_fault_rates(),
            "12 minor and 1.5 major faults/s"
        );
    }

    #[test]
    fn evidence_defaults_to_unmeasured_rather_than_healthy() {
        // Zero samples must not read as a zero value, or an absent collector
        // would look like a quiet process.
        let evidence = quiet();
        assert_eq!(evidence.sched_samples, 0);
        assert_eq!(evidence.cpu_samples, 0);
        assert!(!evidence.cpu_available);
        assert_eq!(evidence.net_samples, 0);
        assert!(!evidence.psi_available);
        assert!(!evidence.io_slow_available);
    }
}

/// Reproductions for the defects recorded in `docs/bug-audit.md`.
#[cfg(test)]
mod audit_tests {
    use std::time::Duration;

    use super::*;

    /// Builds evidence for one window with only the fault counters set.
    fn evidence_with_faults(
        faults_start: Option<memory::ProcFaults>,
        faults_end: Option<memory::ProcFaults>,
        elapsed: Duration,
    ) -> Evidence {
        let summary = runtime::CollectionSummary {
            elapsed,
            interrupted: false,
            process_exited: false,
        };
        let sched = stats::Statistics::default();
        let cpu_stats = cpu::CpuStats::default();
        let io_stats = io::IoStats::new(io::DEFAULT_SLOW_THRESHOLD_NS);
        let net_stats = network::NetStats::default();
        let tcp_counters = crate::tcp::TcpCounters::default();
        let net = network::NetReport::for_test(&net_stats, &tcp_counters, elapsed);
        let offcpu_stats = offcpu::OffCpuStats::default();
        collect_evidence(
            &summary,
            &sched,
            &cpu_stats,
            &io_stats,
            &net,
            &offcpu_stats,
            memory::Totals::default(),
            faults_start,
            faults_end,
            memory::Psi::default(),
            0,
            0,
            Vec::new(),
        )
    }

    #[test]
    fn diagnose_does_not_turn_lifetime_fault_counts_into_window_rates() {
        // A long-lived process: the lifetime counters are large and unchanged
        // across the window. Dividing the end counter by the window reported
        // the whole lifetime as if it happened during the run and ranked
        // Memory pressure for a window with no faults.
        let lifetime = memory::ProcFaults {
            minor: 500_000,
            major: 10,
        };
        let evidence =
            evidence_with_faults(Some(lifetime), Some(lifetime), Duration::from_secs(10));
        assert_eq!(
            evidence.minor_faults_per_s,
            Some(0.0),
            "a lifetime minor fault count must not become a rate for the window"
        );
        assert_eq!(
            evidence.major_faults_per_s,
            Some(0.0),
            "a lifetime major fault count must not become a rate for the window"
        );
        assert!(
            !crate::scoring::score(&evidence)
                .iter()
                .any(|cause| cause.cause == "Memory pressure"),
            "a quiet window must not be ranked as memory pressure: {:?}",
            crate::scoring::score(&evidence)
        );
    }

    #[test]
    fn memory_and_diagnose_agree_on_the_same_fixture() {
        let first = memory::Sample {
            at: Duration::ZERO,
            faults: memory::ProcFaults {
                minor: 1_000,
                major: 4,
            },
            ..memory::Sample::default()
        };
        let quiet_end = memory::Sample {
            at: Duration::from_secs(10),
            faults: memory::ProcFaults {
                minor: 4_000,
                major: 4,
            },
            ..memory::Sample::default()
        };
        let busy_end = memory::Sample {
            at: Duration::from_secs(10),
            faults: memory::ProcFaults {
                minor: 4_000,
                major: 34,
            },
            ..memory::Sample::default()
        };

        for last in [quiet_end, busy_end] {
            let rates = memory::Rates::between(&first, &last);
            let evidence = evidence_with_faults(
                Some(first.faults),
                Some(last.faults),
                Duration::from_secs(10),
            );
            assert_eq!(evidence.minor_faults_per_s, Some(rates.minor_per_s));
            assert_eq!(evidence.major_faults_per_s, Some(rates.major_per_s));

            let (memory_verdict, _) = memory::Verdict::assess(&rates, false);
            let ranked = crate::scoring::score(&evidence);
            let memory_ranked = ranked.iter().any(|cause| cause.cause == "Memory pressure");
            assert_eq!(
                memory_verdict == memory::Verdict::Pressure,
                memory_ranked,
                "memory and diagnose disagree on the same fixture: {rates:?} {ranked:?}"
            );
        }
    }

    #[test]
    fn a_failed_fault_read_leaves_the_rates_unavailable() {
        let lifetime = memory::ProcFaults {
            minor: 500_000,
            major: 10,
        };
        for (start, end) in [(None, Some(lifetime)), (Some(lifetime), None)] {
            let evidence = evidence_with_faults(start, end, Duration::from_secs(10));
            assert_eq!(evidence.minor_faults_per_s, None);
            assert_eq!(evidence.major_faults_per_s, None);
            assert_eq!(evidence.describe_fault_rates(), "fault rates unavailable");

            let document =
                serde_json::to_value(crate::json_payloads::diagnose_json(&evidence)).unwrap();
            assert!(document["measured"]["minor_faults_per_s"].is_null());
            assert!(document["measured"]["major_faults_per_s"].is_null());
            assert!(
                crate::scoring::score(&evidence).is_empty(),
                "unavailable fault rates must not become a ranked cause: {:?}",
                crate::scoring::score(&evidence)
            );
        }
    }
}

/// Reproductions for the TCP network defects recorded in `docs/bug-audit.md`.
#[cfg(test)]
mod audit_network_findings {
    use std::time::Duration;

    use fast_common::{ConnEvent, TCP_CONNECT_ESTABLISHED, TcpEvent};

    use super::*;

    /// An IPv4 address in the byte layout the kernel writes.
    fn address(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
        let mut bytes = [0u8; 16];
        bytes[..4].copy_from_slice(&[a, b, c, d]);
        bytes
    }

    /// Evidence from a run whose TCP attribution could not be established,
    /// while the kernel still held the samples it records for every
    /// connection: a slow round trip, retransmissions and a completed
    /// handshake, none of which it can tie to the target. `offcpu` stands in
    /// for the independently measured socket-wait signal.
    fn evidence_without_attribution(offcpu: &offcpu::OffCpuStats) -> Evidence {
        let elapsed = Duration::from_secs(1);
        let saddr = address(10, 0, 0, 1);
        let daddr = address(10, 0, 0, 2);
        let mut net_stats = network::NetStats::default();
        for retrans in [0u8, 1, 1] {
            runtime::EventHandler::on_event(
                &mut net_stats,
                TcpEvent {
                    tid: 0,
                    family: fast_common::AF_INET,
                    retrans,
                    _pad: 0,
                    sport: 40_000,
                    dport: 443,
                    rtt_us: if retrans == 0 { 250_000 } else { 0 },
                    snd_cwnd: 10,
                    rcv_wnd: 4096,
                    saddr,
                    daddr,
                },
            );
        }
        runtime::EventHandler::on_event(
            &mut net_stats,
            ConnEvent {
                family: fast_common::AF_INET,
                sport: 40_001,
                dport: 443,
                result: TCP_CONNECT_ESTABLISHED,
                _pad: 0,
                latency_us: 300_000,
                saddr,
                daddr,
            },
        );
        assert_eq!(
            net_stats.samples(),
            1,
            "the fixture must carry an RTT sample"
        );
        assert_eq!(
            net_stats.retrans(),
            2,
            "the fixture must carry retransmissions"
        );
        assert_eq!(
            net_stats.connects(),
            1,
            "the fixture must carry a handshake"
        );

        let counters = crate::tcp::TcpCounters::default();
        let report = network::NetReport::for_test_without_ownership(&net_stats, &counters, elapsed);
        assert!(
            !report.available,
            "attribution is unavailable in this fixture"
        );
        let summary = runtime::CollectionSummary {
            elapsed,
            interrupted: false,
            process_exited: false,
        };
        collect_evidence(
            &summary,
            &stats::Statistics::default(),
            &cpu::CpuStats::default(),
            &io::IoStats::new(io::DEFAULT_SLOW_THRESHOLD_NS),
            &report,
            offcpu,
            memory::Totals::default(),
            None,
            None,
            memory::Psi::default(),
            0,
            0,
            Vec::new(),
        )
    }

    #[test]
    fn audit_unavailable_tcp_does_not_rank_network_from_nulled_measurements() {
        // The kernel records RTT samples, retransmissions and handshakes for
        // every connection it sees, including the ones the target does not
        // own. `collect_evidence` passed them on while `tcp_available` said
        // the measurements were unavailable, so the ranking blamed the network
        // for numbers the same report published as null.
        let evidence = evidence_without_attribution(&offcpu::OffCpuStats::default());
        assert!(!evidence.tcp_available);
        assert_eq!(
            evidence.net_samples, 0,
            "an unavailable TCP sample count must not be published as measured"
        );
        assert_eq!(evidence.retransmissions, 0);
        assert_eq!(evidence.retrans_per_second, None);
        assert_eq!(evidence.net_rtt_p95_us, None);
        assert_eq!(evidence.net_connect_p95_us, None);

        let ranked = crate::scoring::score(&evidence);
        assert!(
            !ranked.iter().any(|cause| cause.cause == "Network"),
            "TCP measurements the report calls unavailable must not rank a cause: {ranked:?}"
        );

        let document =
            serde_json::to_value(crate::json_payloads::diagnose_json(&evidence)).unwrap();
        for field in [
            "net_samples",
            "retransmissions",
            "retrans_ratio",
            "retrans_per_second",
            "net_rtt_p95_us",
            "net_connect_p95_us",
        ] {
            assert!(
                document["measured"][field].is_null(),
                "{field} must stay null in the document"
            );
        }
        assert!(
            document["causes"].as_array().unwrap().is_empty(),
            "no cause can be ranked from measurements that were not taken: {}",
            document["causes"]
        );
    }

    #[test]
    fn audit_unavailable_tcp_still_ranks_measured_socket_waits_and_names_the_signal() {
        // docs/reference.md: when TCP attribution is unavailable the ranking
        // falls back to the independently measured off-CPU socket waits, and
        // the evidence has to say the TCP side was unavailable rather than
        // zero. That fallback is not what this issue removes.
        let mut offcpu = offcpu::OffCpuStats::default();
        for index in 0..crate::scoring::threshold::MIN_WAIT_SAMPLES {
            offcpu.record_with(
                fast_common::OffCpuEvent {
                    wait_ns: 10_000_000,
                    stack_id: 1,
                    tid: index as u32,
                    reason: fast_common::OFFCPU_REASON_UNKNOWN,
                    _pad: 0,
                    _pad2: 0,
                },
                WaitReason::Network,
            );
        }
        let evidence = evidence_without_attribution(&offcpu);
        assert_eq!(evidence.offcpu_network_ratio, 1.0);

        let ranked = crate::scoring::score(&evidence);
        assert_eq!(
            ranked.first().map(|cause| cause.cause),
            Some("Network"),
            "a measured socket wait must still rank: {ranked:?}"
        );
        let text = ranked[0].evidence.join("; ");
        assert!(
            text.contains("TCP measurements unavailable"),
            "the evidence must name the unavailable TCP signal: {text}"
        );
        assert!(
            !text.contains("RTT p95") && !text.contains("connect p95"),
            "no TCP measurement was taken, so none can be quoted: {text}"
        );
    }
}
