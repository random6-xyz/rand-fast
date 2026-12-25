use std::time::Duration;

use clap::{Args, Parser, Subcommand};

use crate::json::Format;

#[derive(Debug, Parser)]
#[command(name = "fast", version, about = "Linux performance diagnostics")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Adds the shared `--format` flag to a subcommand's arguments.
#[derive(Debug, Clone, Args)]
pub struct FormatArg {
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Measure scheduler latency for a process and its threads.
    Sched(SchedArgs),
    /// Measure CPU usage and on-CPU hot stacks.
    Cpu(CpuArgs),
    /// Measure disk I/O latency.
    Io(IoArgs),
    /// Measure TCP RTT, retransmissions and connection setup.
    Net(NetArgs),
    /// Measure off-CPU wait time.
    OffCpu(OffCpuArgs),
    /// Measure memory pressure.
    Memory(MemoryArgs),
    /// Diagnose likely causes.
    Diagnose(DiagnoseArgs),
    /// Flight recorder daemon.
    Daemon(DaemonArgs),
    /// Read incidents recorded by the daemon.
    Incidents(IncidentsArgs),
    /// Inspect the evidence rand-fast uses, without running a collector.
    #[command(hide = true)]
    Debug(DebugArgs),
}

/// The incident commands, all read-only.
///
/// They share a directory default and nothing else: a listing, a single
/// bundle, an export and an aggregate are different enough that one flag set
/// with three modes would document the wrong thing.
#[derive(Debug, Clone, Args)]
pub struct IncidentsArgs {
    #[command(subcommand)]
    pub command: IncidentsCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum IncidentsCommand {
    /// List recorded incidents, newest first.
    List(IncidentListArgs),
    /// Print one recorded incident in full.
    Show(IncidentShowArgs),
    /// Write one incident to a file or standard output.
    Export(IncidentExportArgs),
    /// Summarize what the incident directory still holds.
    Summary(IncidentSummaryArgs),
}

/// The incident directory a read command inspects.
#[derive(Debug, Clone, Args)]
pub struct IncidentDirArg {
    /// Incident directory (root: /var/lib/rand-fast/incidents; otherwise: $HOME/.local/state/rand-fast/incidents).
    #[arg(long, default_value_os_t = default_daemon_output(), value_name = "PATH")]
    pub dir: std::path::PathBuf,
}

#[derive(Debug, Clone, Args)]
pub struct IncidentListArgs {
    /// How many incidents to list (0 for all).
    #[arg(long, default_value_t = 20, value_name = "N")]
    pub limit: usize,

    /// Only incidents recorded within this window, for example 24h or 7days.
    #[arg(long, value_name = "DURATION", value_parser = parse_since)]
    pub since: Option<Duration>,

    #[command(flatten)]
    pub dir: IncidentDirArg,

    #[command(flatten)]
    pub format: FormatArg,
}

#[derive(Debug, Clone, Args)]
pub struct IncidentShowArgs {
    /// Incident name, or `latest`.
    #[arg(value_name = "NAME|latest")]
    pub name: String,

    #[command(flatten)]
    pub dir: IncidentDirArg,

    #[command(flatten)]
    pub format: FormatArg,
}

/// The formats an exported incident can take.
///
/// Separate from [`Format`] because an export is a shareable document, and a
/// Markdown report is what a person pastes into a ticket; the JSON listing and
/// JSON export share a value but not a purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum ReportFormat {
    /// The plain-text incident summary.
    #[default]
    Text,
    /// A Markdown incident report.
    Markdown,
    /// The bundle's own documents, embedded.
    Json,
}

#[derive(Debug, Clone, Args)]
pub struct IncidentExportArgs {
    /// Incident name, or `latest`.
    #[arg(value_name = "NAME|latest")]
    pub name: String,

    /// Report format.
    #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
    pub format: ReportFormat,

    /// Where to write the report (`-` for standard output; default: NAME.EXT).
    #[arg(long, value_name = "PATH|-")]
    pub output: Option<std::path::PathBuf>,

    /// Replace an existing output file.
    #[arg(long)]
    pub force: bool,

    #[command(flatten)]
    pub dir: IncidentDirArg,
}

#[derive(Debug, Clone, Args)]
pub struct IncidentSummaryArgs {
    /// Only incidents recorded within this window, for example 24h or 7days.
    #[arg(long, value_name = "DURATION", value_parser = parse_since)]
    pub since: Option<Duration>,

    #[command(flatten)]
    pub dir: IncidentDirArg,

    #[command(flatten)]
    pub format: FormatArg,
}

/// A window for `--since`: positive, so an empty window is a mistake rather
/// than a silent empty report.
fn parse_since(value: &str) -> Result<Duration, String> {
    parse_duration(value).map_err(|error| format!("invalid window `{value}`: {error}"))
}

/// A bundle count that can actually be kept.
///
/// Zero is refused rather than accepted as "keep nothing": a recorder with no
/// history cannot be used to explain the incident that beat it, and `--once`
/// would write a bundle and delete it in the same tick.
fn parse_incident_cap(value: &str) -> Result<usize, String> {
    match value.parse::<usize>() {
        Ok(0) => Err("must keep at least one incident".to_string()),
        Ok(count) if count > 1_000_000 => Err("must be at most 1000000".to_string()),
        Ok(count) => Ok(count),
        Err(_) => Err(format!("`{value}` is not a whole number of incidents")),
    }
}

/// Arguments for the hidden inspection commands.
///
/// These exist so the ownership rules can be exercised against a real process
/// from the QEMU suite and by support engineers. They are not part of the
/// documented interface and print no measurement of their own: only what
/// procfs proves about the target's descriptors.
#[derive(Debug, Clone, Args)]
pub struct DebugArgs {
    #[command(subcommand)]
    pub command: DebugCommand,
}

/// The inspection commands themselves.
#[derive(Debug, Clone, Subcommand)]
pub enum DebugCommand {
    /// List the TCP sockets the target holds, from procfs evidence only.
    TcpSockets(DebugTcpSocketsArgs),
}

#[derive(Debug, Clone, Args)]
pub struct DebugTcpSocketsArgs {
    /// Process ID (TGID) whose descriptors are listed.
    #[arg(long, value_name = "PID", value_parser = parse_pid)]
    pub pid: u32,

    #[command(flatten)]
    pub format: FormatArg,
}

#[derive(Debug, Clone, Args)]
pub struct SchedArgs {
    /// Process ID (TGID) to observe.
    #[arg(long, value_name = "PID", value_parser = parse_pid)]
    pub pid: u32,

    /// Collection duration, for example 10s or 500ms.
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub duration: Duration,

    #[command(flatten)]
    pub format: FormatArg,
}

fn parse_pid(value: &str) -> Result<u32, String> {
    let pid = value
        .parse::<u32>()
        .map_err(|_| format!("invalid PID: {value}"))?;
    if pid == 0 {
        return Err("PID must be greater than zero".to_string());
    }
    Ok(pid)
}

fn parse_duration(value: &str) -> Result<Duration, String> {
    let duration = humantime::parse_duration(value)
        .map_err(|error| format!("invalid duration `{value}`: {error}"))?;
    if duration.is_zero() {
        return Err("duration must be greater than zero".to_string());
    }
    Ok(duration)
}

fn parse_daemon_duration(value: &str) -> Result<Duration, String> {
    humantime::parse_duration(value).map_err(|error| format!("invalid duration `{value}`: {error}"))
}

/// A recorder interval: the ring holds `ceil(window / interval)` entries, so
/// an interval below 1 ms would size a ring far past the memory budget.
fn parse_recorder_interval(value: &str) -> Result<Duration, String> {
    let interval = parse_duration(value)?;
    if interval < Duration::from_millis(1) {
        return Err(format!(
            "interval `{value}` is shorter than 1ms; the recorder ring is sized from the interval and requires at least 1ms"
        ));
    }
    Ok(interval)
}

/// Is this value the word that turns a trigger off?
fn is_off(value: &str) -> bool {
    value.eq_ignore_ascii_case("off")
}

/// A latency threshold in microseconds, or the decision not to watch it.
///
/// A separate type from [`CountThreshold`] and [`PercentThreshold`] so that
/// each flag accepts only what makes sense for it. A percentage of scheduler
/// latency is not a number a person can mean, and a flag that quietly accepted
/// it would produce a trigger nobody asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LatencyThreshold(Option<u64>);

impl LatencyThreshold {
    /// The threshold in microseconds, or `None` when the trigger is off.
    pub fn micros(self) -> Option<u64> {
        self.0
    }
}

impl std::str::FromStr for LatencyThreshold {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if is_off(value) {
            return Ok(LatencyThreshold(None));
        }
        let micros = parse_duration(value)?.as_micros();
        let micros = u64::try_from(micros)
            .map_err(|_| format!("latency threshold is too large: {value}"))?;
        Ok(LatencyThreshold(Some(micros)))
    }
}

/// A count threshold, or the decision not to watch it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CountThreshold(Option<u64>);

impl CountThreshold {
    /// The threshold, or `None` when the trigger is off.
    pub fn count(self) -> Option<u64> {
        self.0
    }
}

impl std::str::FromStr for CountThreshold {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if is_off(value) {
            return Ok(CountThreshold(None));
        }
        let count: u64 = value
            .parse()
            .map_err(|_| format!("invalid count `{value}`: expected a whole number or `off`"))?;
        if count == 0 {
            return Err(
                "a count of zero would fire on every interval; use `off` to disable the trigger"
                    .to_string(),
            );
        }
        Ok(CountThreshold(Some(count)))
    }
}

/// A percentage threshold, or the decision not to watch it.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct PercentThreshold(Option<f64>);

impl PercentThreshold {
    /// The threshold, or `None` when the trigger is off.
    pub fn percent(self) -> Option<f64> {
        self.0
    }
}

impl std::str::FromStr for PercentThreshold {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if is_off(value) {
            return Ok(PercentThreshold(None));
        }
        let percent: f64 = value
            .parse()
            .map_err(|_| format!("invalid percentage `{value}`: expected a number or `off`"))?;
        if !(0.0..=100.0).contains(&percent) {
            return Err(format!(
                "percentage must be between 0 and 100, got {percent}"
            ));
        }
        if percent == 0.0 {
            return Err(
                "a threshold of zero would fire on every interval; use `off` to disable the trigger"
                    .to_string(),
            );
        }
        Ok(PercentThreshold(Some(percent)))
    }
}

/// Parses a byte size, with the usual `k`, `m` and `g` suffixes.
fn parse_bytes(value: &str) -> Result<u64, String> {
    let digits: String = value.chars().take_while(char::is_ascii_digit).collect();
    let (number, suffix) = value.split_at(digits.len());
    let scale: u64 = match suffix.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        other => return Err(format!("unknown size suffix `{other}` in `{value}`")),
    };
    let base: u64 = number
        .parse()
        .map_err(|_| format!("invalid size `{value}`"))?;
    base.checked_mul(scale)
        .ok_or_else(|| format!("size `{value}` is too large"))
}

fn parse_frequency(value: &str) -> Result<u64, String> {
    let frequency = value
        .parse::<u64>()
        .map_err(|_| format!("invalid frequency: {value}"))?;
    if frequency == 0 {
        return Err("frequency must be greater than zero".to_string());
    }
    if frequency > 100_000 {
        return Err(
            "frequency must be at most 100000 Hz (the common perf_event_max_sample_rate)"
                .to_string(),
        );
    }
    Ok(frequency)
}

#[derive(Debug, Clone, Args)]
pub struct CpuArgs {
    /// Process ID (TGID) to observe.
    #[arg(long, value_name = "PID", value_parser = parse_pid)]
    pub pid: u32,

    /// Collection duration, for example 10s or 500ms.
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub duration: Duration,

    /// On-CPU sampling frequency in Hz (default 99).
    #[arg(long, value_name = "HZ", default_value_t = 99, value_parser = parse_frequency)]
    pub frequency: u64,

    #[command(flatten)]
    pub format: FormatArg,
}

#[derive(Debug, Clone, Args)]
pub struct IoArgs {
    /// Process ID (TGID) to observe.
    #[arg(long, value_name = "PID", value_parser = parse_pid)]
    pub pid: u32,

    /// Collection duration, for example 10s or 500ms.
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub duration: Duration,

    /// Slow I/O threshold (default 10ms).
    #[arg(long, default_value = "10ms", value_parser = parse_duration)]
    pub threshold: Duration,

    #[command(flatten)]
    pub format: FormatArg,
}

#[derive(Debug, Clone, Args)]
pub struct NetArgs {
    /// Process ID (TGID) to observe.
    #[arg(long, value_name = "PID", value_parser = parse_pid)]
    pub pid: u32,

    /// Collection duration, for example 10s or 500ms.
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub duration: Duration,

    #[command(flatten)]
    pub format: FormatArg,
}

#[derive(Debug, Clone, Args)]
pub struct OffCpuArgs {
    /// Process ID (TGID) to observe.
    #[arg(long, value_name = "PID", value_parser = parse_pid)]
    pub pid: u32,

    /// Collection duration, for example 10s or 500ms.
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub duration: Duration,

    #[command(flatten)]
    pub format: FormatArg,
}

#[derive(Debug, Clone, Args)]
pub struct MemoryArgs {
    /// Process ID (TGID) to observe.
    #[arg(long, value_name = "PID", value_parser = parse_pid)]
    pub pid: u32,

    /// Collection duration, for example 10s or 500ms.
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub duration: Duration,

    #[command(flatten)]
    pub format: FormatArg,
}

#[derive(Debug, Clone, Args)]
pub struct DiagnoseArgs {
    /// Process ID (TGID) to diagnose.
    #[arg(long, value_name = "PID", value_parser = parse_pid)]
    pub pid: u32,

    /// Collection duration, for example 10s or 500ms.
    #[arg(long, default_value = "10s", value_parser = parse_duration)]
    pub duration: Duration,

    /// Print collection progress to stderr.
    ///
    /// Off by default so the command stays quiet for scripts and for
    /// `--format json`. Progress goes to stderr even when it is redirected, so
    /// a captured log keeps the timeline.
    #[arg(long)]
    pub progress: bool,

    #[command(flatten)]
    pub format: FormatArg,
}

fn daemon_output_for(uid: u32, home: Option<&std::ffi::OsStr>) -> std::path::PathBuf {
    if uid == 0 {
        return "/var/lib/rand-fast/incidents".into();
    }
    if let Some(home) = home
        .map(std::path::Path::new)
        .filter(|path| path.is_absolute())
    {
        return home.join(".local/state/rand-fast/incidents");
    }
    std::path::PathBuf::from(format!("/tmp/rand-fast-{uid}/incidents"))
}

fn default_daemon_output() -> std::path::PathBuf {
    daemon_output_for(
        unsafe { libc::geteuid() },
        std::env::var_os("HOME").as_deref(),
    )
}

#[derive(Debug, Clone, Args)]
pub struct DaemonArgs {
    /// Process ID (TGID) to observe.
    #[arg(long, value_name = "PID", value_parser = parse_pid)]
    pub pid: u32,

    /// Collection duration (0 for infinite).
    #[arg(long, default_value = "0s", value_parser = parse_daemon_duration)]
    pub duration: Duration,

    /// How often an interval is recorded into the rolling window.
    ///
    /// Shorter intervals catch a shorter regression and cost proportionally more
    /// of the overhead budget, so this and the window are the two knobs that
    /// decide what the recorder is able to see.
    #[arg(long, default_value = "1s", value_parser = parse_recorder_interval)]
    pub interval: Duration,

    /// How much history the rolling window keeps.
    #[arg(long, default_value = "60s", value_parser = parse_duration)]
    pub window: Duration,

    /// Trigger threshold for scheduler latency p95.
    ///
    /// One of several triggers; the recorder writes an incident when any of
    /// them fires, and the incident names which. `off` disables this one.
    #[arg(long, default_value = "10ms", value_name = "DURATION|off")]
    pub trigger_sched_p95: LatencyThreshold,

    /// Trigger threshold for block I/O latency p99.
    #[arg(long, default_value = "25ms", value_name = "DURATION|off")]
    pub trigger_io_p99: LatencyThreshold,

    /// Trigger threshold for attributed retransmissions in one interval.
    ///
    /// The count covers retransmissions on connections whose socket owner is
    /// proven. When ownership cannot be established for the target (for
    /// example because `/proc/<pid>/fd` is not readable) nothing is measured
    /// and the recorder warns at startup that this trigger cannot fire; pass
    /// `off` to disable it.
    #[arg(long, default_value = "8", value_name = "COUNT|off")]
    pub trigger_retrans: CountThreshold,

    /// Trigger threshold for memory pressure "some", in percent.
    #[arg(long, default_value = "10", value_name = "PERCENT|off")]
    pub trigger_psi_some: PercentThreshold,

    /// Trigger threshold for memory pressure "full", in percent.
    #[arg(long, default_value = "5", value_name = "PERCENT|off")]
    pub trigger_psi_full: PercentThreshold,

    /// Trigger threshold for on-CPU usage, as a percentage of one CPU.
    #[arg(long, default_value = "off", value_name = "PERCENT|off")]
    pub trigger_cpu: PercentThreshold,

    /// Minimum time between written incidents; `0s` writes every firing interval.
    ///
    /// A trigger that stays above its threshold fires on every interval, and
    /// each firing would write a bundle from the same window. That is premature
    /// beats rather than evidence: on a host that is over the line for ten
    /// minutes, dozens of near-identical bundles say nothing more than one.
    /// Intervals inside the cooldown are still recorded and the next bundle's
    /// window contains them, but no bundle is written for them and they are not
    /// counted in `incidents written`; the report counts them as throttled.
    /// Throttling drops duplicate reports, not measurements.
    #[arg(long, default_value = "60s", value_name = "DURATION", value_parser = parse_daemon_duration)]
    pub min_incident_interval: Duration,

    /// Incident output (root: /var/lib/rand-fast/incidents; otherwise: $HOME/.local/state/rand-fast/incidents).
    ///
    /// The path must have trusted owners, no symlinks, and no group/other-writable
    /// output directory. If HOME is unavailable or not absolute, non-root uses
    /// /tmp/rand-fast-UID/incidents. See docs/reference.md for upgrades.
    #[arg(long, default_value_os_t = default_daemon_output())]
    pub output: std::path::PathBuf,

    /// Total size the incident directory is allowed to reach.
    ///
    /// Checked after every incident; eligible old bundles are removed to get
    /// back under it. Legacy and unrelated data are retained and counted. A recorder that runs for days on a machine that keeps
    /// having bad minutes will otherwise fill the disk it is trying to
    /// diagnose, which is the one failure mode a background process must not
    /// have.
    #[arg(long, default_value = "512m", value_name = "BYTES", value_parser = parse_bytes)]
    pub max_disk_bytes: u64,

    /// Keep at most this many incident bundles, oldest removed first.
    ///
    /// A byte cap bounds the disk but not the number of reports: a host that
    /// trips once a minute would hold hundreds of unreadable-size bundles once
    /// each one is small. This bounds the directory itself. Off by default,
    /// because trimming history is a policy the operator has to choose.
    #[arg(long, value_name = "N", value_parser = parse_incident_cap)]
    pub max_incidents: Option<usize>,

    /// Keep the rolling window from the previous run instead of starting empty.
    ///
    /// A recorder restarted after a crash or a deploy is least useful exactly
    /// when it is most needed, which is immediately after whatever made it
    /// restart. Reading the last bundle back means the window still covers the
    /// minutes before the restart.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub restore: bool,

    #[command(flatten)]
    pub format: FormatArg,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_default_output_uses_effective_user_not_cwd_or_root_home() {
        use std::{ffi::OsStr, path::PathBuf};
        assert_eq!(
            daemon_output_for(0, Some(OsStr::new("/home/alice"))),
            PathBuf::from("/var/lib/rand-fast/incidents")
        );
        assert_eq!(
            daemon_output_for(1000, Some(OsStr::new("/home/alice"))),
            PathBuf::from("/home/alice/.local/state/rand-fast/incidents")
        );
        assert_eq!(
            daemon_output_for(1000, None),
            PathBuf::from("/tmp/rand-fast-1000/incidents")
        );
        assert_eq!(
            daemon_output_for(1000, Some(OsStr::new("relative"))),
            PathBuf::from("/tmp/rand-fast-1000/incidents")
        );
    }

    #[test]
    fn daemon_explicit_relative_output_is_not_the_root_default() {
        let cli =
            Cli::try_parse_from(["fast", "daemon", "--pid", "123", "--output", "./incidents"])
                .unwrap();
        let Command::Daemon(args) = cli.command else {
            panic!("expected daemon")
        };
        assert_eq!(args.output, std::path::Path::new("./incidents"));
        assert_eq!(
            daemon_output_for(0, Some(std::ffi::OsStr::new("/home/user"))),
            std::path::Path::new("/var/lib/rand-fast/incidents")
        );
        assert_ne!(args.output, daemon_output_for(0, None));
    }

    #[test]
    fn daemon_explicit_output_overrides_default() {
        let cli =
            Cli::try_parse_from(["fast", "daemon", "--pid", "123", "--output", "/tmp/custom"])
                .unwrap();
        let Command::Daemon(args) = cli.command else {
            panic!("expected daemon")
        };
        assert_eq!(args.output, std::path::Path::new("/tmp/custom"));
    }

    #[test]
    fn diagnose_progress_is_opt_in() {
        let cli = Cli::try_parse_from(["fast", "diagnose", "--pid", "123"]).unwrap();
        let Command::Diagnose(args) = cli.command else {
            panic!("expected diagnose")
        };
        assert!(!args.progress);

        let cli = Cli::try_parse_from(["fast", "diagnose", "--pid", "123", "--progress"]).unwrap();
        let Command::Diagnose(args) = cli.command else {
            panic!("expected diagnose")
        };
        assert!(args.progress);
        // The flag must not disturb the report format or duration parsing.
        assert_eq!(args.duration, Duration::from_secs(10));
        assert_eq!(args.format.format, crate::json::Format::Text);
    }

    #[test]
    fn parses_duration() {
        assert_eq!(parse_duration("10s").unwrap(), Duration::from_secs(10));
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
    }

    #[test]
    fn daemon_accepts_zero_as_its_infinite_default() {
        assert_eq!(parse_daemon_duration("0s").unwrap(), Duration::ZERO);
        assert_eq!(
            parse_daemon_duration("10s").unwrap(),
            Duration::from_secs(10)
        );
        assert!(parse_duration("0s").is_err());

        let cli = Cli::try_parse_from(["fast", "daemon", "--pid", "123"]).unwrap();
        let Command::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };
        assert_eq!(args.duration, Duration::ZERO);

        let cli =
            Cli::try_parse_from(["fast", "daemon", "--pid", "123", "--duration", "0s"]).unwrap();
        let Command::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };
        assert_eq!(args.duration, Duration::ZERO);

        let cli =
            Cli::try_parse_from(["fast", "daemon", "--pid", "123", "--duration", "10s"]).unwrap();
        let Command::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };
        assert_eq!(args.duration, Duration::from_secs(10));
    }

    #[test]
    fn incident_cooldown_defaults_to_a_minute_and_accepts_zero() {
        let cli = Cli::try_parse_from(["fast", "daemon", "--pid", "123"]).unwrap();
        let Command::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };
        assert_eq!(args.min_incident_interval, Duration::from_secs(60));

        let cli = Cli::try_parse_from([
            "fast",
            "daemon",
            "--pid",
            "123",
            "--min-incident-interval",
            "0s",
        ])
        .unwrap();
        let Command::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };
        assert_eq!(args.min_incident_interval, Duration::ZERO);

        assert!(
            Cli::try_parse_from([
                "fast",
                "daemon",
                "--pid",
                "123",
                "--min-incident-interval",
                "soon",
            ])
            .is_err()
        );
    }

    #[test]
    fn daemon_interval_has_a_one_millisecond_floor() {
        let cli =
            Cli::try_parse_from(["fast", "daemon", "--pid", "123", "--interval", "1ms"]).unwrap();
        let Command::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };
        assert_eq!(args.interval, Duration::from_millis(1));

        let error = Cli::try_parse_from(["fast", "daemon", "--pid", "123", "--interval", "100us"])
            .unwrap_err()
            .to_string();
        assert!(error.contains("--interval"), "{error}");
        assert!(error.contains("1ms"), "{error}");

        assert!(parse_recorder_interval("0s").is_err());
        assert!(parse_recorder_interval("999us").is_err());
        assert_eq!(
            parse_recorder_interval("1ms").unwrap(),
            Duration::from_millis(1)
        );
    }

    #[test]
    fn rejects_invalid_duration() {
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("not-a-duration").is_err());
    }

    #[test]
    fn rejects_zero_pid() {
        assert!(parse_pid("0").is_err());
        assert_eq!(parse_pid("1234").unwrap(), 1234);
    }

    #[test]
    fn parses_frequency() {
        assert_eq!(parse_frequency("99").unwrap(), 99);
        assert_eq!(parse_frequency("100000").unwrap(), 100_000);
    }

    #[test]
    fn rejects_invalid_frequency() {
        assert!(parse_frequency("0").is_err());
        assert!(parse_frequency("100001").is_err());
        assert!(parse_frequency("high").is_err());
    }
}
