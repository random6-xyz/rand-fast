# Bug audit

What was checked, what was reproduced, and what was left alone.

The rule for this audit: a candidate is only a bug once a test fails on the
current code. Candidates that could not be made to fail are recorded here, not
"fixed" by guessing. Every entry names the exact site so the next reader can
disagree with the verdict.

## Fixed

### 1. `diagnose` reported swap pressure that never happened

**Site:** `fast/src/scoring.rs` (`memory_rates`, `score_memory`),
`fast/src/diagnose.rs` (`Evidence`, `collect_evidence`, `print_report`).

`memory_rates` rebuilt the memory verdict's input with a hard-coded
`swap_start_kb: 0`. The swap signal is growth over the window
(`Rates::swap_delta_kb`), so zeroing the baseline turned *any* host that was
already using more than 1 MiB of swap before the run into
`Memory pressure` at severity 0.7 for every diagnosis, with the evidence line
claiming "N KiB of new swap over the window". `fast memory` used the real
baseline (`fast/src/memory.rs`, `swap_start_kb: first.swap_kb`) and called the
same process `Idle`. `scoring.rs` documents that the two commands must agree.

**Reproduction:** `scoring::tests::resident_swap_alone_is_not_pressure_here_either`
(set `swap_kb == swap_start_kb == 8 MiB`, assert the verdict is `Idle` and no
`Memory pressure` cause is ranked). Fails before the change, passes after.

**Fix:** `Evidence` carries `swap_start_kb`, `fast diagnose` reads
`memory::read_swap_used_kb()` before collection starts, `memory_rates` uses it,
the text report prints both numbers, and the evidence line states the growth
(`"{n} KiB of new swap ({start} KiB at the start)"`) so a reader can check the
claim. `data.measured.swap_start_kb` is additive, which keeps the v2 JSON rule
(fields may be added, never repurposed).

### 2. Unparsable PSI was published as "available, 0%"

**Site:** `fast/src/memory.rs` (`read_psi`, `parse_avg10`).

`read_psi` set `available: true` as soon as the file could be *read*, then
`parse_avg10` returned `0.0` for a missing or malformed `avg10=` field. The
result was a PSI reading of "available, some 0%, full 0%": the scoring then
treats memory pressure as measured-and-absent, which rules out a cause nobody
measured. This is the same class of defect as the swap bug: a zero that was
never observed.

**Reproduction:** `memory::tests::psi_that_does_not_parse_is_unavailable_not_zero`
(write `some avg10=n/a` / `full avg10=n/a` to a temp file, assert
`!psi.available`). Fails before the change, passes after. The older
`extracts_avg10_from_a_line` asserted the buggy `0.0` for a body with no
`avg10` field; it now expects `None`.

**Fix:** `parse_avg10` returns `Option<f32>`; `read_psi` reports PSI as
available only when both the `some` and `full` lines parsed. Everything that
consumed `available` (`scoring::score_memory`, `daemon::tick`) already treated
`false` as "cannot tell", so they needed no change.

### 3. Listener ownership outlived the listener

**Site:** `fast/src/tcp.rs` (`TcpCollector::seed`,
`TcpCollector::retire_missing`, now `Ownership::reconcile_listeners` and
`Ownership::reconcile_connections`).

Every piece of listener state was accumulated and never reconciled. That made
two wrong attributions possible, in opposite directions:

- `ambiguous_listeners` only gained entries. `read_inventory` recomputes
  `conflicting_listeners` from the namespace table on every reconcile, so a
  conflict that resolved was invisible: the address stayed poisoned in
  `TCP_LISTENERS` and `seeded_listeners` still held the key from before the
  conflict, so the target's own listener record was never written back either.
  `listener_owner()` in `fast-ebpf/src/main.rs` returns `None` for a poison
  record, so every accepted connection on that address stayed unattributed for
  the rest of the run, and `attribution.ambiguous_listeners` stayed inflated.
- `listener_ports` only gained entries as well, and it is what both the seeded
  owner's `role` and the report's `role` field are decided by. After a
  listener on port 5432 closed, a later *outbound* connection to a remote port
  5432 was seeded and reported as `role: server`.

**Reproduction:** `tcp::tests::a_resolved_conflict_attributes_the_listener_again`,
`a_listener_seeded_before_the_conflict_is_poisoned_then_restored`, and
`a_closed_listener_stops_making_later_connections_look_accepted`. The rules
could not be exercised before because they lived inside methods that read and
wrote live eBPF maps; the bookkeeping moved into `Ownership`, which takes an
`Inventory` and returns the map writes as a `MapPlan`, so the breakage is
pinned by plain unit tests.

**Fix:** `Ownership` holds every set that describes the target's current
sockets. `ambiguous_listeners` and `listener_ports` are rebuilt from each
inventory instead of being extended, a poisoned address drops its
`seeded_listeners` entry so it is written again when the conflict clears, and
records for listeners the target no longer holds are removed. A seed the
kernel map refuses is forgotten rather than assumed written, so the next
reconcile retries it. Behaviour is otherwise unchanged: the last inventory
stays in force when procfs cannot be read, a kernel-created owner record is
never overwritten by a seeded one, and an exclusion is counted only when the
key is still in the namespace table.

### 4. A recorder remembered every connection it ever saw

**Site:** `fast/src/tcp.rs` (`Ownership::verified`), used by
`fast/src/daemon.rs`.

`verified` gained one `TcpKey` for every socket in every inventory and never
lost one. The single-shot `net` and `diagnose` reports need that: they publish
a connection the target was seen holding even after it closes, which is what
makes the samples taken while it was held readable. The recorder does not. It
publishes per-interval counts and reads nothing from the set, and it runs for
weeks — so on a server that churns connections it paid memory for every
connection it had ever seen, against the rule stated above `RecorderNetwork`
in `fast/src/daemon.rs`.

**Reproduction:**
`tcp::tests::a_recorder_forgets_a_connection_the_target_released` reconciles a
held connection and then an inventory without it against a `DropWhenReleased`
collector and asserts the key is gone;
`a_single_shot_report_keeps_a_released_connection_verified` pins the old
behaviour for `KeepForReport`. Before the change both modes kept the key, so
the first test fails.

**Fix:** `ClosedConnections` is passed to `TcpCollector::new`.
`KeepForReport` (`net`, `diagnose`) keeps the released connection;
`DropWhenReleased` (`daemon`) retains only the sockets the target holds right
now, so the set is bounded by the live connection count. Listener sockets are
no longer added to `verified` at all: they have no endpoint row to publish,
and their addresses are tracked in `listener_ports` and the listener map.

### 5. `diagnose` divided lifetime fault counts by the collection window

**Site:** `fast/src/diagnose.rs` (`Evidence`, `collect_evidence`,
`fault_rates`, `print_report`), `fast/src/memory.rs` (`ProcFaults::delta`,
`Rates::fault_rates_available`), `fast/src/scoring.rs` (`score_memory`,
`memory_rates`).

`fast diagnose` read `/proc/<pid>/stat` once, after collection, and divided
the process's lifetime minor and major fault counters by the window. On a
long-lived process every run reported the whole lifetime's faults as if they
had happened during the run: ten major faults in a process's life became
`major_faults_per_s: 1.0` for a 10 s window that had none, and
`scoring::score_memory` ranked that as `Memory pressure`, while `fast memory`
(which differences two readings) called the same process `Idle`. A failed
baseline read had the same shape: substituting zero would claim a measured
absence of faults, against the repository's "unavailable is not zero" rule.

**Reproduction:**
`diagnose::audit_tests::diagnose_does_not_turn_lifetime_fault_counts_into_window_rates`
(baseline and end counters equal over a 10 s window: the rates are 0.0 and no
`Memory pressure` cause is ranked) and
`diagnose::audit_tests::memory_and_diagnose_agree_on_the_same_fixture` (the
same two fault readings give the same rates and verdict in both commands).
Both fail before the change (the diagnose rate is the lifetime total over the
window), pass after.
`diagnose::audit_tests::a_failed_fault_read_leaves_the_rates_unavailable`
pins the unavailable case.

**Fix:** `fast diagnose` reads `memory::read_proc_faults(pid)` before
collection starts, beside `swap_start_kb`, reads it again at the end, and
computes both rates from `ProcFaults::delta` over the window. Either read
failing leaves `minor_faults_per_s` and `major_faults_per_s` as `None`: the
JSON emits them as `null` (the v2 convention for an unavailable measurement),
the text report names them unavailable, and `scoring::score_memory` passes
`Rates::fault_rates_available = false` so the shared verdict neither reads
them as zero nor reports churn from them. Field names and meanings are
unchanged, so the change stays additive in v2.

### 6. `incidents show` printed "CPU usage: not measured" for every bundle

**Site:** `fast/src/incident_contract.rs` (`Interval`), `fast/src/daemon.rs`
(`write_incident_documents`), read by `fast/src/incidents.rs`
(`interval_lines`).

`interval_lines` renders the "CPU usage" row from
`manifest.interval.cpu_percent`, but `incident_contract::Interval` had no
such field, so the writer never emitted the key and the
`unwrap_or_else(|| "not measured")` fallback always won. Every bundle read as
"not measured", including a bundle a CPU trigger fired on, which contradicted
itself: `cpu_percent measured 210.50%` under "Triggered by" and
`CPU usage  not measured` under "Interval". `RingEntry::to_json` did emit
`cpu_percent`, but that document only reaches `intervals.json`.

**Reproduction:**
`daemon::tests::audit_manifest_interval_carries_measured_cpu_percent` writes a
bundle whose entry has `cpu_percent: Some(37.5)` and asserts
`manifest["interval"]["cpu_percent"] == 37.5`. Fails before the change with
`left: Null, right: Number(37.5)`, passes after.

**Fix:** `Interval` carries `cpu_percent: Option<f64>` and
`write_incident_documents` sets it from `entry.cpu_percent`. The manifest is
v2 and the field is additive, which the schema rule allows; the reader already
read that key, so it needed no change. An unavailable measurement is `null`,
never zero, and a manifest written before the field existed has no key at all
and still reads "not measured". Pinned by
`incidents::tests::a_measured_cpu_percent_is_shown_and_exported`,
`incidents::tests::unavailable_cpu_accounting_reads_not_measured_not_zero`,
`incidents::tests::an_older_manifest_without_cpu_percent_still_reads_not_measured`,
and
`daemon::tests::unavailable_cpu_accounting_is_null_in_the_manifest_not_zero`.

### 7. The recorder reported userspace queue loss in every later interval

**Site:** `fast/src/daemon.rs` (`RecorderScheduler::on_queue_lost`,
`RecorderIo::on_queue_lost`, `RecorderNetwork::on_queue_lost`,
`tick_with_target_cpu`).

The runtime swaps `StreamLosses.queue` to zero before each snapshot
(`fast/src/runtime.rs`, `collect_stream_losses`), but each handler adds the
swapped value into its own `queue_lost` field and never clears it. The snapshot
functions returned that accumulated field, and `tick_with_target_cpu` treated
it as an interval count (`let queue_lost = current.queue_lost;`) instead of
differencing it against the previous tick like `sched_lost`, `io_lost` and
`net_lost`. After the first drop every later interval republished the same
loss: `queue_lost_events` and `lost_events` stayed inflated, the "flight
recorder lost N events in this interval" warning repeated, and incident bundles
and their diagnosis evidence carried the old counts.

The existing recovery test masked this by zeroing the handler fields by hand
with the comment "The runtime swaps these counters to zero before each
snapshot", which was true of the runtime's atomic and not of the handler's own
field.

**Reproduction:**
`daemon::audit_tests::queue_loss_is_counted_once_not_in_every_later_interval`
drives the real handlers and snapshot functions across four ticks: the interval
with drops reports them once, the next interval reports `(0, 0)` for
`(lost, queue_lost)`, and a later drop reports only the new delta. Fails before
the change, passes after.
`daemon::tests::interval_latency_spike_recovery_empty_and_final_tick` now
exercises the real path without the manual reset.

**Fix:** `tick_with_target_cpu` differences `current.queue_lost` against
`previous.totals.queue_lost`, matching the other cumulative loss counters, and
`Cumulative::queue_lost` documents itself as cumulative. The manual reset and
the misleading comment are gone from the recovery test.

### 8. The diagnosis inside an incident bundle ignored or invented interval measurements

**Site:** `fast/src/daemon.rs` (`RingEntry`, `diagnose_from`,
`tick_with_target_cpu`, `RecorderIo`), `fast/src/diagnose.rs` (`Evidence`),
`fast/src/scoring.rs` (`score_cpu`, `score_io`).

`daemon::diagnose_from` is documented as the same ranking `fast diagnose`
prints, fed with the recorder's own measurements, but three inputs did not
match what the interval measured. `cpu_samples: 0` made `scoring::score_cpu`
return `None` even when `cpu_percent` had been measured from the target's
accounting counters, so a `--trigger-cpu` incident had an empty `causes` list.
`net_samples: entry.retrans` dropped the RTT term whenever no retransmission
happened, so a lossless slow link ranked no cause. `io_slow: 0` reached the
evidence line and printed "0 past the 10000 us threshold" for a count the
recorder never took - the same "a zero that was never observed" class as
entries 1 and 2.

**Reproduction:**
`daemon::audit_tests::incident_diagnosis_scores_cpu_usage_from_accounting`
(`cpu_percent: Some(99.0)` ranked no cause),
`incident_diagnosis_scores_rtt_without_retransmissions`
(`net_rtt_p95_us: Some(50_000)`, `retrans: 0`, `tcp_available: true` ranked no
cause), and `incident_diagnosis_does_not_claim_zero_slow_io_when_p99_is_slow`
(the Disk I/O evidence said `0 past the 10000 us threshold` for a 900 ms p99
over 30 completions). Each fails before the change and passes after.
`incident_diagnosis_with_no_measurements_ranks_nothing` pins that the fix does
not turn an empty interval into a cause.

**Fix:** `Evidence` gains `cpu_available` and `io_slow_available` so
availability is stated rather than inferred from a numeric zero;
`score_cpu` accepts either on-CPU samples or measured accounting usage, and
`score_io` leaves the slow-threshold clause out when the count is unavailable.
`RingEntry` carries two additive v2 interval fields: `io_slow` (counted in
`RecorderIo` against the same 10 ms threshold `fast diagnose` uses) and
`net_rtt_samples` (the interval's attributed RTT samples).
`diagnose_from` feeds `net_samples` the RTT samples plus retransmissions like
`fast diagnose`, and restored intervals written before the fields existed stay
unmeasured (`null`/`None`) instead of zero. Pinned by the reproductions above,
`incident_diagnosis_states_the_measured_slow_io_count`,
`new_interval_measurements_round_trip_and_old_history_stays_unmeasured`,
`scoring::tests::cpu_usage_measured_from_accounting_ranks_without_samples`,
and `scoring::tests::unmeasured_slow_io_count_is_left_out_of_the_evidence`.
### 9. The daemon JSON report disagreed with the text report

**Site:** `fast/src/json_payloads.rs` (`daemon_json`), `fast/src/daemon.rs` (`run`).

`daemon_json` left `output_dir` empty, compared the process peak RSS against
`BUDGET_RECORDING_BYTES` even though that budget excludes the fixed program and
loader cost, took `tcp_available`/`tcp_reason` from the oldest ring entry, and
`run` passed `args.min_incident_interval` instead of `effective_cooldown(&args)`.
A run with restored history could therefore report stale TCP attribution, always
claim `within_memory_budget: false` and an empty output directory, and report a
cooldown longer than the window that actually applied, contradicting the text
report from the same run.

**Reproduction:**
`daemon::daemon_json_tests::daemon_json_reports_the_output_directory`,
`daemon_json_memory_budget_excludes_the_fixed_cost`,
`daemon_json_reports_tcp_availability_from_the_latest_interval`, and
`daemon_json_reports_the_effective_cooldown`. Each fails before the change: the
output directory is `""`, a 20 MiB peak with an 18 MiB fixed cost is reported
outside the 4 MiB recording budget, the oldest interval's TCP state wins over
the newest, and the configured cooldown is reported when it is clamped to the
window.

**Fix:** `run` passes `args.output`, `after_object_rss` (so `daemon_json`
compares `peak - fixed` against `BUDGET_RECORDING_BYTES`, matching the text
report) and the effective cooldown; `daemon_json` reads TCP availability from
`ring.entries().next_back()`. Field names and meanings are unchanged.

### 10. The incident reader counted what it was not showing

**Site:** `fast/src/incidents.rs` (`Selection`, `select`, `list_text`,
`list_document`), `fast/src/incidents.rs` (`summary`),
`docs/operations.md`.

`select` counted every unreadable bundle in `selection.unreadable` and,
without `--since`, also pushed it into `shown`. `list_text` printed a row
for the bundle and then turned `selection.unreadable` into
`Not shown: N unreadable`, so one report claimed the bundle was both shown and
not shown. With `--since` the bundle really is excluded and the note was
right, so the sentence depended on a flag. `docs/operations.md` described the
note rather than what the code did.

`summary --since` mixed two sets: `bundles` was `scan.incidents.len()` (the
whole directory) while `readable`, `complete` and `incomplete` were
window-scoped and `unreadable` was `selection.unreadable`, so
`readable + unreadable != bundles` whenever an older readable bundle fell
outside the window.

**Reproduction:**
`incidents::tests::audit_list_text_does_not_call_a_shown_bundle_not_shown`
builds a directory with one readable and one unreadable bundle; without
`--since` the text listed the unreadable row and still printed
`Not shown: 1 unreadable`, and
`incidents::tests::audit_list_json_counts_match_the_listed_bundles` pinned
the JSON counts. `fast/tests/audit_summary_counts.rs::audit_summary_counts_add_up_with_since`
runs `incidents summary --since 5m` on one old readable, one recent readable
and one unreadable bundle: the text line said `Bundles: 3 (1 readable, 1
unreadable)` and the JSON `counts` could not describe the window. Both fail
before the change, pass after.

**Fix:** `list` counts only unreadable bundles that were not shown for the
`Not shown` note (`unreadable_shown` and `excluded_unreadable` in the
additive v3 fields; `unreadable_count` still counts every unreadable bundle
in the directory). A shown unreadable bundle is listed as `unreadable` with
its reason and is not claimed to be left out. `summary` keeps
`counts.bundles` as the directory total and adds the additive
`counts.window_bundles` (`readable + unreadable`); the text line prints
both so the window counts add up. `docs/operations.md` and
`docs/reference.md` now describe the behaviour rather than the old note.

### 11. The first interval was discarded yet counted as recorded

**Site:** `fast/src/daemon.rs` (`PreviousTick::primed`,
`tick_with_target_cpu`), `fast/src/json_payloads.rs` (`daemon_json`).

The first tick took a prime branch that stored `previous.totals`,
`previous.target_cpu` and `previous.at`, set `*ticks = 1` and returned before
the ring push and before `triggers.evaluate`. Scheduler p95, block I/O p99,
retransmissions and PSI for the first `--interval` were measured and thrown
away, so a `--duration 1s --interval 1s` run recorded nothing in the ring while
the report claimed `Intervals recorded: 1` and JSON `intervals: 1`. After two
ticks the JSON reported `intervals: 2` while the ring held one entry. Only
process CPU usage needs a previous accounting reading to make a percentage;
the rest of the interval needed no baseline beyond the zero the collection
counters start at.

**Reproduction:**
`daemon::first_interval_tests::first_interval_is_recorded_and_checked_by_triggers`
drives one tick (the whole of a `--duration 1s --interval 1s` run) with a hot
scheduler p95 and asserts the ring has one entry, its `cpu_percent` is `None`,
the scheduler trigger fired and an incident was written. Fails before the
change (ring entry count 0).
`daemon::first_interval_tests::daemon_json_intervals_matches_recorded_ring_entries`
drives two ticks and asserts JSON `intervals` equals the ring entry count;
fails before the change with `left: 2 right: 1` because the discarded prime
tick was counted. The issue's evidence named these under `audit_tests` and
`audit_tests3`; they live in `first_interval_tests` here because those module
names collided with other work.

**Fix:** the prime branch and `PreviousTick::primed` are gone, so every tick
appends its interval to the ring and evaluates triggers on it; `ticks` is
incremented only where an entry is pushed. Cumulative counters difference
against the zero baseline on the first interval, and `cpu_percent` stays
`None` because `interval_cpu_percent` has no previous accounting sample. A
trigger can now fire on the first interval (t=1s instead of t=2s); cooldown
and restore behaviour are unchanged because `last_written_at` still starts
empty per run and restored entries keep their timeline offset. Existing tests
updated to the new semantics: the priming assertions in
`tick_baseline_and_missing_read_recovery_reach_ring_and_triggers`,
`interval_latency_spike_recovery_empty_and_final_tick`,
`failed_incident_writes_are_disabled_without_losing_interval_state`,
`tick_records_all_stream_loss_deltas_and_restores_them`,
`queue_loss_is_counted_once_not_in_every_later_interval`,
`cooldown_throttles_duplicate_bundles_but_keeps_the_intervals` and
`zero_cooldown_writes_every_firing_interval` now expect the first interval to
be recorded (and the cooldown tests to throttle one more interval after it
writes the first bundle). `docs/reference.md` documents what the first
interval carries and that CPU usage is unavailable, not zero.

### 12. The incident reader printed multi-line JSON unlike every other command

**Site:** `fast/src/incidents.rs` (`print_json`, `export_json`).

`docs/reference.md` promises that every command accepts `--format json` and
emits a single-line report, and every other command serializes through
`json::Envelope::to_line` for line-delimited consumers. The incident reader
used `serde_json::to_string_pretty` for `list`, `show`, `summary` and `export`,
so `incidents.* --format json` produced an indented multi-line document and
broke a consumer that reads one JSON document per line.

**Reproduction:**
`fast/tests/audit_json_line.rs::audit_incidents_json_output_is_a_single_line`
writes one bundle and runs `incidents list`, `show`, `summary` and
`export --format json`, asserting each stdout is one line. Fails before the
change on the multi-line documents, passes after.

**Fix:** `print_json` and `export_json` serialize the reader document with
`serde_json::to_string`, one line plus the trailing newline. The v3 schema is
unchanged, and `show` and `export` still embed the bundle's documents; their
values are unchanged, though the reader's single-line serialization does not
preserve the documents' original indentation. `tools/qemu-smoke.sh` greps the
compact form. Field names and meanings are unchanged.

### 13. The recorder ring covered less than its window for a sub-millisecond interval

**Site:** `fast/src/daemon.rs` (`Ring::new`), `fast/src/cli.rs`
(`DaemonArgs::interval`, `parse_recorder_interval`), `docs/reference.md`.

`Ring::new` sized the recorder's ring from `--interval` but clamped the
interval to one millisecond for that calculation
(`1.0 / interval.as_secs_f64().max(0.001)`). The parser accepted any positive
duration, so `--window 1s --interval 100us` built a 1000-entry ring covering
100 ms while the text report, the JSON report's `window_s`, and the manifest's
`ring_window_s` all claimed a 1 s window. The ring silently held less history
than it claimed.

**Reproduction:**
`daemon::ring_window_tests::ring_covers_its_window_for_a_sub_millisecond_interval`
builds a ring for a 1 s window at a 100 us interval and expects 10000 entries
(fails with 1000 before the clamp is removed), and
`cli::tests::daemon_interval_has_a_one_millisecond_floor` checks that
`--interval 100us` is refused with the 1 ms floor named in the error.
`daemon::ring_window_tests::reported_window_matches_what_the_ring_holds`
asserts the report's `window_s` and `ring_entries` agree with the ring and
that the capacity covers the window.

**Fix:** `Ring::new` sizes from the exact interval (with an assertion that the
interval is positive), so its capacity always covers the window it reports.
Removing the clamp alone would let a tiny interval request an unbounded
allocation, so `--interval` is parsed with a 1 ms floor:
`parse_recorder_interval` refuses shorter values with an error naming the
limit, and `docs/reference.md` documents the floor and the
`ceil(window / interval)` capacity. Existing 1 s and 100 ms ring behaviour is
unchanged.

### 14. `incidents show` rendered a missing interval field as zero

**Site:** `fast/src/incidents.rs` (`interval_lines`, `number`,
`read_manifest`, `resolve`).

`interval_lines` read the interval's counts and percentiles through `number()`,
which is `Value::as_u64().unwrap_or_default()`, and through
`unwrap_or_default()` for `recorder_cpu_pct`. A key the interval never carried
therefore printed as a measured zero: a manifest whose `interval` is `{}` — or
a truncated interval — reported "scheduler p95 0 µs", "block I/O p99 0 µs",
"connects 0 (0 failed)" and "recorder cost 0.00% CPU, 0 B", against the
reader's own rule that a measurement that was not recorded is shown as absent.
`read_manifest` also stored `manifest["interval"]` whatever its shape, so a
manifest whose `interval` was a string or an array still read as a complete
bundle.

**Reproduction:**
`incidents::tests::audit_a_missing_interval_field_is_absent_not_zero` (a bundle
whose `interval` is `{}`; asserts every row reads "not measured" and that no
row's value contains a digit) and
`incidents::tests::a_manifest_interval_that_is_not_an_object_is_damage_not_a_report`
(`interval` set to a string; asserts the scan records the damage and `resolve`
refuses the bundle). Both fail before the change — the first with
`left: "0 µs", right: "not measured"` — and pass after.

**Fix:** every row of `interval_lines` now goes through optional helpers, as
`net_rtt_p95_us`, `psi_*` and `retrans` already did: new `optional_count` and
`optional_pair` helpers, `optional_micros` for the latency rows, and explicit
"CPU not measured" / "memory not measured" wording for the recorder cost row.
`number()` is gone. A recorded zero still prints as zero, pinned by
`incidents::tests::a_recorded_zero_in_an_interval_still_prints_as_zero`, and a
single missing key leaves its neighbours recorded, pinned by
`incidents::tests::an_interval_missing_one_field_reads_not_measured_for_that_row_only`.
`read_manifest` treats an `interval` that is present but not an object as
damage (`manifest.json: interval is not a JSON object`), and `resolve` counts
the scan's damage as well as the documents', so `show` and `export` refuse such
a bundle by name instead of rendering it. The v3 report fields, the embedded
bundle documents and `docs/reference.md`'s interval description are updated
accordingly.

### 15. TCP role was decided by the remote port

**Site:** `fast/src/tcp.rs` (`Ownership::reconcile_connections`),
`fast/src/json_payloads.rs` (`network_json`), `fast-ebpf/src/main.rs`
(`listener_owner`).

`listener_ports` holds the local ports the target listens on, and a `TcpKey`
carries the local port in `sport` and the remote port in `dport`
(`tcp_ownership::parse_net_table` builds
`TcpKey::new(family, local_addr, sport, remote_addr, dport)`, and
`ListenKey.port` is the listener's `sport`). Every role decision compared
the remote port instead: the seeded owner's role and `listener_port` in
`Ownership::reconcile_connections`, the report's `role` field in
`network_json`, and both the exact and wildcard candidates in
`listener_owner`. An accepted connection (local port = the listening port,
remote port = the peer's ephemeral port) was therefore published as
`role: client` with `listener_port: 0`, and an outbound connection to a
remote port the target listens on was published as `role: server`. On the
kernel side the lookup missed accepted connections and the wildcard candidate
matched any socket whose *remote* port equalled a port the target listens on, so
another process's outbound connection to that port was written into
`TCP_OWNERS` with the target's tgid and `TCP_ROLE_SERVER`; its RTT
samples and retransmissions were added to the target's totals and the
recorder's `--trigger-retrans` could fire on it.

**Reproduction:**
`tcp::tests::audit_an_accepted_connection_is_recognised_by_its_local_port`
(listener on 5432 plus an accepted connection `sport=5432, dport=50000`)
fails before the change with `left: 1 (TCP_ROLE_CLIENT) right: 2
(TCP_ROLE_SERVER)`, and
`tcp::tests::audit_an_outbound_connection_to_a_port_the_target_listens_on_is_a_client`
(listener on 5432 plus an outbound connection `sport=40000, dport=5432`)
fails with `left: 2 right: 1`. The older
`tcp::tests::an_accepted_connection_is_a_server_while_the_listener_is_held`
passed only because it modelled the accepted socket backwards
(`connection(50000, 5432, ...)`, local 50000, remote 5432), so it now uses
`connection(5432, 50000, ...)` and pins the server role on the local port.
The eBPF lookup has no host test (`fast-ebpf` has `test = false` and
the function dereferences the map); `tools/qemu-smoke.sh`'s tcp-ownership
scenario pins it.

**Fix:** every comparison uses the local port: `socket.key.sport` in
`Ownership::reconcile_connections` for both the role and `listener_port`,
`endpoint.key.sport` in `network_json`, and `port: key.sport` in both
`listener_owner` candidates with `listener_port: key.sport` on the returned
owner. `listener_port` still means the port the connection was accepted on;
with the fix it is the local port.

### 16. `fast cpu` and `fast diagnose` reported CPU usage as a share of the machine

**Site:** `fast/src/cpu.rs` (`CpuStats::cpu_percent`, `read_system_ticks`).

`cpu_percent` divided the target's CPU tick delta by the delta of `/proc/stat`'s
aggregate `cpu ` line, which sums every online CPU. Every consumer documents
the number as a percentage of one CPU: `json_payloads.rs` (`usage_pct`),
`scoring.rs` (`CPU_BUSY_SHARE`, the "of one CPU" evidence line),
`docs/reference.md` (`--trigger-cpu`) and `daemon::interval_cpu_percent`,
which divides by `hz` and elapsed wall time. On an N-CPU host the two scales
differ by N: a process pegging one core reported 8.3% on a 12-CPU host,
`score_cpu` ranked CPU contention at 0.09, `fast cpu`'s `p > 80.0` saturation
branch was unreachable, and the recorder and diagnosis disagreed about the
same process.

**Reproduction:**
`cpu::tests::audit_cpu_usage_is_a_percentage_of_one_cpu` feeds synthetic
`/proc/stat` snapshots for 1, 2 and 12 CPUs where one core burns 100 ticks at
hz = 100 (the aggregate line grows by `hz * ncpu`, the process by `hz`); before
the change the percentage was `100 / ncpu` instead of `100.0`.
`cpu::tests::two_cores_report_two_hundred_percent` pins the multithreaded
value, `cpu::tests::unreadable_proc_stat_leaves_usage_absent_not_zero` pins
the absent reading, and
`scoring::tests::cpu_usage_beyond_a_full_core_is_clamped_at_saturation` pins
the ramp clamp. `cpu::tests::cpu_percent_calc` previously asserted the
machine-share arithmetic and now asserts that 100 ticks over one CPU's 100
ticks is 100%, its documented meaning.

**Fix:** `/proc/stat` is read as the aggregate total plus the count of per-CPU
lines (`cpu0`, `cpu1`, ...), and the denominator is the aggregate delta
divided by that CPU count — one CPU's worth of ticks over the window, computed
from the delta so snapshot rounding does not leak into the ratio.
`CpuStats::cpu_percent` divides by that one-CPU delta, so a full core is 100%
at any CPU count and two cores are 200%; an unreadable or per-CPU-line-less
`/proc/stat` still leaves the reading absent, not zero. `fast cpu`'s report
says "of one CPU" and prints ticks per CPU, its saturation line and
`score_cpu` now see the documented one-CPU share, and a busy one-core target's
severity rises by the CPU count until the ramp saturates at one full core as
`score_cpu`'s comment says, while the evidence line still prints the measured
one-CPU percentage (196.8%, not a clamped 100.0%) with the severity clamped.
The `cpu-saturation` scenario's `cpu_percent` floor is raised from 5 to 50 in
`tools/scenarios.json` (regenerated `tools/scenarios.sh`) so the QEMU gate
checks the one-CPU scale; the idle control's ceiling of 20 stays, because a
sleeper waking every 50 ms still uses a small fraction of one core. On the
one-CPU scale the multi-worker `lock-contention` and `block-io` fixtures also
saturate the CPU signal (the guest measured 190.6% and 145.9% of one CPU), so
the QEMU ranking check and those two scenarios now require the futex or disk
cause to be measured and ranked, allowing CPU contention to lead, instead of
requiring the old machine-share top-1 order.

### 17. The QEMU gate tooling was weaker than it documents

**Site:** `tools/check-qemu-results.sh` (`require`, option parsing),
`tools/qemu-run.sh` (header, `--help`, `stage_iproute2_tool`).

Three defects and one piece of dead staging:

- `require()` is a fixed-string substring grep, and the kernel check required
  `"guest: kernel $kernel"`. Any expected version that was a prefix of the
  booted release passed: with `guest: kernel 6.12.115` in the log,
  `--kernel 6.12` reported `PASS (6.12, 1 scenario(s), tcg)` (exit 0), although
  `docs/development.md` promises the wrong kernel version fails the job.
- `tools/qemu-run.sh --help` printed `sed -n '2,25p' "$0"` of a 31-line
  header, dropping `SKIP_BUILD`, `ACCEL`, `QEMU_SMOKE_CASE` and the
  exit-status line, and the header still claimed "the intentionally disabled
  TCP programs are not attached" even though `check_tcp_ownership` attaches
  them and the auditor fails the cell on any `SKIP`.
  `tools/test-qemu-run.sh` only asserted exit 0.
- `tools/check-qemu-results.sh` read every option value as `$2` under
  `set -u`, so `sh tools/check-qemu-results.sh --log` died with
  `tools/check-qemu-results.sh: 23: 2: parameter not set` (exit 2) instead of
  the usage message.
- `tools/qemu-run.sh` staged `ss` and its libraries into every initramfs for
  a "kernel RTT cross-check" that `tools/qemu-smoke.sh` never performs (no
  `ss` anywhere in it), and promised a skip the auditor now rejects.

**Reproduction:** `tools/test-qemu-ci.sh` runs the audit with `--kernel 6.12`
against a `guest: kernel 6.12.115` log (expected to fail with
`missing:kernel=6.12`), and invokes each option with no value (expected exit
2, the option name, the usage block and no `parameter not set`).
`tools/test-qemu-run.sh` asserts `--help` prints every documented option and
`Exit status:`, does not claim the TCP programs are unattached, and does not
mention the `ss` staging. All four cases fail before the change.

**Fix:** the kernel requirement uses a whole-line fixed match (`grep -Fxq` on
a CR-stripped log, since the serial console can emit CRLF); both scripts print
their leading comment block through a `usage()` helper, so the header cannot be
truncated and `--help` no longer leaks `set -u` or the variable assignments; a
missing option value prints `check-qemu-results: <option> requires a value`
plus the usage block on stderr and exits 2; the `ss` staging function, its
call and its comment are removed from `tools/qemu-run.sh` (`tools/qemu-smoke.sh`
never used `ss`, so the check was never implemented).

### 18. `fast io` reported a lifetime or fabricated zero rchar/wchar

**Site:** `fast/src/io.rs` (`read_proc_io`, `io_delta`, `run`),
`fast/src/json_payloads.rs` (`IoJson`).

`run` took the baseline as `read_proc_io(pid).unwrap_or((0, 0))` and the end
reading as `read_proc_io(pid).unwrap_or((rchar_start, wchar_start))`, then
subtracted the two. Both fallbacks produce a number where no measurement was
taken. A failed baseline read made the delta the process's whole-lifetime
counter, reported as the window's I/O; a failed end read, or a `/proc/<pid>/io`
without `rchar:`/`wchar:` lines (a kernel built without
`CONFIG_TASK_IO_ACCOUNTING` prints neither), made the delta zero, and the
report printed "rchar: 0 bytes". `read_proc_io` also parsed an unparsable
value as zero. `json_payloads.rs` documents both fields as bytes "over the
window", and the rule this audit applies is that a measurement that was not
taken is unavailable, never zero.

**Reproduction:** `io::tests::io_delta_requires_both_readings_and_both_keys`
(a failed baseline, a failed end read, a missing key, equal readings and a
decreasing counter), `io::tests::proc_io_parsing_keeps_absent_keys_absent`,
`io::tests::unavailable_proc_io_counters_are_named_in_the_text_report` and
`json_payloads::tests::undifferenced_proc_io_counters_are_null_not_zero`.
The old fallbacks were inside `run`, which needs an eBPF load to reach, so
the differencing is now a helper the tests can call.

**Fix:** `read_proc_io` returns a `ProcIo` whose `rchar`/`wchar` are
`Option<u64>`, and `io_delta` yields a counter only when neither reading
failed and both carried the key; `run` keeps each reading as
`Option<ProcIo>`. `IoJson`'s `rchar_bytes` and `wchar_bytes` are
`Option<u64>` and serialize as `null` when unavailable, and the text report
prints `unavailable`. A zero the kernel recorded stays `0`, and a decrease
still saturates at zero. `fast diagnose` does not read `/proc/<pid>/io`, so
`fast io` was the only caller. `docs/reference.md` now states that the two
fields can be `null` and why.

### 19. A preempted thread was recorded as an off-CPU wait

**Site:** `fast-ebpf/src/main.rs` (`try_sched_switch`), `fast-common/src/lib.rs`
(`SCHED_NO_STATE`, `scheduler_state_is_wait`), `docs/reference.md`.

`try_sched_switch` guarded the off-CPU record with `else if prev_state != 0`,
and its comment claimed `prev_state` is 0 when the task was merely preempted.
On every supported kernel the `sched_switch` payload's `prev_state` comes from
`__trace_sched_switch_state`, which returns `TASK_REPORT_MAX` (`0x100`, i.e.
`(TASK_REPORT + 1) << 1`) for a preemption (`include/trace/events/sched.h`,
`include/linux/sched.h`). `0x100` is neither 0 nor an exit state
(`scheduler_state_is_exiting(0x100)` is false), so a preempted target thread
took the wait branch: a `bpf_get_stackid` capture and an `OFFCPU_START` entry
with `reason = OFFCPU_REASON_UNKNOWN` were written for a task that was only
preempted. If that thread was then woken while still runnable
(`ttwu_runnable` → `trace_sched_wakeup`), `try_sched_wakeup` turned the stale
entry into an `OffCpuEvent` whose `wait_ns` is the time since preemption and
whose reason is `unknown`, which `fast off-cpu` counted in its wait totals and
percentiles. Each preemption also wrote into the shared non-LRU
`STACK_TRACES` map.

**Reproduction:** the guard lives in the BPF program (`fast-ebpf` has
`test = false` and the branch needs a real scheduler), so the rule it encodes
moved into `fast-common`. `scheduler_no_state_is_not_classified_as_an_off_cpu_wait`
asserts that 0 and `0x100` are not waits — the old `prev_state != 0` guard
accepted `0x100`, so a test of the old guard fails on it — while
`scheduler_blocked_state_is_classified_as_an_off_cpu_wait` and
`scheduler_exit_state_is_not_classified_as_a_wait` pin that real blocked
states still count and exit states do not. The eBPF side is pinned by the
QEMU guest gate.

**Fix:** `fast-common` gains `SCHED_NO_STATE` (0x100, the value
`__trace_sched_switch_state` reports for a preemption) and
`scheduler_state_is_wait(state)`, which masks the no-state value off
(`state & (SCHED_NO_STATE - 1) != 0`) and rejects the exit states, so both 0
and 0x100 are skipped. `try_sched_switch` calls it in place of
`prev_state != 0` and its comment now says what the tracepoint actually
reports. `offcpu_reason_from_state` and the scheduler-latency program in the
same file do not read `prev_state` and are unchanged.
`docs/reference.md` states which `prev_state` values count as a wait.

### 20. CPU contention outranked the cause it was a consequence of

**Site:** `fast/src/scoring.rs` (`score_cpu`, `named_wait_share`),
`tools/qemu-smoke.sh` (`check_diagnose_ranking`), `tools/scenarios.json`
(`block-io`, `lock-contention`).

Since entry 16 made CPU usage a percentage of one CPU, `score_cpu` saturates at
one full core. A multi-threaded process that burns a core while blocked on a
futex or a disk request therefore reached severity 1.0 on the CPU signal and
outranked the cause it was a consequence of: the guest ranked `CPU contention`
at 50.1% ahead of `Lock contention` at 47.4% on `lock-hog` (94% of 53.6 s of
off-CPU time on a futex over 48357 waits), and on `block-io` CPU contention
tied Disk I/O at 49.6% and won the alphabetical tie-break. PR #139 accepted
that by relaxing the assertions instead of the scoring. `score_cpu`'s own
comment says the opposite: "CPU time is a consequence of every other cause as
much as it is a cause of its own: sixteen threads fighting over a futex burn
CPU between their waits, and a process that spends most of its life blocked is
not 'CPU bound' just because it used a whole core while it had the chance."

**Reproduction:**
`scoring::tests::a_futex_convoy_ranks_lock_above_cpu_contention` (190.6% of
one CPU plus 94% of off-CPU time on a futex) ranked CPU contention first before
the change, and
`scoring::tests::a_block_io_bound_process_ranks_disk_above_cpu_contention`
(145.9% of one CPU plus 90% of off-CPU time waiting on I/O) ranked CPU
contention first on the tie-break. Both pass after it.

**Fix:** `named_wait_share` sums the off-CPU ratios attributed to a named
blocking cause (futex, disk, socket, page). `score_cpu` keeps the honest
one-CPU measurement and its one-core saturation, but multiplies its severity by
`1 - named_wait_share` once `offcpu_samples` reaches the same
`MIN_WAIT_SAMPLES` floor the wait signals use: a process whose off-CPU time is
mostly a named wait is on CPU because of that wait. Unexplained sleep is not a
named cause and does not discount CPU, and a single off-CPU sample is not a
measurement (`scoring::tests::unexplained_sleep_does_not_discount_cpu`,
`scoring::tests::a_single_offcpu_sample_does_not_discount_cpu`). The evidence
line states the discount so the severity is not mistaken for the raw ramp. A
process blocked on nothing, including one using two cores, still ranks CPU
contention first (`scoring::tests::two_cores_with_no_waits_still_rank_cpu_contention_first`),
and the recorder's diagnosis carries no off-CPU samples, so daemon rankings are
unchanged. The strict guest expectations PR #139 relaxed are restored:
`check_diagnose_ranking` again requires `Lock contention` first, and the
`block-io` and `lock-contention` scenarios again declare `top1`
(`tools/scenarios.sh` regenerated).

### 21. The systemd unit dropped the capability that reads another user's descriptors, and ran a binary nothing installed

**Site:** `contrib/systemd/rand-fast@.service` (`CapabilityBoundingSet=`,
`ExecStart=`), `docs/operations.md` (`Under systemd`), `README.md` (`Install a
release`), `tools/package-release.sh`.

Two defects in one unit file, neither observable on the audit host, which has
no root and no systemd; both follow from the unit text, the capability rules
and the documented install steps.

`CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_SYS_ADMIN CAP_SYS_RESOURCE` is
an allowlist, not an addition (`systemd.exec(5)`): root inside the unit holds
those four and nothing else, so `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` are
gone. Listing `/proc/<pid>/fd` passes procfs's ptrace check
(`ptrace_may_access`), which a uid 0 process whose bounding set drops
`CAP_SYS_PTRACE` fails exactly as any other user would;
`tcp_ownership::read_socket_inodes` (`fast/src/tcp_ownership.rs:199-217`)
therefore returned `cannot list /proc/<pid>/fd: Permission denied`,
`read_inventory` became unavailable, no connection was attributed, and
`daemon::unavailable_trigger_warning` (`fast/src/daemon.rs:1046-1056`) warned
at startup that `--trigger-retrans ... cannot fire`. Supervising a non-root
service is the normal case for this unit, so the shipped set broke the
behaviour `docs/operations.md` promises ("leaves every trigger at its default,
so a burst of attributed retransmissions writes an incident") and the
README's read-access requirement.

`ExecStart=/usr/local/bin/fast` named a path nothing installs: the release
archive extracts a bare `fast` into `rand-fast-<version>/` and a source build
leaves `target/release/fast`. Following the systemd section literally left the
unit pointing at a missing binary, so it died with status 203/EXEC.

**Reproduction:** `tools/test-systemd-unit.sh` (new host check, step 15 of
`tools/verify.sh`). It reads the binary out of `ExecStart=`, requires an
install command in `docs/operations.md` and `README.md` that installs `fast`
there with mode 0755, requires `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` in
the bounding set, forbids the capabilities the recorder never uses, and
requires every granted capability to be explained in the unit's comments and
in the operations guide together with the outcome of a refused read. On the
pre-fix tree it fails with `CapabilityBoundingSet is missing CAP_SYS_PTRACE`,
`... CAP_DAC_READ_SEARCH` and `the unit does not explain CAP_BPF in a comment`;
it passes after the change.

**Fix:** the bounding set becomes
`CAP_BPF CAP_PERFMON CAP_SYS_ADMIN CAP_SYS_RESOURCE CAP_SYS_PTRACE CAP_DAC_READ_SEARCH`,
with a comment in the unit naming what each one is for: the first two load the
eBPF object and open perf events on kernel 5.8+, `CAP_SYS_ADMIN` does the
same on older kernels, `CAP_SYS_RESOURCE` raises `RLIMIT_MEMLOCK` (which aya
asks for), and the last two are what reading another user's `/proc` tables
needs. Nothing else is added. `ExecStart` keeps `/usr/local/bin/fast`, the
canonical location for a locally installed binary that the read commands in
both documents already assume, and the documented procedure now installs it
there: `sudo install -D -m 0755 fast /usr/local/bin/fast` in
`docs/operations.md` and `README.md`. `tools/package-release.sh` ships
`rand-fast@.service` next to the binary so the archive's install step works
too. `docs/operations.md` gains a table of the six capabilities and their
reasons, states that listing another user's descriptors needs
`CAP_SYS_PTRACE`, states what happens when a read is refused (TCP reported
unavailable with the reason, no attribution, no retransmission count, the
startup warning naming `--trigger-retrans`, the other collectors unaffected)
and two troubleshooting entries for the refusal and for 203/EXEC.

### 22. `diagnose` ranked a Network cause from TCP measurements it published as null

**Site:** `fast/src/diagnose.rs` (`collect_evidence`), `fast/src/scoring.rs`
(`score_network`).

When TCP attribution is unavailable, `collect_evidence` still filled
`net_samples`, `retransmissions`, `net_rtt_p95_us` and
`net_connect_p95_us` from `NetStats`, and `diagnose_json`
(`fast/src/json_payloads.rs`) nulled them for publication, so the document said
the TCP measurements were not taken. The ranking ran on the unmodified evidence
and `score_network` gated the RTT term on `net_samples > 0` rather than on
`tcp_available`, and the connect term on the value alone. The kernel keeps
recording RTT samples for connections the target may not own, and
`retain_verified` keeps a row the target *created* even when its descriptor
table cannot corroborate it, so `fast diagnose` ranked a Network cause from
numbers the same report printed as null - and `docs/reference.md` says the
ranking "then falls back to independently measured off-CPU socket waits".
With no off-CPU samples the evidence line read `0% of 0 us off-CPU waiting on a
socket; TCP measurements unavailable (no ownership evidence)` beside a ranked
Network cause at 100%.

**Reproduction:**
`diagnose::audit_network_findings::audit_unavailable_tcp_does_not_rank_network_from_nulled_measurements`
hands `collect_evidence` a report whose attribution is unavailable
(`network::NetReport::for_test_without_ownership`, added test-only) while its
counters hold an RTT sample, two retransmissions and a completed handshake.
Before the change it fails on the first assertion,
`net_samples: left 3, right 0`, and the evidence scores a Network cause; after
it the fields are empty, no cause is ranked and the document keeps them null.
`scoring::tests::unavailable_tcp_is_not_scored_even_with_stale_values`, which
only set `retrans_ratio` (a field the scorer does not read) and therefore
passed on the broken code, now carries stale RTT, connect, rate and sample
values: it fails before the change with
`[Diagnosis { cause: "Network", confidence: 100.0, ... }]`.
`diagnose::audit_network_findings::audit_unavailable_tcp_still_ranks_measured_socket_waits_and_names_the_signal`
pins the fallback the change must not remove.

**Fix:** `collect_evidence` gates every TCP-derived field on `net.available`:
`net_samples` and `retransmissions` are zero, `net_rtt_p95_us` and
`net_connect_p95_us` are `None` (`retrans_per_second` already was), so the
evidence `fast diagnose` ranks is exactly the evidence it publishes.
`score_network` gates the three TCP terms on `evidence.tcp_available` as well,
matching its own contract that an unavailable signal contributes nothing, so a
`RingEntry` restored from interval history cannot rank a nulled measurement
either. The off-CPU socket-wait term is measured independently of attribution
and is unchanged, and `describe_network` still names the unavailable TCP signal,
so `docs/reference.md`'s fallback keeps working. Field names and meanings are
unchanged; the JSON nulling in `diagnose_json` stays as a guard for evidence
built by hand.

### 23. Off-CPU wait-reason totals double-counted when one stack carried two coarse reasons

**Site:** `fast/src/offcpu.rs` (`WaitStack`, `record_with`,
`refine_stack_reason`, `refine_reasons`).

`record_with` incremented `by_reason` for every event but kept only the
last coarse reason on the stack. `refine_stack_reason` then subtracted the
stack's whole sample count and total time from that one bucket and added it
to the refined bucket. A stack that saw both an interruptible
(`OFFCPU_REASON_WAIT`) and an uninterruptible (`OFFCPU_REASON_IO`) wait, or
several failed stack captures under the same negative id, left the earlier
bucket behind. The reason totals then exceeded `total_ns()` and the reported
shares could exceed 100%. Both `fast off-cpu` and `fast diagnose` run
`refine_reasons`, so both could publish the inflated totals.

**Reproduction:**
`offcpu::tests::audit_refining_a_stack_with_mixed_coarse_reasons_keeps_reason_totals_equal_to_the_total`
(1000 ns `WAIT` and 2000 ns `IO` on stack 7, refined to futex) reported
`Futex 3000 + Wait 1000 = 4000` against a total of 3000 before the change and
passes after it.

**Fix:** `WaitStack` keeps its own coarse-reason buckets. Refining a stack
moves each bucket from the coarse reason it was counted under to its refined
reason, so every wait is subtracted from exactly where it was added and the
reason totals always sum to `total_ns()`. The frames are applied per coarse
bucket, so an unresolved stack keeps an interruptible wait as `sleep` and an
I/O wait as `disk I/O` instead of collapsing both into the last one
(`offcpu::tests::refining_a_mixed_stack_without_a_named_frame_keeps_each_coarse_bucket`).
The stack's single displayed reason is the refined reason with the most time.

### 25. `fast memory` reported the window's peak swap as the swap in use

**Site:** `fast/src/memory.rs` (`print_report`, `Rates::swap_kb`),
`fast/src/json_payloads.rs` (`MemoryJson::swap_bytes`, `memory_json`).

`Rates::swap_kb` is `max(first.swap_kb, last.swap_kb)`, the high-water mark
that `Rates::swap_delta_kb` subtracts the window baseline from. Both reports
published it as the current usage: the JSON field is documented as "Swap in use
at the end of the window" and the text row says "swap used". A window that
started with 8 MiB of swap resident and freed it reported 8192 KiB in use when
2048 KiB was left, and the JSON carried 8388608 bytes.

**Reproduction:**
`json_payloads::tests::memory_json_reports_swap_in_use_at_the_end_not_the_window_peak`
(`swap_kb: 8192` as the window maximum, `last.swap_kb: 2048`) fails before the
change with `left: 8388608, right: 2097152`, and
`memory::tests::swap_row_reports_the_end_reading_not_the_window_peak` prints
"swap used: 8192 KiB" for the same window. Both pass after it.

**Fix:** `memory_json` emits `last.swap_kb * 1024`, and the text row prints
`last.swap_kb`. The maximum stays only where it is input, in
`swap_delta_kb`, so the verdict and the growth signal the scoring reads are
unchanged; `Rates::swap_kb`'s comment now says so, because the name invites
exactly this mistake. No field was added or renamed, so the JSON document stays
v2-compatible.

## Not reproduced

### 24. Daemon restore and rotation accounting

Checked `Restored`/`restore_ring` and `daemon_storage::rotate_with`.

- `restore_ring` rebases `previous_at` to the newest restored interval and
  keeps only entries inside the window; `Ring::push` then enforces the count
  cap, so a restored timeline cannot exceed the window it claims to cover.
  Pinned by `daemon::tests` around `restore_ring` (window survives a restart,
  restored entries carry no `fired` state, so a restart cannot re-announce an
  incident already written).
- `rotate_with` removes by count before bytes, never removes `current`, keeps
  unreadable/unrecognized data rather than deleting what it cannot classify,
  and stops the byte pass at any entry it failed to measure, reporting the cap
  as unknown. Pinned by
  `daemon_storage::tests::count_cap_never_removes_the_current_bundle`,
  `byte_and_count_caps_apply_together`, and
  `rotation_failure_and_unreadable_unrelated_data_leave_cap_unknown`.

No failing test was produced. The count cap skipping `current` is deliberate:
the bundle being written is the one the reader came for.

### 25. TCP ownership attribution

Checked `tcp_ownership::parse_net_table` / `parse_endpoint` /
`read_inventory`, and `tcp::Ownership::reconcile`.

- Column offsets are pinned by `tcp_ownership::tests::decodes_ipv4_addresses_in_the_order_the_kernel_prints_them`
  and `decodes_ipv6_addresses_word_by_word` (which also asserts the
  `retrnsmt` column decodes to 3 for the fixture row, so the retransmission
  field is not off by one).
- A socket with no descriptor (`TIME_WAIT`, `CLOSE`, inode 0) never enters the
  held set, and a listener address bound twice is reported as ambiguous instead
  of attributed to one process.
- Retirement only counts an exclusion when a record was actually removed and
  the key is still in the namespace table, so a plain close is not reported as
  "the target handed this socket away"
  (`tcp::tests::retiring_a_connection_counts_only_exclusions_still_in_the_namespace`).

No further failing test was produced. The ownership rules are now unit-tested
against hand-built inventories and exercised end to end by
`tools/qemu-smoke.sh`'s tcp-ownership scenario; what remains untested here is
the eBPF side of the same rules.

**Known risk, fixed:** `verified` (`fast/src/tcp.rs`) gained one key per
socket seen by any reconcile and was never pruned. Keeping a closed connection
is deliberate for a bounded diagnosis, whose report publishes what was measured
while the target held it, but a long-running `fast daemon` grew the set without
limit. It is bounded now; see entry 4.

## Verification

```bash
cargo test --offline --workspace
cargo clippy --offline --workspace --all-targets -- -D warnings
```
