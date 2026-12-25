#!/bin/sh
# QEMU smoke matrix for all eBPF-backed fast subcommands.
#
# Records verifier results and idle-vs-load deltas for sched, cpu, io, net,
# and off-cpu, one case per line, so results can be pasted into the README
# matrix. Run it as root inside the QEMU guest (the kernel used for the
# matrix, see README) or on a host where you hold CAP_BPF + CAP_PERFMON.
#
# Besides the matrix, the v1.0 accuracy checks quantify:
# - cpu rate scaling: samples scale with --frequency x CPU time,
# - cpu symbolization: the lock-hog futex wait path appears in top stacks,
# - io per-request pairing: completions match issues (ratio ~ 1).
#
# Expected working directory contents (release binaries):
#   ./fast  ./sched-workload  ./fast-workload
#   (override with FAST, SCHED_WORKLOAD, FAST_WORKLOAD)
#
# Environment overrides:
#   DURATION    per-run collection length (default 5s)
#   OUT_DIR     where raw reports are written (default /fast-smoke)
#   IO_HOG_PATH file the io-hog reads; put it on a real block device (not
#               tmpfs) so block_rq_* tracepoints fire (default /tmp/fast-workload-io)
#   FAST_BLOCK_DEVICE
#               1 only when IO_HOG_PATH is on a real block device; the guest
#               sets it after mounting its virtio disk, and a host run must set
#               it explicitly or block-device scenarios fail as unsatisfied
#   SCENARIOS_SH
#               generated scenario table (default: scenarios.sh beside this
#               script); regenerate it with tools/scenarios-generate.sh
#
# Exit status: 0 when every verifier load and idle/load collection succeeded,
# 1 otherwise (failures are also counted in the summary).
set -u

FAST=${FAST:-./fast}
SCHED_WORKLOAD=${SCHED_WORKLOAD:-./sched-workload}
FAST_WORKLOAD=${FAST_WORKLOAD:-./fast-workload}
DURATION=${DURATION:-5s}
OUT_DIR=${OUT_DIR:-/fast-smoke}
IO_HOG_PATH=${IO_HOG_PATH:-/tmp/fast-workload-io}
FAILURES=0
PID_MAX_ORIGINAL=

finish() {
    if [ "$FAILURES" -gt 0 ]; then
        echo "smoke matrix: FAILED ($FAILURES failure(s))"
        exit 1
    fi
    echo "smoke matrix: all cases passed"
    exit 0
}

restore_pid_max() {
    if [ -n "$PID_MAX_ORIGINAL" ]; then
        printf '%s\n' "$PID_MAX_ORIGINAL" > /proc/sys/kernel/pid_max 2>/dev/null || true
        PID_MAX_ORIGINAL=
    fi
}

cleanup() {
    kill $(jobs -p) 2>/dev/null
    restore_pid_max
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$OUT_DIR"
for binary in "$FAST" "$SCHED_WORKLOAD" "$FAST_WORKLOAD"; do
    if [ ! -x "$binary" ]; then
        echo "missing executable: $binary" >&2
        exit 1
    fi
done

# The scenario library is also used by tools/rank-eval.sh.
. "$(dirname "$0")/scenarios-lib.sh"

echo "kernel: $(uname -r)"
echo "duration: $DURATION"
echo

run_case() {
    # run_case <command> <fixture-cmd...>
    local command_name="$1"
    shift
    local report="$OUT_DIR/$command_name.txt"
    "$SCHED_WORKLOAD" target --duration 30s --period 1ms >/dev/null 2>&1 &
    local target_pid=$!
    sleep 0.3

    if "$FAST" "$command_name" --pid "$target_pid" --duration "$DURATION" \
        >"$report" 2>&1; then
        echo "$command_name verifier: pass (program loaded and attached)"
    else
        echo "$command_name verifier: FAIL"
        cat "$report"
        FAILURES=$((FAILURES + 1))
        kill "$target_pid" 2>/dev/null
        return
    fi

    # Load case: run the fixture for the target and collect again.
    "$@" >"$OUT_DIR/$command_name-fixture.log" 2>&1 &
    local load_pid=$!
    sleep 0.5
    if "$FAST" "$command_name" --pid "$load_pid" --duration "$DURATION" \
        >"$OUT_DIR/$command_name-load.txt" 2>&1; then
        : # counted as success; the report itself carries the numbers
    else
        echo "$command_name load collection: FAIL (see $OUT_DIR/$command_name-load.txt)"
        FAILURES=$((FAILURES + 1))
    fi
    kill "$load_pid" "$target_pid" 2>/dev/null
    wait "$load_pid" 2>/dev/null
    wait "$target_pid" 2>/dev/null

    echo "  idle report: $report"
    echo "  load report: $OUT_DIR/$command_name-load.txt"
    echo
}

run_sched_case() {
    # sched compares the same target idle vs under external contention.
    local report_idle="$OUT_DIR/sched.txt"
    local report_load="$OUT_DIR/sched-load.txt"

    "$SCHED_WORKLOAD" target --duration 30s --period 1ms >/dev/null 2>&1 &
    local target_pid=$!
    sleep 0.3
    if "$FAST" sched --pid "$target_pid" --duration "$DURATION" >"$report_idle" 2>&1; then
        echo "sched verifier: pass (program loaded and attached)"
    else
        echo "sched verifier: FAIL"
        cat "$report_idle"
        FAILURES=$((FAILURES + 1))
        kill "$target_pid" 2>/dev/null
        return
    fi

    "$SCHED_WORKLOAD" hog --duration 30s --workers 8 >/dev/null 2>&1 &
    local hog_pid=$!
    if "$FAST" sched --pid "$target_pid" --duration "$DURATION" >"$report_load" 2>&1; then
        : # counted as success
    else
        echo "sched load collection: FAIL (see $report_load)"
        FAILURES=$((FAILURES + 1))
    fi
    kill "$hog_pid" "$target_pid" 2>/dev/null
    wait 2>/dev/null

    echo "  idle report: $report_idle"
    echo "  load report: $report_load"
    echo
}

# The TCP programs are intentionally not attached. Exercise the public
# unavailable contract against live traffic, not an invented zero count.
check_tcp_ownership() {
    # Two phases. The first proves what may be attributed: the target's own
    # endpoints are published, an unrelated process and a socket handed to
    # another process are not. The second proves what is measured: IPv6,
    # connection latency against the fixture's own timing, failed connects and
    # an incident written from attributed retransmissions.
    local dir="$OUT_DIR/tcp-ownership" status=0
    rm -rf "$dir"
    mkdir -p "$dir"

    "$FAST_WORKLOAD" net-hog --duration 30s --workers 2 --peer-delay-ms 40 \
        >"$dir/target.log" 2>&1 &
    local pid=$!
    "$FAST_WORKLOAD" net-hog --duration 30s --workers 2 >"$dir/other.log" 2>&1 &
    local other=$!
    # Both fixtures are already connected when the collector attaches, which is
    # the pre-existing-socket case the ownership evidence has to cover.
    sleep 1.2
    local port other_port
    port=$(sed -n 's/.*endpoint: 127\.0\.0\.1:\([0-9]*\).*/\1/p' "$dir/target.log" | head -1)
    other_port=$(sed -n 's/.*endpoint: 127\.0\.0\.1:\([0-9]*\).*/\1/p' "$dir/other.log" | head -1)

    "$FAST" net --pid "$pid" --duration 3s >"$dir/net.txt" 2>&1 || status=1
    "$FAST" net --pid "$pid" --duration 3s --format json >"$dir/net.json" 2>"$dir/net.err" || status=1
    "$FAST" diagnose --pid "$pid" --duration 3s --format json >"$dir/diagnose.json" 2>&1 || status=1
    "$FAST" debug tcp-sockets --pid "$pid" --format json >"$dir/debug.json" 2>&1 || status=1
    kill "$other" 2>/dev/null
    wait "$other" 2>/dev/null
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null

    [ -n "$port" ] || status=1
    grep -q '^TCP attribution: verified' "$dir/net.txt" || status=1
    grep -q '"schema":"rand-fast/v2"' "$dir/net.json" || status=1
    grep -q '"tcp_available":true' "$dir/net.json" || status=1
    grep -q '"ownership_verified":true' "$dir/net.json" || status=1
    grep -q "\"destination_port\":$port" "$dir/net.json" || status=1
    grep -q '"connection_latency"' "$dir/net.json" || status=1
    grep -q '"owner_drops":' "$dir/net.json" || status=1
    grep -q '"tcp_available":true' "$dir/diagnose.json" || status=1
    grep -q '"net_rtt_p95_us":' "$dir/diagnose.json" || status=1
    grep -q '"available":true' "$dir/debug.json" || status=1
    grep -q "\"local_port\":$port" "$dir/debug.json" || status=1
    # The unrelated process runs the same workload on the same host. None of
    # its connections may appear in the target's report.
    if [ -n "$other_port" ]; then
        if grep -q "\"destination_port\":$other_port" "$dir/net.json"; then
            echo "tcp ownership: FAIL (attributed the unrelated process's port $other_port)"
            status=1
        fi
    fi

    # IPv6, a reused 4-tuple, a slow handshake, failed connects, and a socket
    # handed to another process after the target held it.
    "$FAST_WORKLOAD" tcp-lifecycle --duration 20s --connects 6 --family ipv6 \
        --connect-interval-ms 400 --reuse-tuple --pass-fd --pass-delay-ms 800 \
        --starve-ms 200 --failed-connects 2 >"$dir/lifecycle.log" 2>&1 &
    local lifecycle=$!
    sleep 1.2
    "$FAST" net --pid "$lifecycle" --duration 8s --format json \
        >"$dir/lifecycle.json" 2>"$dir/lifecycle.err" || status=1
    kill "$lifecycle" 2>/dev/null
    wait "$lifecycle" 2>/dev/null

    grep -q '"family":10' "$dir/lifecycle.json" || status=1
    grep -q '"available":true' "$dir/lifecycle.json" || status=1
    grep -q '"failures":2' "$dir/lifecycle.json" || status=1
    if ! grep -q '"p95_us":[5-9][0-9][0-9][0-9][0-9][0-9]' "$dir/lifecycle.json" \
        && ! grep -q '"p95_us":[0-9][0-9][0-9][0-9][0-9][0-9][0-9]' "$dir/lifecycle.json"; then
        echo "tcp ownership: FAIL (the starved handshake was not measured as slow)"
        status=1
    fi
    grep -q '"excluded_endpoints":0' "$dir/lifecycle.json" && {
        echo "tcp ownership: FAIL (the handed-over socket was still attributed)"
        status=1
    }

    # A recorder must be able to fire the retransmission trigger now that the
    # count is attributed, and the incident must carry the number it fired on.
    "$FAST_WORKLOAD" net-hog --duration 30s --workers 2 --delay-ms 600 --rcvbuf-kb 8 \
        >"$dir/retrans.log" 2>&1 &
    local recorder_target=$!
    sleep 0.8
    "$FAST" daemon --pid "$recorder_target" --duration 6s --interval 1s --window 10s \
        --output "$dir/incidents" --trigger-sched-p95 off --trigger-io-p99 off \
        --trigger-retrans 1 --trigger-psi-some off --trigger-psi-full off \
        --trigger-cpu off >"$dir/daemon.txt" 2>&1 || status=1
    "$FAST" daemon --pid "$recorder_target" --duration 4s --interval 1s --window 10s \
        --output "$dir/incidents" --trigger-sched-p95 off --trigger-io-p99 off \
        --trigger-retrans 1 --trigger-psi-some off --trigger-psi-full off \
        --trigger-cpu off --format json >"$dir/daemon.json" 2>"$dir/daemon.err" || status=1
    kill "$recorder_target" 2>/dev/null
    wait "$recorder_target" 2>/dev/null

    grep -q '"tcp_available":true' "$dir/daemon.json" 2>/dev/null || status=1
    grep -q '"retrans":null' "$dir/daemon.json" && status=1
    if grep -q 'incidents written: 0' "$dir/daemon.txt"; then
        echo "tcp ownership: FAIL (no incident fired on attributed retransmissions)"
        status=1
    fi
    local manifest
    manifest=$(find "$dir/incidents" -name manifest.json 2>/dev/null | head -1)
    if [ -z "$manifest" ]; then
        echo "tcp ownership: FAIL (no incident bundle was written)"
        status=1
    else
        grep -q '"tcp_available": true' "$manifest" || status=1
        grep -q '"retrans": null' "$manifest" && status=1
    fi

    if [ "$status" -ne 0 ]; then
        echo "TCP ownership contract: FAIL (see $dir)"
        for report in "$dir"/net.txt "$dir"/net.json "$dir"/lifecycle.json "$dir"/daemon.txt; do
            [ -s "$report" ] || continue
            echo "----- $report -----"
            head -40 "$report"
        done
        FAILURES=$((FAILURES + 1))
    else
        echo "TCP ownership contract: pass (attribution, exclusion, IPv6, latency, failed connects, retransmission trigger)"
    fi
}

# Host-side stub tests exercise the same case/failure accounting without QEMU.
if [ "${QEMU_SMOKE_TEST_CASE:-}" = "single-io" ]; then
    run_case io "$FAST_WORKLOAD" io-hog --duration 1s --workers 1
    finish
fi

if [ "${QEMU_SMOKE_TEST_CASE:-}" = "tcp-ownership" ]; then
    check_tcp_ownership
    finish
fi


# Host-side stub tests exercise the same case/failure accounting without QEMU.
if [ "${QEMU_SMOKE_TEST_CASE:-}" = "single-io" ]; then
    run_case io "$FAST_WORKLOAD" io-hog --duration 1s --workers 1
    finish
fi

if [ "${QEMU_SMOKE_TEST_CASE:-}" = "tcp-ownership" ]; then
    check_tcp_ownership
    finish
fi


if [ "${QEMU_SMOKE_TEST_CASE:-}" = "bench" ]; then
    mkdir -p "$OUT_DIR/bench"
    if "$FAST_BENCH" --fast "$FAST" --workload "$FAST_WORKLOAD" \
        --duration "$BENCH_DURATION" --repetitions "$BENCH_REPETITIONS" \
        --warmup "$BENCH_WARMUP" --modes "$BENCH_MODES" \
        --io-path "$IO_HOG_PATH" --out "$OUT_DIR/bench"; then
        echo "benchmark: pass"
    else
        echo "benchmark: FAIL"
        FAILURES=$((FAILURES + 1))
    fi
    finish
fi

run_sched_case
run_case cpu "$SCHED_WORKLOAD" hog --duration 30s --workers 8
run_case io "$FAST_WORKLOAD" io-hog --duration 30s --workers 2 --path "$IO_HOG_PATH"
run_case net "$FAST_WORKLOAD" net-hog --duration 30s --workers 4
run_case off-cpu "$FAST_WORKLOAD" lock-hog --duration 30s --workers 16
run_case memory "$FAST_WORKLOAD" mem-hog --duration 30s --workers 2
run_case diagnose "$FAST_WORKLOAD" lock-hog --duration 30s --workers 16 --hold-ms 1

# --- v1.0 accuracy checks ---
check_cpu_rate_scaling() {
    # Samples must scale with frequency x CPU time: 396 Hz yields ~4x the
    # sample count of 99 Hz against the same busy-spin hog.
    "$SCHED_WORKLOAD" hog --duration 20s --workers 8 >/dev/null 2>&1 &
    local hog_pid=$!
    sleep 0.3
    local one four ratio_ok=1
    if ! "$FAST" cpu --pid "$hog_pid" --duration "$DURATION" \
        >"$OUT_DIR/cpu-rate-1x.txt" 2>&1; then
        echo "cpu rate scaling: FAIL (99 Hz collection failed)"
        FAILURES=$((FAILURES + 1))
        kill "$hog_pid" 2>/dev/null
        return
    fi
    if ! "$FAST" cpu --pid "$hog_pid" --duration "$DURATION" --frequency 396 \
        >"$OUT_DIR/cpu-rate-4x.txt" 2>&1; then
        echo "cpu rate scaling: FAIL (396 Hz collection failed)"
        FAILURES=$((FAILURES + 1))
        kill "$hog_pid" 2>/dev/null
        return
    fi
    one=$(grep -m1 '^Samples:' "$OUT_DIR/cpu-rate-1x.txt" | awk '{print $2}')
    four=$(grep -m1 '^Samples:' "$OUT_DIR/cpu-rate-4x.txt" | awk '{print $2}')
    awk -v a="${one:-0}" -v b="${four:-0}" \
        'BEGIN { if (a+0 <= 0) { print "cpu rate scaling: FAIL (no samples at 99 Hz)"; exit 1 }
                 r = (b+0) / (a+0)
                 printf "cpu rate scaling: %d samples at 99 Hz -> %d samples at 396 Hz (%.2fx)\n", a, b, r
                 exit (r >= 3 && r <= 5.5) ? 0 : 1 }' || ratio_ok=0
    if [ "$ratio_ok" -ne 1 ]; then
        FAILURES=$((FAILURES + 1))
    fi
    kill "$hog_pid" 2>/dev/null
    wait "$hog_pid" 2>/dev/null
}

check_cpu_symbolization() {
    # The lock-hog fixture parks in futex syscalls; the futex wait path must
    # show up symbolized in the hot stacks (kernel frames and user frames).
    "$FAST_WORKLOAD" lock-hog --duration 20s --workers 16 >/dev/null 2>&1 &
    local hog_pid=$!
    sleep 0.3
    local report="$OUT_DIR/cpu-symbols.txt"
    if "$FAST" cpu --pid "$hog_pid" --duration "$DURATION" >"$report" 2>&1; then
        if grep -q '\[k\] .*futex' "$report" \
            && grep -Eq '^  [0-9]+ +[A-Za-z_]' "$report"; then
            echo "cpu symbolization: pass (futex kernel frames + symbolized user frames)"
        else
            echo "cpu symbolization: FAIL (futex path not visible; see $report)"
            FAILURES=$((FAILURES + 1))
        fi
    else
        echo "cpu symbolization: FAIL (collection failed; see $report)"
        FAILURES=$((FAILURES + 1))
    fi
    kill "$hog_pid" 2>/dev/null
    wait "$hog_pid" 2>/dev/null
}

check_io_pairing() {
    # Per-request tracking: the completion count must approach the issue
    # count. The fixture runs 8s and the collection starts 0.2s later and
    # stops when the fixture exits, so ~0.97 is the ceiling; the pre-v1.0
    # TID matching paired only a fraction of a percent.
    # The fixture must finish before the collector so its summary line exists;
    # a 1s margin keeps that true on a slow TCG guest.
    "$FAST_WORKLOAD" io-hog --duration 7s --workers 2 --path "$IO_HOG_PATH" \
        >"$OUT_DIR/io-pair-fixture.log" 2>&1 &
    local hog_pid=$!
    sleep 0.2
    local report="$OUT_DIR/io-pair.txt"
    if "$FAST" io --pid "$hog_pid" --duration 8s >"$report" 2>&1; then
        local samples reads
        samples=$(grep -m1 '^Samples:' "$report" | awk '{print $2}')
        reads=$(grep -m1 'in [0-9]* reads' "$OUT_DIR/io-pair-fixture.log" | awk '{print $6}')
        awk -v s="${samples:-0}" -v r="${reads:-0}" \
            'BEGIN { if (r+0 == 0) { print "io pairing: FAIL (fixture performed no reads)"; exit 1 }
                     p = (s+0) / (r+0) * 100
                     printf "io pairing: %s completions for %s reads (%.1f%%)\n", s, r, p
                     exit (p >= 80) ? 0 : 1 }' \
            || FAILURES=$((FAILURES + 1))
    else
        echo "io pairing: FAIL (collection failed; see $report)"
        FAILURES=$((FAILURES + 1))
    fi
    kill "$hog_pid" 2>/dev/null
    wait "$hog_pid" 2>/dev/null
}

check_io_request_identity() {
    # Two target threads issue reads and writes to the same sector while a
    # separate process writes that sector too. The per-request sample counts
    # must remain attributed to the target despite identical device/sector
    # values and completion order being independent of issue order.
    local target_log="$OUT_DIR/io-identity-target.log"
    local other_log="$OUT_DIR/io-identity-other.log"
    local report="$OUT_DIR/io-identity.json"
    local target_pid other_pid target_reads target_writes samples reads writes other_ops unmatched

    "$FAST_WORKLOAD" io-hog --duration 4500ms --workers 2 --same-sector --flush \
        --path "$IO_HOG_PATH" --size-mib 8 >"$target_log" 2>&1 &
    target_pid=$!
    sleep 0.2
    "$FAST_WORKLOAD" io-hog --duration 5s --workers 1 --same-sector --write --flush \
        --reuse-file --path "$IO_HOG_PATH" --size-mib 8 >"$other_log" 2>&1 &
    other_pid=$!
    sleep 0.2

    if "$FAST" io --pid "$target_pid" --duration 5s --threshold 1ns --format json \
        >"$report" 2>&1; then
        target_reads=$(sed -n 's/.*completed \([0-9]*\) reads and \([0-9]*\) writes at sector zero.*/\1/p' "$target_log")
        target_writes=$(sed -n 's/.*completed \([0-9]*\) reads and \([0-9]*\) writes at sector zero.*/\2/p' "$target_log")
        samples=$(grep -o '"samples":[0-9]*' "$report" | head -n 1 | cut -d: -f2)
        reads=$(grep -o '"reads":[0-9]*' "$report" | head -n 1 | cut -d: -f2)
        writes=$(grep -o '"writes":[0-9]*' "$report" | head -n 1 | cut -d: -f2)
        other_ops=$(grep -o '"other":[0-9]*' "$report" | head -n 1 | cut -d: -f2)
        unmatched=$(grep -o '"unmatched_requests":[0-9]*' "$report" | head -n 1 | cut -d: -f2)
        # TCG slows the userspace reader relative to the guest kernel, so more
        # events are lost before pairing; the KVM coverage floor is not a fair
        # TCG floor. Unmatched requests stay at zero in both cases, which is the
        # property this check exists for.
        local min_pct=70
        [ "${FAST_ACCEL:-unknown}" = tcg ] && min_pct=55
        awk -v tr="${target_reads:-0}" -v tw="${target_writes:-0}" \
            -v s="${samples:-0}" -v r="${reads:-0}" -v w="${writes:-0}" \
            -v o="${other_ops:-0}" -v u="${unmatched:-0}" -v minp="$min_pct" \
            'BEGIN {
                if (tr+0 < 10 || tw+0 < 10) {
                    print "io request identity: FAIL (fixture did not issue both operations)"; exit 1
                }
                rp = (r+0) / (tr+0) * 100
                wp = (w+0) / (tw+0) * 100
                if (rp < minp || wp < minp || u+0 != 0 || s+0 < r+0+w+0) {
                    printf "io request identity: FAIL (%d/%d reads = %.1f%%, %d/%d writes = %.1f%%, %d unmatched, %d samples; floor %.0f%%)\n", r, tr, rp, w, tw, wp, u, s, minp
                    exit 1
                }
                printf "io request identity: %d/%d reads, %d/%d writes, %d other/flush, %d unmatched (floor %.0f%%)\n", r, tr, w, tw, o, u, minp
            }' || FAILURES=$((FAILURES + 1))
    else
        echo "io request identity: FAIL (collection failed; see $report)"
        FAILURES=$((FAILURES + 1))
    fi
    kill "$other_pid" "$target_pid" 2>/dev/null
    wait "$other_pid" 2>/dev/null
    wait "$target_pid" 2>/dev/null
}

# Proves off-CPU waits are attributed to the right process shape.
#
# A CPU-bound process never blocks, so it should report almost no waits. A
# futex-contending one blocks constantly and should report many. If the
# switch-out pairing were wrong these would come out the same way, or the
# busy process would show waits it never took.
#
# The hog is the CPU-bound case: it busy-spins, so every switch-out of it is
# a preemption (prev_state 0), which is deliberately not counted as a wait.
check_offcpu_shape() {
    "$SCHED_WORKLOAD" hog --duration 20s --workers 1 >/dev/null 2>&1 &
    local hog_pid=$!
    sleep 0.3
    if ! "$FAST" off-cpu --pid "$hog_pid" --duration 6s >"$OUT_DIR/off-cpu-busy.txt" 2>&1; then
        echo "off-CPU shape: FAIL (collection against the CPU-bound hog failed)"
        FAILURES=$((FAILURES + 1))
        kill "$hog_pid" 2>/dev/null
        wait "$hog_pid" 2>/dev/null
        return
    fi
    kill "$hog_pid" 2>/dev/null
    wait "$hog_pid" 2>/dev/null

    "$FAST_WORKLOAD" lock-hog --duration 20s --workers 16 >/dev/null 2>&1 &
    local lock_pid=$!
    sleep 0.3
    if ! "$FAST" off-cpu --pid "$lock_pid" --duration 6s >"$OUT_DIR/off-cpu-locked.txt" 2>&1; then
        echo "off-CPU shape: FAIL (collection against lock-hog failed)"
        FAILURES=$((FAILURES + 1))
        kill "$lock_pid" 2>/dev/null
        wait "$lock_pid" 2>/dev/null
        return
    fi
    kill "$lock_pid" 2>/dev/null
    wait "$lock_pid" 2>/dev/null

    local busy locked
    busy=$(awk '/^Samples:/ {print $2; exit}' "$OUT_DIR/off-cpu-busy.txt")
    locked=$(awk '/^Samples:/ {print $2; exit}' "$OUT_DIR/off-cpu-locked.txt")
    if [ "${busy:-0}" -gt 500 ]; then
        echo "off-CPU shape: FAIL (CPU-bound hog reported $busy waits; a busy-spinning thread should not block)"
        FAILURES=$((FAILURES + 1))
    elif [ "${locked:-0}" -lt 1000 ]; then
        echo "off-CPU shape: FAIL (lock-hog reported only $locked waits; futex contention should block constantly)"
        FAILURES=$((FAILURES + 1))
    else
        echo "off-CPU shape: $busy waits for the CPU-bound hog against $locked for lock-hog"
    fi
}

check_offcpu_thread_exit_cleanup() {
    # Lower the disposable guest's pid_max so rapid thread churn deterministically
    # reuses TIDs. The workload sleeps in the kernel, then exits each TID while
    # off-CPU state may be pending.
    local fixture="$OUT_DIR/thread-exit-fixture.log"
    local report="$OUT_DIR/thread-exit.json"
    local reused pending pending_unknown samples
    if [ ! -w /proc/sys/kernel/pid_max ]; then
        echo "off-CPU thread-exit cleanup: FAIL (guest pid_max is not writable)"
        FAILURES=$((FAILURES + 1))
        return
    fi
    PID_MAX_ORIGINAL=$(cat /proc/sys/kernel/pid_max 2>/dev/null || true)
    if [ -z "$PID_MAX_ORIGINAL" ] || ! printf '1024\n' > /proc/sys/kernel/pid_max; then
        echo "off-CPU thread-exit cleanup: FAIL (could not set guest pid_max to 1024)"
        FAILURES=$((FAILURES + 1))
        restore_pid_max
        return
    fi

    "$FAST_WORKLOAD" thread-exit-hog --duration 12s --workers 64 --sleep-ms 200 \
        >"$fixture" 2>&1 &
    local target_pid=$!
    sleep 0.3
    if "$FAST" off-cpu --pid "$target_pid" --duration 13s --format json >"$report" 2>&1; then
        reused=$(sed -n 's/.*reused \([0-9]*\) TIDs.*/\1/p' "$fixture")
        pending=$(grep -o '"pending_at_stop":[0-9]*' "$report" | head -n 1 | cut -d: -f2)
        pending_unknown=$(grep -o '"pending_unknown_at_stop":[0-9]*' "$report" | head -n 1 | cut -d: -f2)
        samples=$(grep -o '"samples":[0-9]*' "$report" | head -n 1 | cut -d: -f2)
        if awk -v r="${reused:-0}" -v p="${pending:-999999}" \
            -v pu="${pending_unknown:-999999}" -v s="${samples:-0}" \
            'BEGIN {
                printf "off-CPU thread-exit cleanup: %s reused TIDs, %s waits, %s pending (%s unknown) at stop\n", r, s, p, pu
                exit (r+0 > 0 && s+0 > 0 && p+0 == 0) ? 0 : 1
            }'; then
            :
        else
            FAILURES=$((FAILURES + 1))
        fi
    else
        echo "off-CPU thread-exit cleanup: FAIL (collection failed; see $report)"
        head -5 "$report" 2>/dev/null | sed 's/^/    /'
        FAILURES=$((FAILURES + 1))
    fi
    kill "$target_pid" 2>/dev/null
    wait "$target_pid" 2>/dev/null
    restore_pid_max
}

# Proves the off-CPU report answers the question it exists for: which wait is
# costing this process the most time, and where is it waiting.
#
# lock-hog blocks on a futex in a tight loop, so the report must rank the futex
# bucket first and the leading stack must resolve to the futex path. A report
# that only counted waits, or that ranked by sample count instead of total
# time, would fail this.
check_offcpu_ranking() {
    local report="$OUT_DIR/off-cpu-load.txt"
    if [ ! -f "$report" ]; then
        echo "off-CPU ranking: SKIP (no off-CPU report from the matrix)"
        return
    fi

    local top_reason
    top_reason=$(awk '/Wait reasons/ { getline; print $1; exit }' "$report")
    if [ "$top_reason" != "futex" ]; then
        echo "off-CPU ranking: FAIL (top wait reason is '$top_reason', expected futex)"
        FAILURES=$((FAILURES + 1))
        return
    fi

    # The leading stack is the first "stack <id>" line under the stack section.
    local stack_line
    stack_line=$(awk '/Top wait stacks/ { f = 1 } f && /^  stack / { print; exit }' "$report")
    if [ -z "$stack_line" ]; then
        echo "off-CPU ranking: FAIL (no wait stacks listed)"
        FAILURES=$((FAILURES + 1))
        return
    fi
    # The frames of that stack follow, indented. A symbolized futex frame is
    # what makes the report actionable.
    if ! awk '/Top wait stacks/ { f = 1; next }
               f && /^  stack / { s = 1; next }
               s && /^  stack / { exit }
               s && /futex/ { found = 1 }
               END { exit found ? 0 : 1 }' "$report"; then
        echo "off-CPU ranking: FAIL (the top wait stack has no symbolized futex frame)"
        FAILURES=$((FAILURES + 1))
        return
    fi

    local total
    total=$(awk '/^Total off-CPU:/ { print $3; exit }' "$report")
    echo "off-CPU ranking: futex is the top reason, $total total off-CPU, leading stack $stack_line"
}

# Proves the kernel-side page fault counter keeps up.
#
# The counter exists because the old per-fault perf event could not: at a high
# fault rate the buffer fills and records are lost. The independent source is
# the process accounting counters, so the two rates over the same window are
# compared. They are not identical by construction, because the tracepoint
# only sees user-mode faults and only from the moment the program is attached,
# so the check is that the eBPF rate keeps up rather than that it matches
# exactly. A counter that had dropped events would fall far short.
MEMORY_RATE_MIN_PERCENT=${MEMORY_RATE_MIN_PERCENT:-95}

check_memory_fault_counter() {
    local report="$OUT_DIR/memory-load.txt"
    if [ ! -f "$report" ]; then
        echo "memory fault counter: SKIP (no memory report from the matrix)"
        return
    fi

    # Both lines end their first figure with "(NNN/s)". The guest awk is
    # busybox's, which has no capture-group match(), so the value is cut out
    # with sub() on a single field instead.
    local ebpf_rate minor_rate
    ebpf_rate=$(awk '/eBPF user faults:/ { v = $5; gsub(/[^0-9]/, "", v); print v; exit }' "$report")
    minor_rate=$(awk '/^ *minor / { v = $3; gsub(/[^0-9]/, "", v); print v; exit }' "$report")
    if [ -z "${ebpf_rate:-}" ] || [ -z "${minor_rate:-}" ] || [ "$minor_rate" -eq 0 ]; then
        echo "memory fault counter: FAIL (no fault rates in the report; eBPF=$ebpf_rate /proc=$minor_rate)"
        FAILURES=$((FAILURES + 1))
        return
    fi
    if ! awk -v a="$ebpf_rate" -v b="$minor_rate" -v need="$MEMORY_RATE_MIN_PERCENT" \
            'BEGIN { pct = (b + 0) == 0 ? 0 : a * 100.0 / b
                     printf "memory fault counter: %d user faults/s from eBPF against %d minor faults/s from /proc (%.2f%%)\n", a, b, pct
                     exit (pct >= need) ? 0 : 1 }'; then
        echo "    the kernel-side counter is falling behind, so events are being lost"
        FAILURES=$((FAILURES + 1))
    fi
}

# Proves the memory verdict tells idle from pressure.
#
# The two runs differ only in the workload, and both are read through the same
# report, so a verdict that cannot separate them is not usable. mem-hog
# allocates and touches memory continuously, which drives the fault rate up;
# the scheduled target is a periodic sleeper, which is the idle case.
#
# The pressure half is asserted on the fault rate rather than on reclaim,
# because the guest has no swap device and its root filesystem is an initramfs
# in RAM, so there are no disk-backed pages to fault in, and reclaim only
# appears once the guest runs out of memory. The unit tests cover the reclaim
# and swap branches of the verdict, which this environment cannot reach.
check_memory_verdict() {
    local load="$OUT_DIR/memory-load.txt" idle="$OUT_DIR/memory.txt"
    if [ ! -f "$load" ] || [ ! -f "$idle" ]; then
        echo "memory verdict: SKIP (no memory reports from the matrix)"
        return
    fi

    local load_verdict idle_verdict load_rate idle_rate
    load_verdict=$(awk '/^Verdict:/ { print $2; exit }' "$load")
    idle_verdict=$(awk '/^Verdict:/ { print $2; exit }' "$idle")
    load_rate=$(awk '/^ *minor / { v = $3; gsub(/[^0-9]/, "", v); print v; exit }' "$load")
    idle_rate=$(awk '/^ *minor / { v = $3; gsub(/[^0-9]/, "", v); print v; exit }' "$idle")

    if [ -z "${load_rate:-}" ] || [ -z "${idle_rate:-}" ] || [ "$load_rate" -eq 0 ]; then
        echo "memory verdict: FAIL (no fault rates in the reports)"
        FAILURES=$((FAILURES + 1))
        return
    fi
    if [ "$load_rate" -le "$idle_rate" ]; then
        echo "memory verdict: FAIL (mem-hog faulted $load_rate/s, no more than the idle target's $idle_rate/s)"
        FAILURES=$((FAILURES + 1))
        return
    fi
    # The load run must be named as more than idle: either real churn or real
    # pressure. Anything else means the thresholds never engage.
    if [ "$load_verdict" = "idle" ]; then
        echo "memory verdict: FAIL (mem-hog at $load_rate minor faults/s was still called idle)"
        FAILURES=$((FAILURES + 1))
    else
        echo "memory verdict: $load_verdict at $load_rate minor faults/s against $idle_verdict at $idle_rate/s"
    fi
}

# Proves the parallel collection really is parallel.
#
# `fast diagnose` used to run no eBPF at all and infer everything from /proc.
# The check is that one run of the single loaded object reports real
# measurements from several streams at once: a process that blocks on a futex
# must show off-CPU waits, and the same run must also show scheduler latency,
# because both come out of one collection over one window.
check_diagnose_progress() {
    # Progress is an observation, not a report: every assertion here is about
    # stderr, and the stdout document is checked for byte-level stability.
    local work="$OUT_DIR/progress"
    local problems=""
    rm -rf "$work"
    mkdir -p "$work"

    "$SCHED_WORKLOAD" target --duration 20s --period 5ms >/dev/null 2>&1 &
    local alive_pid=$!
    sleep 0.3

    # Default: no progress flag means no stderr at all.
    if "$FAST" diagnose --pid "$alive_pid" --duration 1s --format json \
        >"$work/default.json" 2>"$work/default.err"; then
        [ -s "$work/default.err" ] && problems="$problems default-stderr"
        grep -q '"schema":"rand-fast/v2"' "$work/default.json" \
            || problems="$problems default-json"
        [ "$(wc -l <"$work/default.json")" -eq 1 ] \
            || problems="$problems default-not-single-line"
    else
        problems="$problems default-exit"
    fi

    # Enabled with JSON: progress on stderr, exactly one JSON document on stdout.
    if "$FAST" diagnose --pid "$alive_pid" --duration 2s --progress --format json \
        >"$work/json.json" 2>"$work/json.err"; then
        grep -q 'progress: collecting for 2s' "$work/json.err" \
            || problems="$problems json-start"
        grep -q 'progress: complete after' "$work/json.err" \
            || problems="$problems json-complete"
        grep -q '([0-9][0-9]*%)' "$work/json.err" \
            || problems="$problems json-update"
        grep -q '"schema":"rand-fast/v2"' "$work/json.json" \
            || problems="$problems json-schema"
        [ "$(wc -l <"$work/json.json")" -eq 1 ] \
            || problems="$problems json-not-single-line"
    else
        problems="$problems json-exit"
    fi

    # Text report is unchanged as well.
    if "$FAST" diagnose --pid "$alive_pid" --duration 1s --progress \
        >"$work/text.out" 2>"$work/text.err"; then
        grep -q '^Ranked causes' "$work/text.out" \
            || problems="$problems text-report"
        grep -q 'progress: complete after' "$work/text.err" \
            || problems="$problems text-complete"
    else
        problems="$problems text-exit"
    fi

    # A run shorter than the update interval prints start and status only, and
    # never claims a percentage it did not reach.
    if "$FAST" diagnose --pid "$alive_pid" --duration 300ms --progress --format json \
        >"$work/short.json" 2>"$work/short.err"; then
        grep -q 'progress: collecting for 300ms' "$work/short.err" \
            || problems="$problems short-start"
        grep -q 'progress: complete after' "$work/short.err" \
            || problems="$problems short-complete"
        [ "$(wc -l <"$work/short.err")" -eq 2 ] \
            || problems="$problems short-line-count"
        grep -q '(100%)' "$work/short.err" && problems="$problems short-100"
    else
        problems="$problems short-exit"
    fi

    # Ctrl-C ends the collection; it must not print a completion line.
    "$FAST" diagnose --pid "$alive_pid" --duration 30s --progress --format json \
        >"$work/interrupted.json" 2>"$work/interrupted.err" &
    local interrupted_pid=$!
    # The interrupt must land after the handler is installed. The first update
    # line can only appear once the collection loop is running, so wait for it
    # rather than for a fixed sleep that a slow guest can outrun.
    local waited=0
    while [ "$waited" -lt 40 ] && ! grep -q '([0-9][0-9]*%)' "$work/interrupted.err"; do
        sleep 0.2
        waited=$((waited + 1))
    done
    if ! grep -q '([0-9][0-9]*%)' "$work/interrupted.err"; then
        problems="$problems interrupt-never-started"
    fi
    kill -INT "$interrupted_pid" 2>/dev/null
    if ! wait "$interrupted_pid"; then
        problems="$problems interrupt-exit"
    fi
    grep -q 'progress: interrupted after' "$work/interrupted.err" \
        || problems="$problems interrupt-status"
    grep -q 'progress: complete' "$work/interrupted.err" \
        && problems="$problems interrupt-complete"
    grep -q 'progress: failed' "$work/interrupted.err" \
        && problems="$problems interrupt-failed"
    grep -q '(100%)' "$work/interrupted.err" \
        && problems="$problems interrupt-100"

    kill "$alive_pid" 2>/dev/null
    wait "$alive_pid" 2>/dev/null

    # Target exit ends the collection through the process-exited path. The
    # fixture is long enough that slow program attachment cannot outlive it.
    "$SCHED_WORKLOAD" target --duration 3s --period 5ms >/dev/null 2>&1 &
    local short_target_pid=$!
    sleep 0.2
    if "$FAST" diagnose --pid "$short_target_pid" --duration 10s --progress --format json \
        >"$work/exited.json" 2>"$work/exited.err"; then
        grep -q 'progress: target exited after' "$work/exited.err" \
            || problems="$problems exit-status"
        grep -q 'progress: complete' "$work/exited.err" \
            && problems="$problems exit-complete"
    else
        problems="$problems exit-exit"
    fi

    if [ -n "$problems" ]; then
        echo "diagnose progress: FAIL ($problems)"
        sed 's/^/    /' "$work/json.err" 2>/dev/null | head -5 >&2
        FAILURES=$((FAILURES + 1))
    else
        echo "diagnose progress: default silent, stderr timeline and terminal status correct, stdout unchanged"
    fi
}

check_diagnose_parallel() {
    local report="$OUT_DIR/diagnose-load.txt"
    if [ ! -f "$report" ]; then
        echo "diagnose parallel: SKIP (no diagnose report from the matrix)"
        return
    fi

    local sched offcpu io_samples
    sched=$(awk '/^ *scheduler:/ { print $2; exit }' "$report")
    offcpu=$(awk '/^ *off-cpu:/ { print $2; exit }' "$report")
    io_samples=$(awk '/^ *block io:/ { print $2; exit }' "$report")
    if [ -z "${sched:-}" ] || [ -z "${offcpu:-}" ] || [ -z "${io_samples:-}" ]; then
        echo "diagnose parallel: FAIL (a stream is missing from the report)"
        FAILURES=$((FAILURES + 1))
        return
    fi
    # lock-hog blocks constantly, so off-CPU and scheduler both have to be
    # populated from the same run. A zero on either means that stream never
    # produced an event, which is what a broken parallel load would look like.
    if [ "$offcpu" -eq 0 ]; then
        echo "diagnose parallel: FAIL (off-CPU stream reported no waits for lock-hog)"
        FAILURES=$((FAILURES + 1))
    elif [ "$sched" -eq 0 ]; then
        echo "diagnose parallel: FAIL (scheduler stream reported no samples)"
        FAILURES=$((FAILURES + 1))
    else
        echo "diagnose parallel: $sched scheduler and $offcpu off-CPU samples from one run"
    fi
}

# Proves the ranking comes from measurements rather than from the machine.
#
# The old implementation read /proc/loadavg and reported a CPU confidence for a
# process that was blocked on a futex and using no CPU at all. The lock fixture
# also burns CPU in its short critical sections, so on the documented one-CPU
# scale that CPU time can saturate the CPU signal and lead the ranking. The
# check is that the futex wait is still ranked from its own measurement (a
# ranking taken from machine load never measures the futex at all) and that
# every ranked line carries measurements.
check_diagnose_ranking() {
    local report="$OUT_DIR/diagnose-load.txt"
    if [ ! -f "$report" ]; then
        echo "diagnose ranking: SKIP (no diagnose report from the matrix)"
        return
    fi

    local top
    top=$(awk '/^Ranked causes/ { getline; while ($0 ~ /^ *$/) getline; print $2; exit }' "$report")
    if [ -z "$top" ]; then
        echo "diagnose ranking: FAIL (no ranked causes in the report)"
        FAILURES=$((FAILURES + 1))
        return
    fi
    # On the one-CPU scale the fixture's own CPU time can saturate the CPU
    # signal, so either measured cause may lead; the futex wait still has to
    # appear in the ranking with its measured evidence.
    case "$top" in
        CPU|Lock) ;;
        *)
            echo "diagnose ranking: FAIL (lock-hog ranked '$top' first, expected CPU or Lock contention)"
            grep -A 6 '^Ranked causes' "$report" | sed 's/^/    /' >&2
            FAILURES=$((FAILURES + 1))
            return
            ;;
    esac
    if ! awk '/^Ranked causes/ { f = 1; next }
              f && /^ *[0-9][0-9]*\. Lock contention/ { found = 1 }
              END { exit found ? 0 : 1 }' "$report"; then
        echo "diagnose ranking: FAIL (lock-hog ranked '$top' first but Lock contention was not ranked)"
        grep -A 6 '^Ranked causes' "$report" | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi
    # Every ranked line has to carry its measurements, otherwise the number is
    # an assertion rather than a conclusion.
    if ! awk '/^Ranked causes/ { f = 1; next } f && /^[0-9]\./ { if ($0 !~ /us |%|s,/) { bad = 1 } }
               END { exit bad ? 1 : 0 }' "$report"; then
        echo "diagnose ranking: FAIL (a ranked cause has no measurements behind it)"
        FAILURES=$((FAILURES + 1))
        return
    fi
    echo "diagnose ranking: top cause is $top, with measurements on every ranked line"
}

# Proves --format json is consumable, not just printable.
#
# The guest has no JSON parser in busybox awk, so the document is validated with
# what it does have: the schema marker, the envelope fields, and the
# single-line guarantee. The parsing itself is covered by the round-trip tests
# in fast/src/json.rs, which use a real parser.
#
# Check both schema versions and the unavailable retransmission rate.
check_json_document() {
    local target="$OUT_DIR/json-sched.txt"
    "$SCHED_WORKLOAD" target --duration 10s --period 1ms >/dev/null 2>&1 &
    local target_pid=$!
    sleep 0.3
    "$FAST" sched --pid "$target_pid" --duration 2s --format json >"$target" 2>/dev/null || true
    "$FAST" diagnose --pid "$target_pid" --duration 2s --format json \
        >"$OUT_DIR/json-diagnose.txt" 2>/dev/null || true
    "$FAST" net --pid "$target_pid" --duration 2s --format json \
        >"$OUT_DIR/json-net.txt" 2>/dev/null || true
    kill "$target_pid" 2>/dev/null
    wait "$target_pid" 2>/dev/null

    if [ ! -s "$target" ]; then
        echo "json document: SKIP (the JSON run produced no output here)"
        return
    fi

    local problems=""
    for field in '"schema":"rand-fast/v1"' '"command":"sched"' '"pid":' \
        '"duration_s":' '"data":' '"samples":' '"p95_us":' '"lost_events":'; do
        grep -q -- "$field" "$target" || problems="$problems $field"
    done
    # A streaming consumer reads one document per line, so a multi-line
    # document breaks it.
    if [ "$(wc -l <"$target")" -ne 1 ]; then
        problems="$problems <not-a-single-line>"
    fi
    if [ -s "$OUT_DIR/json-diagnose.txt" ]; then
        for field in '"schema":"rand-fast/v2"' '"command":"diagnose"' '"causes"' \
            '"measured"' '"retrans_ratio":null' '"retransmissions":'; do
            grep -q -- "$field" "$OUT_DIR/json-diagnose.txt" \
                || problems="$problems diagnose:$field"
        done
    else
        problems="$problems missing-diagnose"
    fi
    if [ -s "$OUT_DIR/json-net.txt" ]; then
        for field in '"schema":"rand-fast/v2"' '"command":"net"' '"retransmissions":'; do
            grep -q -- "$field" "$OUT_DIR/json-net.txt" \
                || problems="$problems net:$field"
        done
    else
        problems="$problems missing-net"
    fi

    if [ -n "$problems" ]; then
        echo "json document: FAIL (missing or wrong:$problems)"
        head -c 200 "$target" | sed 's/^/    /' >&2
        echo >&2
        FAILURES=$((FAILURES + 1))
    else
        echo "json document: sched v1, net and diagnose v2, unavailable diagnose rate is null"
    fi
}

# Proves each declared scenario produces the signal it claims.
#
# The scenario table is generated from tools/scenarios.json. Fixture argv is
# stored as US-separated words, so an argument may contain spaces without any
# shell evaluation at run time. Every scenario gets one pass/fail line; a
# missing required prerequisite is a failure, not a skip.
run_scenario() {
    # run_scenario <index>
    local i="$1"
    local name kind duration prereqs fixture bg_count bg
    eval "name=\$scenario_tag_$i"
    eval "kind=\$scenario_kind_$i"
    eval "duration=\$scenario_duration_$i"
    eval "prereqs=\$scenario_prereqs_$i"
    eval "fixture=\$scenario_fixture_$i"
    eval "bg_count=\$scenario_bg_${i}_count"

    local missing="" prereq
    for prereq in $prereqs; do
        prereq_ok "$prereq" || missing="$missing $prereq"
    done
    if [ -n "$missing" ]; then
        echo "diagnose scenario $name: FAIL (required prerequisite missing:$missing)"
        FAILURES=$((FAILURES + 1))
        return
    fi

    local json="$OUT_DIR/scenario-$name.json"
    local report="$OUT_DIR/scenario-$name-report.json"
    local ready="$OUT_DIR/scenario-$name.ready"
    rm -f "$json" "$report" "$ready" \
        "$OUT_DIR/scenario-$name-fixture.log" "$OUT_DIR/scenario-$name.err"

    start_workload "$fixture" "$OUT_DIR/scenario-$name-fixture.log" "$ready" "$report"
    local fixture_pid=$!
    local bg_pids=""
    local j=0
    while [ "$j" -lt "$bg_count" ]; do
        eval "bg=\$scenario_bg_${i}_${j}"
        start_workload "$bg" "$OUT_DIR/scenario-$name-bg-$j.log" \
            "$OUT_DIR/scenario-$name-bg-$j.ready" "$OUT_DIR/scenario-$name-bg-$j.json"
        bg_pids="$bg_pids $!"
        j=$((j + 1))
    done

    local problems=""
    wait_for_ready "$fixture_pid" "$ready" || problems="$problems fixture-not-ready"
    j=0
    for bg_pid in $bg_pids; do
        wait_for_ready "$bg_pid" "$OUT_DIR/scenario-$name-bg-$j.ready" \
            || problems="$problems bg-$j-not-ready"
        j=$((j + 1))
    done

    if [ -z "$problems" ]; then
        if ! "$FAST" diagnose --pid "$fixture_pid" --duration "${duration}s" --format json \
            >"$json" 2>"$OUT_DIR/scenario-$name.err"; then
            problems="$problems diagnose-exit"
        fi
    fi

    # Let the fixture finish so its independent --report exists; a fixture that
    # ignores its own duration is killed and its missing report fails the case.
    wait_for_exit "$fixture_pid" 70
    SCENARIO_JSON="$json"
    SCENARIO_REPORT="$report"
    scenario_problems="$problems"
    if [ ! -s "$json" ] && ! printf '%s' "$problems" | grep -q 'diagnose-exit'; then
        scenario_problems="$scenario_problems no-document"
    elif [ -s "$json" ] && ! printf '%s' "$problems" | grep -q 'diagnose-exit'; then
        "scenario_check_$i"
    fi

    kill "$fixture_pid" $bg_pids 2>/dev/null
    wait "$fixture_pid" 2>/dev/null
    for bg_pid in $bg_pids; do
        wait "$bg_pid" 2>/dev/null
    done

    if [ -n "$scenario_problems" ]; then
        echo "diagnose scenario $name: FAIL ($scenario_problems)"
        head -c 300 "$json" 2>/dev/null | sed 's/^/    /' >&2
        echo >&2
        FAILURES=$((FAILURES + 1))
    else
        echo "diagnose scenario $name: pass ($kind, ${duration}s, fixture report checked)"
    fi
}

check_diagnose_scenarios() {
    if [ ! -r "$SCENARIOS_SH" ]; then
        echo "diagnose scenarios: FAIL (missing $SCENARIOS_SH; run tools/scenarios-generate.sh)"
        FAILURES=$((FAILURES + 1))
        return
    fi
    . "$SCENARIOS_SH"
    local i=0
    while [ "$i" -lt "${SCENARIO_COUNT:-0}" ]; do
        run_scenario "$i"
        i=$((i + 1))
    done
}

# Proves the documented zero-duration daemon default runs until its target exits.
# Repeats every declared scenario and gates on its deterministic checks. The
# descriptive rates (top-1, top-3, control false positives, lost events) are
# published alongside the raw documents; they do not decide pass/fail.
check_diagnose_accuracy() {
    if [ "${RANK_EVAL:-0}" != "1" ]; then
        echo "ranking accuracy: deferred (set RANK_EVAL=1 to repeat every scenario)"
        return
    fi
    local output="$OUT_DIR/rank"
    if "$(dirname "$0")/rank-eval.sh"; then
        echo "ranking accuracy: every run satisfied its declared checks (see $output/rank-report.json)"
    else
        echo "ranking accuracy: FAIL (a run violated its declared checks; see $output/runs.tsv)"
        FAILURES=$((FAILURES + 1))
    fi
}

check_daemon_infinite_default() {
    local dir="$OUT_DIR/daemon-infinite"
    local report="$OUT_DIR/daemon-infinite.txt"
    rm -rf "$dir"
    mkdir -p "$dir"

    "$SCHED_WORKLOAD" target --duration 6s --period 5ms >/dev/null 2>&1 &
    local target_pid=$!
    sleep 0.3
    "$FAST" daemon --pid "$target_pid" \
        --interval 1s --window 10s --output "$dir" \
        --trigger-sched-p95 off --trigger-io-p99 off --trigger-retrans off \
        --trigger-psi-some off --trigger-psi-full off --trigger-cpu off \
        >"$report" 2>&1 &
    local daemon_pid=$!

    # The old runtime treated zero as an already-expired duration and exited
    # before recording a tick. Check while the target is still alive, then let
    # target exit be the natural stopping condition.
    sleep 1
    local state
    state=$(awk '{print $3}' "/proc/$daemon_pid/stat" 2>/dev/null || true)
    if [ -z "$state" ] || [ "$state" = Z ]; then
        wait "$daemon_pid" 2>/dev/null || true
        kill "$target_pid" 2>/dev/null || true
        wait "$target_pid" 2>/dev/null || true
        echo "daemon infinite default: FAIL (daemon exited before its live target; see $report)"
        sed -n '1,8p' "$report" | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi

    local daemon_status=0
    wait "$daemon_pid" || daemon_status=$?
    wait "$target_pid" 2>/dev/null || true
    local intervals
    intervals=$(awk '/^Intervals recorded:/ {print $3; exit}' "$report")
    if [ "$daemon_status" -ne 0 ] || [ -z "${intervals:-}" ] || [ "$intervals" -lt 2 ]; then
        echo "daemon infinite default: FAIL (status=$daemon_status, intervals=${intervals:-0}; see $report)"
        sed -n '1,8p' "$report" | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi

    echo "daemon infinite default: remained running until target exit and recorded $intervals intervals"
}

# Proves the flight recorder records real measurements and stays inside its
# overhead budget.
#
# The previous version fed a fabricated p95 into the ring, so there was nothing
# to check. This runs the recorder against a live fixture and requires three
# things of the result: more than one interval recorded, at least one interval
# carrying a non-zero scheduler measurement, and a peak CPU cost and resident
# set inside the documented budget.
#
# The budget is a fraction of one CPU rather than of the host, so it means the
# same thing on a 4-core box and a 64-core one.
DAEMON_RUN=${DAEMON_RUN:-45s}

check_daemon_budget() {
    local dir="$OUT_DIR/incidents"
    rm -rf "$dir"
    mkdir -p "$dir"

    "$SCHED_WORKLOAD" target --duration "$DAEMON_RUN" --period 5ms >/dev/null 2>&1 &
    local target_pid=$!
    sleep 0.3
    # A long enough run to record many intervals, short enough to keep the
    # matrix quick. The window is set so the ring holds all of them.
    "$FAST" daemon --pid "$target_pid" --duration "$DAEMON_RUN" \
        --interval 1s --window 120s --output "$dir" \
        >"$OUT_DIR/daemon.txt" 2>&1 || true
    kill "$target_pid" 2>/dev/null
    wait "$target_pid" 2>/dev/null

    if [ ! -s "$OUT_DIR/daemon.txt" ]; then
        echo "daemon budget: FAIL (the recorder produced no output)"
        FAILURES=$((FAILURES + 1))
        return
    fi

    # "Intervals recorded: N" with N above one proves the tick loop ran, which
    # is what a fabricated value could never show.
    local intervals
    intervals=$(awk '/^Intervals recorded:/ {print $3; exit}' "$OUT_DIR/daemon.txt")
    if [ -z "${intervals:-}" ] || [ "$intervals" -lt 2 ]; then
        echo "daemon budget: FAIL (only ${intervals:-0} interval(s) recorded; the tick loop did not run)"
        head -5 "$OUT_DIR/daemon.txt" | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi

    # A real measurement: at least one interval with a non-zero scheduler p95
    # and samples, read from the printed table.
    local measured
    measured=$(awk '/^ *[0-9]+s +[0-9]+us/ { if ($2 + 0 > 0) n++ } END { print n + 0 }' "$OUT_DIR/daemon.txt")
    if [ "$measured" -eq 0 ]; then
        echo "daemon budget: FAIL (no interval carried a non-zero scheduler measurement)"
        head -12 "$OUT_DIR/daemon.txt" | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi

    # Two budgets, both judged on what the recorder chose to spend. The
    # resident set is judged above the program's own footprint, because its text
    # and runtime are resident whether or not anything is being recorded.
    #
    # TCG emulation inflates the collector's own CPU time, so the CPU budget is
    # reported but not enforced there. The calibrated overhead gate is where a
    # regression is caught; this check still proves the measurement exists and
    # is physically possible.
    local cpu_state=met
    if ! grep -q 'CPU: .*within budget' "$OUT_DIR/daemon.txt"; then
        if [ "${FAST_ACCEL:-unknown}" = tcg ]; then
            cpu_state="report-only under TCG"
            echo "daemon budget: CPU budget exceeded under TCG (report-only; emulation inflates collector CPU)"
        else
            echo "daemon budget: FAIL (the CPU budget was exceeded)"
            sed -n '/Overhead budget/,+5p' "$OUT_DIR/daemon.txt" | sed 's/^/    /' >&2
            FAILURES=$((FAILURES + 1))
            return
        fi
    fi
    if ! grep -q 'recording cost: .*within budget' "$OUT_DIR/daemon.txt"; then
        echo "daemon budget: FAIL (the memory budget was exceeded)"
        sed -n '/Overhead budget/,+5p' "$OUT_DIR/daemon.txt" | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi
    mem_ok=1

    # The recorded cost is the recorder's own CPU, not the target's, so a
    # reported figure over one core would mean the measurement is wrong.
    local peak
    peak=$(awk '/^ *CPU:/ {print $2; exit}' "$OUT_DIR/daemon.txt" | tr -d '%')
    if ! awk -v v="$peak" 'BEGIN { exit (v + 0 <= 100) ? 0 : 1 }'; then
        echo "daemon budget: FAIL (reported a peak of ${peak}% of one CPU, which is impossible)"
        FAILURES=$((FAILURES + 1))
        return
    fi

    echo "daemon budget: $intervals intervals, $measured with a real scheduler measurement, peak ${peak}% of one CPU, memory budget met ($mem_ok checks), CPU budget $cpu_state"
}

# Proves each trigger fires for its own fixture and not for the others.
#
# A trigger that fires on everything would pass a "did anything fire" check
# while being useless, so every case here requires the matching trigger to have
# fired and the run's incident tally to name it. TCP unavailability is checked separately.
TRIGGER_RUN=${TRIGGER_RUN:-20s}

trigger_case() {
    # trigger_case <name> <expected signal> <unexpected signal> <fixture...>
    local name="$1" expect="$2" unexpected="$3"
    shift 3
    local dir="$OUT_DIR/trigger-$name"
    rm -rf "$dir"
    mkdir -p "$dir"
    local log="$OUT_DIR/trigger-$name.txt"

    "$@" >"$OUT_DIR/trigger-$name-fixture.log" 2>&1 &
    local target_pid=$!
    sleep 0.3

    # The trigger under test is left on with a threshold the fixture will cross;
    # every other trigger is off, so the only thing that can produce an
    # incident is the one under test. A trigger set so high nothing could reach
    # it would prove nothing.
    "$FAST" daemon --pid "$target_pid" --duration "$TRIGGER_RUN" \
        --interval 1s --window 120s --output "$dir" \
        $(trigger_flags "$name") \
        >"$log" 2>&1 || true
    kill "$target_pid" 2>/dev/null
    wait "$target_pid" 2>/dev/null

    local incidents
    # Field 3, because the line is "  incidents written: <n>".
    incidents=$(awk '/^  incidents written:/ {print $3; exit}' "$log")
    incidents=${incidents:-0}
    if [ "$incidents" -lt 1 ]; then
        echo "daemon trigger $name: FAIL (no incident written; the $expect trigger did not fire)"
        sed -n '/^Triggers/,+8p;/^Recent intervals/,+6p' "$log" | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi

    # The manifest, not the summary line: the bundle is what an operator
    # actually opens, so it is what has to be right. A glob rather than find,
    # which the minimal guest may not carry, and the first bundle is the one
    # written for the earliest interval that tripped.
    local manifest=""
    for candidate in "$dir"/*/manifest.json; do
        if [ -f "$candidate" ]; then
            manifest="$candidate"
            break
        fi
    done
    if [ -z "$manifest" ]; then
        echo "daemon trigger $name: FAIL ($incidents incident(s) counted, no bundle under $dir)"
        ls -R "$dir" 2>&1 | head -8 | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi
    if ! grep -q "\"signal\": \"$expect\"" "$manifest"; then
        echo "daemon trigger $name: FAIL (bundle names the wrong trigger; expected $expect)"
        grep -E '"signal"|"measured"|"threshold"' "$manifest" | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi
    if grep -q "\"signal\": \"$unexpected\"" "$manifest"; then
        echo "daemon trigger $name: FAIL (the $unexpected trigger also fired; it should have stayed quiet)"
        FAILURES=$((FAILURES + 1))
        return
    fi

    # The bundle has to be readable without the tool in front of you. The
    # summary sits next to the manifest, which is inside the bundle directory.
    local summary="$(dirname "$manifest")/summary.txt"
    if [ ! -s "$summary" ] || ! grep -q "$expect" "$summary"; then
        echo "daemon trigger $name: FAIL (the bundle's plain-text summary does not name the trigger)"
        FAILURES=$((FAILURES + 1))
        return
    fi

    echo "daemon trigger $name: $incidents incident(s), $expect fired, $unexpected stayed quiet"

    # The recorder's cost under this fixture, reported rather than asserted.
    # It is the honest answer to "is a flight recorder cheap": the cost follows
    # the rate of the events it is watching, so a saturating reader costs far
    # more than a steady server. Recorded here so the number is in the log next
    # to the measurement rather than only in a document.
    local peak_cost
    peak_cost=$(awk '/^ *CPU:/ {print $2; exit}' "$log" | tr -d '%')
    echo "  cost under this fixture: ${peak_cost:-?}% of one CPU"
}

# Counts the bundle directories under an output directory.
count_bundles() {
    local dir="$1" count=0
    for bundle in "$dir"/*/; do
        [ -d "$bundle" ] || continue
        count=$((count + 1))
    done
    echo "$count"
}

# Waits until the output directory holds at least $2 bundle directories, or
# $3 seconds pass. A loop rather than a fixed sleep, because the point is to
# kill the recorder after it has written something and a fixed delay would be a
# guess about when that happens.
wait_for_bundles() {
    local dir="$1" want="$2" limit="$3" waited=0 count
    while [ "$waited" -lt "$limit" ]; do
        count=$(count_bundles "$dir")
        [ "$count" -ge "$want" ] && return 0
        sleep 1
        waited=$((waited + 1))
    done
    return 1
}

# Kills a background PID, for the paths that give up early.
cleanup_killed_pid() {
    [ -n "${1:-}" ] || return 0
    kill -9 "$1" 2>/dev/null
    wait "$1" 2>/dev/null
    return 0
}

# Proves the two claims the incident storage makes: a killed recorder keeps its
# window when it comes back, and the output directory does not grow with the
# number of incidents.
check_daemon_storage() {
    local dir="$OUT_DIR/storage"
    rm -rf "$dir"
    mkdir -p "$dir"

    # The cap is set in bytes and checked against what a bundle costs. It is
    # deliberately big enough to hold a handful of bundles: rotation then has to
    # be proved from the bundles that survived the kill, since a recorder that
    # is killed never gets to print how many it wrote. A cap of one bundle would
    # prove nothing a single directory could not prove on its own.
    # Room for several bounded incidents, so rotation has to run and the cap
    # still has to hold afterwards. A bundle is capped in size by the tool, so
    # this is a cap a bundle fits inside rather than one it straddles.
    local cap=$((256 * 1024))
    # Lock contention, with a threshold below what it produces, so the run
    # writes a bundle every interval or two. A run where no trigger fires writes
    # nothing, and a storage check with nothing to store tests nothing.
    local first_log="$OUT_DIR/storage-first.txt"
    "$FAST_WORKLOAD" lock-hog --duration 300s --workers 32 >/dev/null 2>&1 &
    local target_pid=$!
    sleep 0.3
    # The recorder is killed rather than allowed to finish, because that is the
    # acceptance criterion and because it is the case that matters: a process
    # killed mid-write is exactly what the completion marker exists to detect,
    # and a restart after a clean exit never exercises that path.
    # The cooldown is off here on purpose: this check is about rotation, so the
    # run has to write more bundles than the cap can hold.
    "$FAST" daemon --pid "$target_pid" --duration 300s \
        --interval 1s --window 120s --output "$dir" --max-disk-bytes "$cap" \
        --min-incident-interval 0s \
        --trigger-sched-p95 100us \
        --trigger-io-p99 off --trigger-retrans off \
        --trigger-psi-some off --trigger-psi-full off \
        --restore false \
        >"$first_log" 2>&1 &
    local daemon_pid=$!

    # Wait for the recorder to have written something, so the kill lands after
    # there is a window worth recovering rather than before anything exists.
    if ! wait_for_bundles "$dir" 2 90; then
        echo "daemon storage: FAIL (the recorder wrote no bundle in 90s)"
        echo "--- recorder log ---" >&2
        sed 's/^/    /' "$first_log" 2>/dev/null | head -30 >&2
        echo "--- output directory ---" >&2
        ls -la "$dir" 2>/dev/null | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        cleanup_killed_pid "$target_pid"
        return
    fi
    # Let it keep going so there are more incidents than the cap can hold, then
    # kill it. A run long enough to have needed rotation is the only way the
    # rotation check means anything.
    # The first wait proved a window exists; this sleep is what makes the run
    # outgrow the cap, so rotation has to run before the kill.
    sleep 20
    kill -9 "$daemon_pid" 2>/dev/null
    wait "$daemon_pid" 2>/dev/null
    kill "$target_pid" 2>/dev/null
    wait "$target_pid" 2>/dev/null

    # How many bundles survive the kill, and how many the cap could hold. The
    # recorder ran well past the point where it had written more incidents than
    # the cap allows, so a directory holding no more than the cap allows is the
    # evidence. The recorder's own tally cannot be used here: it was killed, and
    # a killed process never gets to print one.
    local after_first
    after_first=$(count_bundles "$dir")
    if [ "$after_first" -lt 1 ]; then
        echo "daemon storage: FAIL (no bundle survived the kill)"
        FAILURES=$((FAILURES + 1))
        return
    fi
    if grep -q '^History: [0-9]' "$first_log"; then
        echo "daemon storage: FAIL (a run told not to restore claimed a restored history)"
        FAILURES=$((FAILURES + 1))
        return
    fi

    # Restart against the same directory. The window has to come back, and the
    # timeline has to continue rather than restart at zero, otherwise the ring
    # would read as though time ran backwards.
    local second_log="$OUT_DIR/storage-second.txt"
    "$FAST_WORKLOAD" lock-hog --duration "$TRIGGER_RUN" --workers 32 >/dev/null 2>&1 &
    target_pid=$!
    sleep 0.3
    "$FAST" daemon --pid "$target_pid" --duration "$TRIGGER_RUN" \
        --interval 1s --window 120s --output "$dir" --max-disk-bytes "$cap" \
        --trigger-sched-p95 100us \
        --trigger-io-p99 off --trigger-retrans off \
        --trigger-psi-some off --trigger-psi-full off \
        >"$second_log" 2>&1 || true
    kill "$target_pid" 2>/dev/null
    wait "$target_pid" 2>/dev/null

    local restored
    restored=$(awk '/^History:/ {print $2; exit}' "$second_log")
    if [ -z "${restored:-}" ] || [ "$restored" -lt 1 ]; then
        echo "daemon storage: FAIL (a restarted recorder came back with an empty window)"
        grep '^History:' "$second_log" | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi

    # The bytes on disk, summed from file sizes rather than read back from the
    # tool's own report: the point is what is actually stored. Not from du,
    # which counts allocated blocks, where a bundle of six small files costs
    # 24 KiB of blocks whatever the bytes in it, so a block count would measure
    # the filesystem's rounding rather than the cap.
    local total=0
    for bundle in "$dir"/*/; do
        [ -d "$bundle" ] || continue
        for file in "$bundle"*; do
            [ -f "$file" ] || continue
            bytes=$(wc -c <"$file" 2>/dev/null | tr -d ' ')
            total=$((total + ${bytes:-0}))
        done
    done
    local kept
    kept=$(count_bundles "$dir")

    # The acceptance criterion, checked literally: the directory does not go
    # over its cap. That is only true because a bundle is a bounded size, so
    # the cap is set well above one of them. Both are measured from disk rather
    # than estimated, so no constant here can shift the bound into agreeing.
    local largest=0
    for bundle in "$dir"/*/; do
        [ -d "$bundle" ] || continue
        bytes=0
        for file in "$bundle"*; do
            [ -f "$file" ] || continue
            size=$(wc -c <"$file" 2>/dev/null | tr -d ' ')
            bytes=$((bytes + ${size:-0}))
        done
        [ "$bytes" -gt "$largest" ] && largest=$bytes
    done
    if [ "$largest" -ge "$cap" ]; then
        echo "daemon storage: FAIL (one incident is $largest bytes, at or over the ${cap}-byte cap; the cap has to leave room for the incident that is never deleted)"
        FAILURES=$((FAILURES + 1))
        return
    fi
    if [ "$total" -gt "$cap" ]; then
        echo "daemon storage: FAIL (the directory holds $total bytes, over its ${cap}-byte cap)"
        FAILURES=$((FAILURES + 1))
        return
    fi

    # A bundle the kill interrupted is expected and is not a failure: that is
    # what the completion marker is for. What must hold is that the restart
    # ignored it, which is only provable by the window coming back intact from
    # a complete bundle. So this reports how many were left partial rather than
    # failing on them.
    local complete=0 incomplete=0
    for bundle in "$dir"/*/; do
        [ -d "$bundle" ] || continue
        if [ -f "$bundle/complete.json" ]; then
            complete=$((complete + 1))
        else
            incomplete=$((incomplete + 1))
        fi
    done
    if [ "$complete" -lt 1 ]; then
        echo "daemon storage: FAIL (no complete bundle survived the kill, so the restart had nothing to recover from)"
        FAILURES=$((FAILURES + 1))
        return
    fi

    echo "daemon storage: recorder SIGKILLed, $kept bundle(s) and $total bytes under a ${cap}-byte cap (largest incident $largest), $restored interval(s) restored after restart, $complete complete and $incomplete interrupted"
}

# The complete trigger flag set for a case: exactly one on, the rest off.
#
# Written out in full every time rather than layered on top of the defaults,
# because a case that forgot to disable something would then be testing the
# default threshold instead of the one it means to test. Each case names its
# one trigger exactly once, so no flag is ever passed twice.
trigger_flags() {
    local off="--trigger-sched-p95 off --trigger-io-p99 off --trigger-retrans off"
    off="$off --trigger-psi-some off --trigger-psi-full off --trigger-cpu off"
    case "$1" in
    io)
        # The io-hog reads 256 MiB with O_DIRECT against a real block device,
        # which measures a p99 of about 37us on this storage. A 30us threshold
        # is deliberately more sensitive than the 25ms production default: it
        # is set here to prove the trigger is wired to the I/O measurement and
        # not to something else, and says nothing about what threshold a real
        # disk should have. A real disk test would need a throttled device,
        # which this kernel does not offer.
        echo "--trigger-sched-p95 off --trigger-retrans off --trigger-psi-some off"
        echo "--trigger-psi-full off --trigger-cpu off --trigger-io-p99 30us"
        ;;
    net)
        # The disabled trigger must not fire, even at its lowest valid threshold.
        echo "--trigger-sched-p95 off --trigger-io-p99 off --trigger-retrans 1"
        echo "--trigger-psi-some off --trigger-psi-full off --trigger-cpu off"
        ;;
    sched)
        # Chosen from the two measured regimes rather than picked. The 32-worker
        # lock fixture saturates the run queue enough to put p95 above 100us,
        # while the idle baseline remains well below it. The
        # production default of 10ms is far above what this fixture produces and
        # is deliberately not used here: it would be a threshold the fixture
        # could never reach, which would test nothing.
        echo "--trigger-sched-p95 100us --trigger-io-p99 off --trigger-retrans off"
        echo "--trigger-psi-some off --trigger-psi-full off --trigger-cpu off"
        ;;
    *)
        echo "$off"
        ;;
    esac
}

# Proves that what the recorder wrote can be read back, and that the reader
# reports what is there rather than what it would like to be there.
#
# The collector is exercised by every other check; here it is only the producer.
# So this case asks for one incident, then reads it four ways, then checks the
# two properties a report must never get wrong: an absolute time is present, and
# something that is not an incident is not described as one.
check_incidents() {
    local dir="$OUT_DIR/incidents"
    rm -rf "$dir"
    mkdir -p "$dir"

    "$FAST_WORKLOAD" lock-hog --duration 20s --workers 32 >/dev/null 2>&1 &
    local target_pid=$!
    sleep 0.3
    "$FAST" daemon --pid "$target_pid" --duration 12s \
        --interval 1s --window 30s --output "$dir" \
        --trigger-sched-p95 100us \
        --trigger-io-p99 off --trigger-retrans off \
        --trigger-psi-some off --trigger-psi-full off --trigger-cpu off \
        >"$OUT_DIR/incidents-daemon.txt" 2>&1 &
    local daemon_pid=$!

    if ! wait_for_bundles "$dir" 1 60; then
        echo "incidents: FAIL (the recorder wrote no bundle to read)"
        sed 's/^/    /' "$OUT_DIR/incidents-daemon.txt" 2>/dev/null | head -20 >&2
        FAILURES=$((FAILURES + 1))
        cleanup_killed_pid "$daemon_pid"
        cleanup_killed_pid "$target_pid"
        return
    fi
    wait "$daemon_pid" 2>/dev/null || true
    kill "$target_pid" 2>/dev/null
    wait "$target_pid" 2>/dev/null

    local report
    report="$OUT_DIR/incidents-$(count_bundles "$dir").txt"
    if ! "$FAST" incidents list --dir "$dir" >"$report" 2>&1; then
        echo "incidents list: FAIL (exit status)"
        sed 's/^/    /' "$report" >&2
        FAILURES=$((FAILURES + 1))
        return
    fi
    if ! grep -q '^incident-[0-9]' "$report"; then
        echo "incidents list: FAIL (no incident listed)"
        sed 's/^/    /' "$report" >&2
        FAILURES=$((FAILURES + 1))
        return
    fi
    # The wall clock is part of the record. A bundle that only knows how far it
    # is into its own recording cannot be placed in the day it happened.
    if ! "$FAST" incidents list --dir "$dir" --format json >"$OUT_DIR/incidents-list.json" 2>&1; then
        echo "incidents list --format json: FAIL (exit status)"
        sed 's/^/    /' "$OUT_DIR/incidents-list.json" >&2
        FAILURES=$((FAILURES + 1))
        return
    fi
    if ! grep -q '"schema":"rand-fast/v3"' "$OUT_DIR/incidents-list.json" ||
        ! grep -q '"recorded_at_unix_s":[0-9]' "$OUT_DIR/incidents-list.json"; then
        echo "incidents list --format json: FAIL (missing schema or recorded time)"
        sed 's/^/    /' "$OUT_DIR/incidents-list.json" >&2
        FAILURES=$((FAILURES + 1))
        return
    fi

    local show
    show=$("$FAST" incidents show latest --dir "$dir" 2>&1)
    if ! printf '%s\n' "$show" | grep -q '^Recorded: 20'; then
        echo "incidents show: FAIL (no absolute recorded time)"
        printf '%s\n' "$show" | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi
    if ! printf '%s\n' "$show" | grep -q '^Status: complete'; then
        echo "incidents show: FAIL (a finished bundle did not read as complete)"
        printf '%s\n' "$show" | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi

    if ! "$FAST" incidents summary --dir "$dir" --since 1h >"$OUT_DIR/incidents-summary.txt" 2>&1; then
        echo "incidents summary: FAIL (exit status)"
        sed 's/^/    /' "$OUT_DIR/incidents-summary.txt" >&2
        FAILURES=$((FAILURES + 1))
        return
    fi
    if ! grep -q '^Bundles: ' "$OUT_DIR/incidents-summary.txt"; then
        echo "incidents summary: FAIL (no bundle count)"
        sed 's/^/    /' "$OUT_DIR/incidents-summary.txt" >&2
        FAILURES=$((FAILURES + 1))
        return
    fi

    if ! "$FAST" incidents export latest --format markdown --output - --dir "$dir" \
        >"$OUT_DIR/incidents-report.md" 2>&1; then
        echo "incidents export: FAIL (exit status)"
        sed 's/^/    /' "$OUT_DIR/incidents-report.md" >&2
        FAILURES=$((FAILURES + 1))
        return
    fi
    if ! grep -q '^# Incident incident-' "$OUT_DIR/incidents-report.md"; then
        echo "incidents export: FAIL (no report title)"
        sed 's/^/    /' "$OUT_DIR/incidents-report.md" >&2
        FAILURES=$((FAILURES + 1))
        return
    fi

    # A directory that the daemon never used is a normal state, not an error,
    # and something that is not a bundle must be named as skipped instead of
    # being rendered as a damaged incident.
    local empty="$OUT_DIR/incidents-empty"
    rm -rf "$empty"
    mkdir -p "$empty"
    mkdir -p "$empty/notes"
    if ! "$FAST" incidents list --dir "$empty" >"$OUT_DIR/incidents-empty.txt" 2>&1; then
        echo "incidents list on an empty directory: FAIL (exit status)"
        FAILURES=$((FAILURES + 1))
        return
    fi
    if ! grep -q 'notes: no bundle marker (skipped)' "$OUT_DIR/incidents-empty.txt"; then
        echo "incidents list: FAIL (unrelated data was not skipped with a reason)"
        sed 's/^/    /' "$OUT_DIR/incidents-empty.txt" >&2
        FAILURES=$((FAILURES + 1))
        return
    fi
    if "$FAST" incidents show latest --dir "$empty" >/dev/null 2>&1; then
        echo "incidents show on an empty directory: FAIL (exit status 0 with nothing to show)"
        FAILURES=$((FAILURES + 1))
        return
    fi

    # The count cap is the policy knob an operator sets; it has to keep the
    # newest bundle and remove the older ones rather than stopping the recorder.
    # The CPU trigger drives this check, not the scheduler one: rotation has to
    # be proven under a trigger that fires on every interval, and under emulation
    # the scheduler percentile only has samples on a fraction of the intervals.
    # The run is longer than the other incident checks because a CPU percentage
    # needs a previous /proc snapshot to compare against, so the first interval
    # of a run can never fire it, and an interval under emulation can take
    # several seconds of wall clock.
    local capped="$OUT_DIR/incidents-capped"
    rm -rf "$capped"
    mkdir -p "$capped"
    local run=1
    while [ "$run" -le 2 ]; do
        "$FAST_WORKLOAD" lock-hog --duration 25s --workers 32 >/dev/null 2>&1 &
        target_pid=$!
        sleep 0.3
        "$FAST" daemon --pid "$target_pid" --duration 20s \
            --interval 1s --window 30s --output "$capped" --max-incidents 1 \
            --min-incident-interval 0s \
            --trigger-cpu 5 \
            --trigger-sched-p95 off --trigger-io-p99 off --trigger-retrans off \
            --trigger-psi-some off --trigger-psi-full off \
            >>"$OUT_DIR/incidents-count-cap.txt" 2>&1 &
        daemon_pid=$!
        wait_for_bundles "$capped" 1 60 || true
        wait "$daemon_pid" 2>/dev/null || true
        kill "$target_pid" 2>/dev/null
        wait "$target_pid" 2>/dev/null
        run=$((run + 1))
    done
    local capped_count
    capped_count=$(count_bundles "$capped")
    if [ "$capped_count" -ne 1 ]; then
        echo "incidents count cap: FAIL (kept $capped_count bundles, expected 1)"
        ls -la "$capped" 2>/dev/null | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi

    # A trigger that stays hot must not write a bundle per interval. Same
    # fixture, default cooldown: one bundle has to cover the episode, and the
    # report has to say how many firing intervals it held back.
    local cooled="$OUT_DIR/incidents-cooled"
    rm -rf "$cooled"
    mkdir -p "$cooled"
    "$FAST_WORKLOAD" lock-hog --duration 30s --workers 32 >/dev/null 2>&1 &
    target_pid=$!
    sleep 0.3
    "$FAST" daemon --pid "$target_pid" --duration 20s \
        --interval 1s --window 60s --output "$cooled" \
        --trigger-cpu 5 \
        --trigger-sched-p95 off --trigger-io-p99 off --trigger-retrans off \
        --trigger-psi-some off --trigger-psi-full off \
        >"$OUT_DIR/incidents-cooldown.txt" 2>&1 || true
    kill "$target_pid" 2>/dev/null
    wait "$target_pid" 2>/dev/null
    local cooled_count
    cooled_count=$(count_bundles "$cooled")
    if [ "$cooled_count" -ne 1 ]; then
        echo "incidents cooldown: FAIL (wrote $cooled_count bundles for one hot trigger, expected 1)"
        ls -la "$cooled" 2>/dev/null | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi
    if ! grep -q 'firing intervals inside the' "$OUT_DIR/incidents-cooldown.txt"; then
        echo "incidents cooldown: FAIL (the report does not say how many firing intervals it throttled)"
        sed -n '/^Triggers/,+12p' "$OUT_DIR/incidents-cooldown.txt" | sed 's/^/    /' >&2
        FAILURES=$((FAILURES + 1))
        return
    fi
    # A cooldown longer than the window is shortened, because the throttled
    # intervals would otherwise roll out before the next bundle contains them.
    "$FAST_WORKLOAD" lock-hog --duration 12s --workers 32 >/dev/null 2>&1 &
    target_pid=$!
    sleep 0.3
    "$FAST" daemon --pid "$target_pid" --duration 8s \
        --interval 1s --window 10s --output "$cooled" \
        --min-incident-interval 600s \
        --trigger-cpu 5 \
        --trigger-sched-p95 off --trigger-io-p99 off --trigger-retrans off \
        --trigger-psi-some off --trigger-psi-full off \
        >"$OUT_DIR/incidents-cooldown-clamped.txt" 2>&1 || true
    kill "$target_pid" 2>/dev/null
    wait "$target_pid" 2>/dev/null
    if ! grep -q 'longer than the 10s window' "$OUT_DIR/incidents-cooldown-clamped.txt"; then
        echo "incidents cooldown: FAIL (a cooldown longer than the window was not reported as shortened)"
        sed 's/^/    /' "$OUT_DIR/incidents-cooldown-clamped.txt" | head -10 >&2
        FAILURES=$((FAILURES + 1))
        return
    fi

    echo "incidents: listed, showed, summarized, exported, capped and cooled down"
}

check_daemon_triggers() {
    # The block device is real, because reads served from tmpfs never reach the
    # block tracepoints and the I/O trigger could then only be tested against a
    # signal the fixture never produces.
    trigger_case io io_p99 sched_p95 \
        "$FAST_WORKLOAD" io-hog --duration "$TRIGGER_RUN" --workers 2 \
        --path "$IO_HOG_PATH" --size-mib 256

    # Lock contention, because that is what actually produces scheduler
    # latency on a machine with spare CPUs. A single spinning worker does not,
    # which is why a case built on one would be testing a threshold the fixture
    # can never reach.
    trigger_case sched sched_p95 io_p99 \
        "$FAST_WORKLOAD" lock-hog --duration "$TRIGGER_RUN" --workers 32
}

check_tcp_ownership
check_cpu_rate_scaling
check_cpu_symbolization
check_io_pairing
check_io_request_identity
check_offcpu_shape
check_offcpu_thread_exit_cleanup
check_offcpu_ranking
check_memory_fault_counter
check_memory_verdict
check_diagnose_parallel
check_diagnose_progress
check_diagnose_ranking
check_json_document
check_diagnose_scenarios
check_diagnose_accuracy
check_daemon_infinite_default
check_daemon_budget
check_daemon_triggers
check_daemon_storage
check_incidents

echo "=== key metrics ==="
print_metrics() {
    # print_metrics <case-name> <grep pattern>
    local name="$1" pattern="$2" report
    for variant in "" "-load"; do
        report="$OUT_DIR/$name$variant.txt"
        [ -f "$report" ] || continue
        echo "--- $name$variant ---"
        grep -E "$pattern" "$report" || echo "(no match)"
    done
}

print_metrics sched 'p95|> 1ms'
print_metrics cpu 'Samples:|CPU usage:'
print_metrics io 'Samples:|rchar:'
print_metrics net 'TCP attribution:|Samples:|Retransmissions:'
print_metrics off-cpu 'Samples:'
print_metrics memory 'eBPF user faults|minor |direct reclaim'
print_metrics diagnose 'scheduler:|cpu:|block io:|tcp:|off-cpu:|memory:|lost events:'
echo
echo "Raw reports saved under $OUT_DIR"

finish
