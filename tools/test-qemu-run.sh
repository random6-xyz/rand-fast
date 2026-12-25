#!/bin/sh
# Host-side regression tests for qemu-run.sh argument parsing.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
QEMU_RUN="$ROOT/tools/qemu-run.sh"
FAILURES=0

run_help_case() {
    name=$1
    shift
    if output=$(sh "$QEMU_RUN" "$@" 2>&1); then
        echo "test-qemu-run: $name passed"
    else
        status=$?
        echo "test-qemu-run: FAIL $name exited $status"
        printf '%s\n' "$output"
        FAILURES=$((FAILURES + 1))
    fi
}

run_help_case separated-duration --duration 10s --help
run_help_case equals-duration --duration=10s --help
run_help_case keep-and-duration --keep --duration 10s --help

# --help must print the whole header: every documented option and the exit
# status, not a truncated slice that drops SKIP_BUILD/ACCEL/QEMU_SMOKE_CASE.
if help_output=$(sh "$QEMU_RUN" --help 2>&1); then
    for token in 'Usage:' '--keep' '--duration' 'FAST' 'KERNEL' 'CPUS' \
        'MEM_MB' 'OUT_DIR' 'DURATION' 'RANK_EVAL' 'RANK_REPETITIONS' \
        'QEMU_TIMEOUT' 'SKIP_BUILD' 'ACCEL' 'QEMU_SMOKE_CASE' 'Exit status:'; do
        if ! printf '%s\n' "$help_output" | grep -Fq -- "$token"; then
            echo "test-qemu-run: FAIL --help omitted '$token'"
            FAILURES=$((FAILURES + 1))
        fi
    done
    # The QEMU_SMOKE_CASE line must name every value the case guard accepts,
    # not only the smoke cases: `bench` runs the paired benchmark in the guest
    # and the header used to list `all` and `tcp-ownership` alone.
    guard=$(sed -n 's/^case "\$QEMU_SMOKE_CASE" in \([^)]*\)).*/\1/p' "$QEMU_RUN")
    if [ -z "$guard" ]; then
        echo "test-qemu-run: FAIL could not read the QEMU_SMOKE_CASE guard"
        FAILURES=$((FAILURES + 1))
    else
        case_help=$(printf '%s\n' "$help_output" | grep -F -- 'QEMU_SMOKE_CASE' | head -n 1)
        for value in $(printf '%s\n' "$guard" | tr '|' ' '); do
            if ! printf '%s\n' "$case_help" | grep -Fq -- "$value"; then
                echo "test-qemu-run: FAIL the QEMU_SMOKE_CASE help line omits '$value'"
                FAILURES=$((FAILURES + 1))
            fi
        done
    fi
    if printf '%s\n' "$help_output" | grep -Fq 'not attached'; then
        echo "test-qemu-run: FAIL --help still says the TCP programs are not attached"
        FAILURES=$((FAILURES + 1))
    fi
    if printf '%s\n' "$help_output" | grep -Fq 'set -u'; then
        echo "test-qemu-run: FAIL --help printed script code instead of the header"
        FAILURES=$((FAILURES + 1))
    fi
else
    status=$?
    echo "test-qemu-run: FAIL --help exited $status"
    printf '%s\n' "$help_output"
    FAILURES=$((FAILURES + 1))
fi

# The smoke matrix never runs ss, so the runner must not stage it or promise an
# RTT cross-check that does not exist.
if grep -Eq 'stage_iproute2_tool|RTT cross-check|ss -ti' "$QEMU_RUN"; then
    echo "test-qemu-run: FAIL qemu-run still stages ss for a cross-check that never runs"
    FAILURES=$((FAILURES + 1))
fi

if output=$(sh "$QEMU_RUN" --definitely-unknown 2>&1); then
    echo "test-qemu-run: FAIL unknown option was accepted"
    FAILURES=$((FAILURES + 1))
else
    status=$?
    if [ "$status" -eq 2 ] && printf '%s\n' "$output" | grep -Fq 'unknown argument: --definitely-unknown'; then
        echo "test-qemu-run: unknown option rejected"
    else
        echo "test-qemu-run: FAIL unknown option had unexpected result (status=$status)"
        printf '%s\n' "$output"
        FAILURES=$((FAILURES + 1))
    fi
fi

if output=$(sh "$QEMU_RUN" --duration 2>&1); then
    echo "test-qemu-run: FAIL missing duration value was accepted"
    FAILURES=$((FAILURES + 1))
else
    status=$?
    if [ "$status" -eq 2 ] && printf '%s\n' "$output" | grep -Fq -- "--duration requires a value"; then
        echo "test-qemu-run: missing duration value rejected"
    else
        echo "test-qemu-run: FAIL missing duration had unexpected result (status=$status)"
        printf '%s\n' "$output"
        FAILURES=$((FAILURES + 1))
    fi
fi

# A smoke case the guard does not know must be rejected, not treated as `all`.
if output=$(QEMU_SMOKE_CASE=bogus sh "$QEMU_RUN" 2>&1); then
    echo "test-qemu-run: FAIL invalid QEMU_SMOKE_CASE was accepted"
    FAILURES=$((FAILURES + 1))
else
    status=$?
    if [ "$status" -eq 2 ] && printf '%s\n' "$output" | grep -Fq 'invalid QEMU_SMOKE_CASE'; then
        echo "test-qemu-run: invalid QEMU_SMOKE_CASE rejected"
    else
        echo "test-qemu-run: FAIL invalid QEMU_SMOKE_CASE had unexpected result (status=$status)"
        printf '%s\n' "$output"
        FAILURES=$((FAILURES + 1))
    fi
fi

# The accelerator override must reject a typo instead of silently choosing one.
tmp_kernel=$(mktemp) || exit 1
if output=$(ACCEL=bogus KERNEL="$tmp_kernel" sh "$QEMU_RUN" 2>&1); then
    echo "test-qemu-run: FAIL invalid ACCEL was accepted"
    FAILURES=$((FAILURES + 1))
else
    status=$?
    if [ "$status" -eq 1 ] && printf '%s\n' "$output" | grep -Fq 'ACCEL must be auto, kvm or tcg'; then
        echo "test-qemu-run: invalid ACCEL rejected"
    else
        echo "test-qemu-run: FAIL invalid ACCEL had unexpected result (status=$status)"
        printf '%s\n' "$output"
        FAILURES=$((FAILURES + 1))
    fi
fi
rm -f "$tmp_kernel"

if [ "$FAILURES" -ne 0 ]; then
    echo "test-qemu-run: $FAILURES failure(s)" >&2
    exit 1
fi
echo "test-qemu-run: all argument parsing and help cases passed"
