#!/bin/sh
# Host-side regression tests for the CI guest-log auditor.
#
# The real gate only runs in GitHub Actions with a kernel build, so the
# decision logic is exercised here against synthetic logs: a complete pass, a
# non-zero run, an unexpected skip, a missing verifier check, the wrong kernel,
# and a failed scenario must each be classified correctly.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CHECK="$ROOT/tools/check-qemu-results.sh"
SCENARIO_COUNT=$(sed -n 's/^SCENARIO_COUNT=//p' "$ROOT/tools/scenarios.sh")
TMP=$(mktemp -d) || exit 1
FAILURES=0

cleanup() {
    rm -rf "$TMP"
}
trap cleanup EXIT

fail() {
    echo "test-qemu-ci: FAIL: $*" >&2
    FAILURES=$((FAILURES + 1))
}

make_good_log() {
    cat >"$1" <<'EOF'
guest: kernel 6.12.115
guest: accelerator tcg
guest: BTF present
guest: tracefs mounted
guest: pressure/memory available
guest: config PSI=y
sched verifier: pass (program loaded and attached)
cpu verifier: pass (program loaded and attached)
io verifier: pass (program loaded and attached)
off-cpu verifier: pass (program loaded and attached)
memory verifier: pass (program loaded and attached)
diagnose verifier: pass (program loaded and attached)
net verifier: pass (program loaded and attached)
TCP ownership contract: pass (attribution, exclusion, IPv6, latency, failed connects, retransmission trigger)
diagnose scenario cpu-saturation: pass (positive, 4s, fixture report checked)
diagnose scenario sched-contention: pass (positive, 4s, fixture report checked)
diagnose scenario block-io: pass (positive, 4s, fixture report checked)
diagnose scenario lock-contention: pass (positive, 4s, fixture report checked)
diagnose scenario memory-pressure: pass (positive, 4s, fixture report checked)
diagnose scenario slow-socket-peer: pass (positive, 4s, fixture report checked)
diagnose scenario mixed-lock-io: pass (mixed, 4s, fixture report checked)
diagnose scenario slow-peer-delay: pass (positive, 4s, fixture report checked)
diagnose scenario idle-control: pass (control, 4s, fixture report checked)
smoke matrix: all cases passed
=== smoke run finished with rc=0 ===
EOF
}

run_check() {
    # run_check <name> <expected-status> [mutator] [accelerator; empty to infer]
    name=$1
    expected=$2
    make_good_log "$TMP/good.log"
    if [ $# -ge 3 ] && ! "$3" "$TMP/good.log"; then
        fail "could not prepare $name fixture"
        return
    fi
    accelerator=${4-tcg}
    set --
    if [ -n "$accelerator" ]; then
        set -- --accelerator "$accelerator"
    fi
    "$CHECK" --log "$TMP/good.log" --kernel 6.12.115 "$@" \
        --psi yes --scenarios "$SCENARIO_COUNT" --output "$TMP/$name.json" >"$TMP/$name.out" 2>&1
    status=$?
    if [ "$status" -ne "$expected" ]; then
        fail "$name exited $status, expected $expected"
        sed 's/^/    /' "$TMP/$name.out" >&2
    fi
}

mutate_rc() { sed -i 's/rc=0/rc=1/' "$1"; }
mutate_skip() { printf 'memory fault counter: SKIP (no memory report from the matrix)\n' >>"$1"; }
mutate_missing_verifier() { sed -i '/memory verifier: pass/d' "$1"; }
mutate_kernel() { sed -i 's/6\.12\.115/6.12.114/' "$1"; }
mutate_scenario() { sed -i 's/diagnose scenario block-io: pass/diagnose scenario block-io: FAIL (no signal)/' "$1"; }
mutate_accel() { sed -i 's/guest: accelerator tcg/guest: accelerator kvm/' "$1"; }
mutate_bootfail() { printf 'Booting the kernel...\nNo working init found.\n' >"$1"; }
mutate_btf() { sed -i '/guest: BTF present/d' "$1"; }
mutate_tracefs() { sed -i '/guest: tracefs mounted/d' "$1"; }
mutate_psi() { sed -i 's/guest: pressure\/memory available/guest: pressure\/memory unavailable/' "$1"; }
mutate_crlf() {
    awk '{ printf "%s\r\n", $0 }' "$1" >"$1.crlf" && mv "$1.crlf" "$1"
}
mutate_crlf_failed() { mutate_rc "$1" && mutate_crlf "$1"; }

run_check good 0
run_check crlf_pinned 0 mutate_crlf
run_check crlf_inferred 0 mutate_crlf ''
run_check crlf_failed 1 mutate_crlf_failed ''
run_check rc 1 mutate_rc
run_check skip 1 mutate_skip
run_check missing_verifier 1 mutate_missing_verifier
run_check kernel 1 mutate_kernel
run_check scenario 1 mutate_scenario
run_check accelerator 1 mutate_accel
run_check bootfail 1 mutate_bootfail
run_check btf 1 mutate_btf
run_check tracefs 1 mutate_tracefs
run_check psi 1 mutate_psi
if "$CHECK" --log "$TMP/good.log" --kernel 6.12.115 --scenarios bogus --psi yes >/dev/null 2>&1; then
    fail "a non-numeric scenario count was accepted"
fi
if "$CHECK" --log "$TMP/good.log" --kernel 6.12.115 --scenarios 0 --psi yes >/dev/null 2>&1; then
    fail "a zero scenario count was accepted"
fi
if "$CHECK" --log "$TMP/good.log" --kernel 6.12.115 --scenarios "$SCENARIO_COUNT" >/dev/null 2>&1; then
    fail "a missing --psi declaration was accepted"
fi

# PSI-off images must prove absence from the guest, and a wrong declaration
# must fail in both directions.
make_good_log "$TMP/nopsi.log"
sed -i \
    -e 's/guest: pressure\/memory available/guest: pressure\/memory unavailable/' \
    -e 's/guest: config PSI=y/guest: config PSI=disabled/' \
    "$TMP/nopsi.log"
if "$CHECK" --log "$TMP/nopsi.log" --kernel 6.12.115 --psi no \
    --scenarios "$SCENARIO_COUNT" --output "$TMP/nopsi.json" >"$TMP/nopsi.out" 2>&1; then
    :
else
    fail "a correct PSI-off cell was rejected"
    sed 's/^/    /' "$TMP/nopsi.out" >&2
fi
if "$CHECK" --log "$TMP/nopsi.log" --kernel 6.12.115 --psi yes \
    --scenarios "$SCENARIO_COUNT" >/dev/null 2>&1; then
    fail "a PSI-off cell declared as PSI-on was accepted"
fi

# The kernel version is matched against the whole line, so a prefix of the
# booted release must fail the audit instead of satisfying it.
make_good_log "$TMP/prefix.log"
if "$CHECK" --log "$TMP/prefix.log" --kernel 6.12 --psi yes \
    --scenarios "$SCENARIO_COUNT" >"$TMP/prefix.out" 2>&1; then
    fail "a prefix kernel version was accepted"
elif ! grep -Fq 'missing:kernel=6.12' "$TMP/prefix.out"; then
    fail "a prefix kernel version failed without naming the kernel"
    sed 's/^/    /' "$TMP/prefix.out" >&2
fi

# A missing option value is a usage error (exit 2), not an unbound-parameter
# crash from the parser.
for option in --log --kernel --accelerator --psi --scenarios --output; do
    if option_output=$("$CHECK" "$option" 2>&1); then
        fail "$option without a value was accepted"
    else
        option_status=$?
        if [ "$option_status" -ne 2 ]; then
            fail "$option without a value exited $option_status, expected 2"
        elif ! printf '%s\n' "$option_output" | grep -Fq "check-qemu-results: $option requires a value"; then
            fail "$option without a value did not name the option"
        elif ! printf '%s\n' "$option_output" | grep -Fq 'Usage: tools/check-qemu-results.sh'; then
            fail "$option without a value did not print the usage message"
        elif printf '%s\n' "$option_output" | grep -Fq 'parameter not set'; then
            fail "$option without a value leaked a shell diagnostic"
        fi
    fi
done

# The cell record is written on both outcomes so a failed job still has one.
if [ ! -s "$TMP/rc.json" ]; then
    fail "a failing run did not write a cell record"
fi
if ! grep -q '"result":"pass"' "$TMP/good.json"; then
    fail "a passing run did not write result=pass"
fi
if ! grep -q '"result":"fail"' "$TMP/rc.json"; then
    fail "a failing run did not write result=fail"
fi
if ! python3 - "$TMP" <<'PY'
import json
import sys
from pathlib import Path

for name, expected in (
    ("crlf_pinned", "pass"),
    ("crlf_inferred", "pass"),
    ("crlf_failed", "fail"),
):
    record = json.loads((Path(sys.argv[1]) / f"{name}.json").read_bytes())
    assert record["schema"] == "rand-fast/qemu-cell/v1", name
    assert record["accelerator"] == "tcg", name
    assert record["result"] == expected, name
    assert record["problems"] == ("" if expected == "pass" else "missing:rc=0"), name
PY
then
    fail "CRLF logs did not produce the expected cell JSON"
fi

if [ "$FAILURES" -ne 0 ]; then
    echo "test-qemu-ci: $FAILURES case(s) failed" >&2
    exit 1
fi
echo "test-qemu-ci: pass, rc, skip, missing-verifier, kernel, prefix-kernel, missing-option-value, scenario, accelerator, boot, BTF, tracefs, PSI and CRLF cases passed"
