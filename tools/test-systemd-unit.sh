#!/bin/sh
# Host-side checks for the shipped systemd unit and the procedure around it.
#
# There is no systemd in the host gate, so the proof is the unit text: the
# binary ExecStart names is the one the documented install step puts in place,
# the capability bounding set grants what reading another user's /proc tables
# needs, it does not grant what the recorder never uses, and the operations
# guide tells the operator both what the unit can read and what happens when a
# read is refused.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
UNIT="$ROOT/contrib/systemd/rand-fast@.service"
OPS="$ROOT/docs/operations.md"
README="$ROOT/README.md"
PACKAGE="$ROOT/tools/package-release.sh"
FAILURES=0

fail() {
    echo "test-systemd-unit: FAIL: $*" >&2
    FAILURES=$((FAILURES + 1))
}

for file in "$UNIT" "$OPS" "$README" "$PACKAGE"; do
    [ -r "$file" ] || fail "missing $file"
done

# --- the binary ExecStart runs is the binary the docs install ----------------

exec_line=$(grep -m 1 '^ExecStart=' "$UNIT" 2>/dev/null)
if [ -z "$exec_line" ]; then
    fail "the unit has no ExecStart="
    exec_bin=
else
    exec_bin=$(printf '%s\n' "$exec_line" | sed -n 's/^ExecStart=\([^ ][^ ]*\).*/\1/p')
    [ -n "$exec_bin" ] || fail "cannot read the binary out of: $exec_line"
    case "$exec_bin" in
        /*) ;;
        *) fail "ExecStart is not an absolute path: $exec_bin" ;;
    esac
    # The unit runs the recorder, not the single-shot commands.
    printf '%s\n' "$exec_line" | grep -Fq ' daemon ' \
        || fail "ExecStart does not run the daemon: $exec_line"
fi

# Each documented procedure must install the binary at the exact path ExecStart
# names. A command that installs it somewhere else is the defect that shipped:
# the unit pointed at /usr/local/bin/fast and nothing ever put it there.
check_install_step() {
    file=$1
    label=$2
    line=$(grep -E '^[[:space:]]*(sudo )?install .*fast[[:space:]]+/' "$file" 2>/dev/null | head -n 1)
    if [ -z "$line" ]; then
        fail "$label has no install command for the fast binary"
        return
    fi
    dest=$(printf '%s\n' "$line" | awk '{ print $NF }')
    if [ -n "$exec_bin" ] && [ "$dest" != "$exec_bin" ]; then
        fail "$label installs the binary to $dest but ExecStart runs $exec_bin"
    fi
    case "$line" in
        *"-m 0755"*) ;;
        *) fail "$label installs the binary without mode 0755: $line" ;;
    esac
}

check_install_step "$OPS" "docs/operations.md"
check_install_step "$README" "README.md"

# The guide has to name the unit file the repository actually ships, and the
# release archive has to carry it so the documented step works off a release.
if ! grep -Fq 'contrib/systemd/rand-fast@.service' "$OPS"; then
    fail "docs/operations.md does not name contrib/systemd/rand-fast@.service"
fi
if grep -Fq 'release archive ships' "$OPS"; then
    grep -Fq 'contrib/systemd/rand-fast@.service' "$PACKAGE" \
        || fail "docs/operations.md says the archive ships the unit but package-release.sh does not"
fi

# --- the capability bounding set --------------------------------------------

caps_line=$(grep -m 1 '^CapabilityBoundingSet=' "$UNIT" 2>/dev/null)
if [ -z "$caps_line" ]; then
    fail "the unit has no CapabilityBoundingSet="
    caps=
else
    caps=$(printf '%s\n' "$caps_line" | sed -n 's/^CapabilityBoundingSet=//p')
fi

has_cap() {
    for cap in $caps; do
        [ "$cap" = "$1" ] && return 0
    done
    return 1
}

# Loading eBPF and opening perf events, and reading another user's /proc
# tables: the shipped set dropped the last two, which cost TCP attribution.
for required in CAP_BPF CAP_PERFMON CAP_SYS_ADMIN CAP_SYS_RESOURCE CAP_SYS_PTRACE CAP_DAC_READ_SEARCH; do
    has_cap "$required" || fail "CapabilityBoundingSet is missing $required"
done

# The bounding set is an allowlist; granting more than the recorder uses is the
# other way to get it wrong. These are the capabilities a root service would
# hold by default and that nothing in this program needs.
for forbidden in CAP_SYS_MODULE CAP_SYS_RAWIO CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_OVERRIDE \
    CAP_SETUID CAP_SETGID CAP_SYS_CHROOT CAP_MKNOD CAP_AUDIT_WRITE; do
    has_cap "$forbidden" && fail "CapabilityBoundingSet grants $forbidden, which the recorder does not use"
done

# Hardening that keeps the target's /proc readable stays.
for directive in 'NoNewPrivileges=yes' 'User=root' 'ProtectSystem=strict' \
    'ProtectHome=read-only' 'PrivateTmp=yes' 'LockPersonality=yes' 'StateDirectory=rand-fast'; do
    grep -Fqx "$directive" "$UNIT" || fail "the unit lost $directive"
done

# The unit has to say why it grants what it grants; a bare capability list is
# the next reader's puzzle.
for cap in $caps; do
    grep -Eq "^#[^A-Za-z]*.*$cap" "$UNIT" || fail "the unit does not explain $cap in a comment"
    grep -Fq -- "$cap" "$OPS" || fail "docs/operations.md does not say what $cap is for"
done

# --- what the operator is told ----------------------------------------------

# The guide has to state the outcome of a refused read, not only the happy path.
for token in 'CAP_SYS_PTRACE' 'ptrace' 'cannot list /proc/<pid>/fd' \
    '--trigger-retrans' 'cannot fire' 'unavailable'; do
    grep -Fq -- "$token" "$OPS" || fail "docs/operations.md does not mention '$token'"
done

if [ "$FAILURES" -ne 0 ]; then
    echo "test-systemd-unit: $FAILURES failure(s)" >&2
    exit 1
fi
echo "test-systemd-unit: unit capabilities, install path and docs agree"
