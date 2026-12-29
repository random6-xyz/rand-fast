# Development

## Project structure

- `fast/`: CLI, collectors, diagnosis, reporting, and flight recorder.
- `fast-ebpf/`: eBPF programs loaded into the kernel.
- `fast-common/`: types shared by kernel and userspace.
- `tools/`: verification, QEMU runner, release packaging, test workloads, and
  the pinned kernel pipeline under `tools/kernel/`.
- `fast/tests/fixtures/tracepoints/`: tracepoint layout test fixtures.

## Build

Source builds need Rust nightly with `rust-src`, LLVM 19, and `bpf-linker`
0.9.x. The repository's `rust-toolchain.toml` selects nightly and `rust-src`.
With LLVM 19 already installed, install the linker and build:

```bash
LLVM_SYS_191_PREFIX=/usr/lib/llvm-19 cargo install bpf-linker --version 0.9.14
cargo build --release
```

The build produces `target/release/fast`, `target/release/sched-workload`, and
`target/release/fast-workload`. Release packaging also requires `cargo-about`
0.9.2 to generate third-party license notices. `tools/package-release.sh` packs
the binary, the systemd unit, the README, the three guides it links to
(`docs/reference.md`, `docs/operations.md`, `docs/development.md`), both license
files and the third-party notices. A relative link in a packaged document whose
target the archive does not carry, such as `../fast/src/scoring.rs` or a guide
outside that set, is rewritten to the repository at the release tag, so an
extracted archive is readable offline and no packaged link is dead.

## Verification

`tools/verify.sh` runs the development gate:

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo build --release`
4. `cargo test --workspace`
5. `tools/test-qemu-smoke.sh`: mock verifier/load failure propagation and child
   cleanup
6. `tools/test-qemu-run.sh`: runner argument handling
7. `tools/test-scenarios.sh`: the scenario manifest and the generated guest
   table agree, including fixture-argument quoting
8. `tools/test-rank-eval.sh`: the ranking gate rejects missing, empty, and wrong
   runs
9. `tools/test-qemu-ci.sh`: the CI guest-log audit rejects partial runs
10. `tools/test-bench.sh`: the paired benchmark accepts valid and rejects
    zero-work runs
11. `tools/test-bench-check.sh`: the calibrated gate detects regressions and
    missing data
12. `tools/test-kernel-build.sh`: the kernel pin table and build failure paths
13. `python3 tools/test-kernel-changes.py`: the PR change classifier catches
    kernel-sensitive paths and reports comparison errors
14. `tools/check-license-metadata.sh`: workspace license metadata
15. `tools/test-systemd-unit.sh`: the systemd unit's capability bounding set,
    the install path its `ExecStart` names, and what the operations guide
    tells the operator about both
16. `tools/test-package-release.sh`: the release archive carries the guides the
    README links to, every link in a packaged document resolves inside the
    archive or to a repository URL pinned to the release tag, and a source
    link that points outside the shipped set is rewritten that way

The gate succeeds only when the script exits zero. The eBPF verifier and real
kernel behavior require the separate QEMU gate below; a host-only gate is not a
substitute for it.

Workspace tests pin each command's JSON envelope and representative payload
encoding. Incident tests check the files and completion marker written by the
recorder and the reader's handling of complete, incomplete, legacy, damaged,
symlinked, oversized, and permission-denied bundles. The QEMU smoke matrix's
`check_incidents` case records a real bundle in the guest, then lists, shows,
summarizes, exports, and caps it.

### Diagnosis scenarios

`tools/scenarios.json` is the single source of truth for the diagnosis matrix:
each scenario declares its fixture, optional background commands, the
prerequisites it genuinely needs, its collection duration, and the evidence the
guest must observe. `tools/scenarios-generate.sh` turns it into the
dependency-free `tools/scenarios.sh` table that `tools/qemu-smoke.sh` sources;
`tools/test-scenarios.sh` fails the gate when the two disagree. Edit the JSON,
rerun the generator, and commit both.

A required prerequisite that is missing fails the scenario. The only
prerequisites currently declared are `tracefs`, `btf`, a real `block_device`
(the guest's ext4 virtio disk), and `cpu2`; PSI is not required by any
scenario. Fixtures write `--report` JSON themselves, so each case has an
independent record of its operations and latency next to the collector's
measurement, and `--ready-file` replaces fixed sleeps during startup.

Scenario kinds separate proof from ranking work: `positive` cases must produce
the declared measurement, `mixed` cases must produce both declared signals and
one accepted cause, and the `control` case must not report any bottleneck
cause. `sched-contention` is a measurement case rather than a top-1 case: on a
small emulated guest the fixture target's own sleep can dominate the report, so
the smoke matrix asserts that the scheduler signal was measured, while the
repeated ranking evaluation records where the cause ranked.

### Real-kernel CI gate

The `qemu-real-kernel` job in `.github/workflows/ci.yml` runs the PSI-enabled
6.12.115 cell only for a pull request that `tools/kernel/changes.py` classified
as user-space (`kernel == 'false'`). The expanded `kernel-matrix` runs on
weekly, main-push, and manual events, and on a pull request with the
`kernel-matrix` label, kernel-sensitive changes, or a failed classifier; its
cells are 6.1.191, 6.6.161, and 7.2.15 with PSI and 6.12.115 without PSI.
`tools/kernel/changes.py` compares the PR head with the merge base and
classifies only the paths that can change what a kernel does with the program:
the eBPF crates, the collectors that read a tracepoint or a socket, the build
inputs of the embedded object, the harness, and the workflow itself. Report
formatting, the daemon, incidents, the CLI, and the documentation cannot change
that surface, so a change there runs the single 6.12.115 gate cell only. A PR
skips the expanded matrix only when classification succeeds, reports no
relevant changes, and the label is absent. Each cell provisions QEMU and kernel
build tools, builds its kernel from the verified tarball in
`tools/kernel/kernels.tsv` with the profile's config fragment, restores the
release binaries built once by the `build` job, boots the guest with
`tools/qemu-run.sh`, and audits the log with `tools/check-qemu-results.sh`.

The audit is what makes the job meaningful: a missing BTF/tracefs facility, a
required verifier check that did not run, any `SKIP` line, a scenario failure,
the wrong kernel version, or a non-zero guest exit fails the job. No skip is
accepted; the TCP programs are attached and verified like every other
collector. One fresh boot is retried only when the first guest panicked under
TCG (`guest-attempt1.log` is kept); a second failure, or a non-panic failure,
fails the job. Each cell always uploads the guest logs, `qemu-status.txt`, the
kernel config and build record, the cell record, and the loader diagnostics,
including on failure.

The pinned cells are Linux 6.1.191, 6.6.161, 6.12.115 and 7.2.15, plus a
6.12.115 build with PSI deliberately disabled. The PSI-off cell is the negative
capability case: memory pressure must be reported as unavailable, never as
zero, while the required non-PSI checks still pass. The 6.12.115 default cell
is the per-pull-request gate; the rest of the matrix is the compatibility gate.
The tested-kernel support policy is recorded in
[the reference](reference.md#compatibility-and-limitations). The kernel cache is keyed by the
version, the config fragment, and the build script, so a source change rebuilds
and an unchanged matrix does not.

GitHub-hosted runners have no `/dev/kvm`, so the job runs under QEMU's TCG
emulation with a 25-minute guest timeout and a 60-minute job timeout. The
release binaries are built once by the `build` job and restored as an
artifact, so a cell spends its time on the kernel build and the guest, not on
recompiling the product. The measured durations and the reasoning behind the
limits are recorded in [CI duration](ci-duration.md). The same path is
reproducible on a KVM host with `ACCEL=tcg CPUS=2 tools/qemu-run.sh`, and
`SKIP_BUILD=1` makes it reuse an existing `target/release` tree instead of
rebuilding it. `QEMU_TIMEOUT` bounds the guest
and `CPUS`/`MEM_MB` keep the guest inside the runner. A self-hosted runner with
`/dev/kvm` uses KVM automatically and records the accelerator in the log. The
local reproduction is the same command sequence documented above, with the
`KERNEL` path printed by `tools/kernel/build.sh 6.12.115`.

### Ranking accuracy

Ranking accuracy is measured separately by `tools/rank-eval.sh`, which repeats
every declared scenario (`RANK_REPETITIONS`, default 3), keeps each diagnose
document and fixture report under `$OUT_DIR/rank/raw/`, and writes
`runs.tsv`, `rank-report.json`, and `rank-summary.txt`. The guest has no shared
filesystem with the host, so the guest init prints the report, the row table,
the summary, and every raw document into the console log that `qemu-run.sh`
keeps as `$OUT_DIR/guest.log`; those are the CI artifacts. A host run leaves
the same content as files under `$RANK_OUT`.

The report separates two things that must not be confused:

- **Deterministic checks**: every run must satisfy its scenario's declared
  measurements and causes, including the control's excluded causes. A single
  violation fails the run.
- **Descriptive rates**: top-1 and top-3 rates, control false positives,
  missing-evidence runs, and lost-event runs are published so a systematic
  misclassification can be argued from data rather than guessed at.

Scoring is changed only when these rates show a reproduced misclassification;
the raw documents stay in the artifact set so the change can be checked. The
`sched-contention` scenario is a measurement case: a batch-scheduled periodic
sleeper (`--period 1ms`) and four CPU-bound contention workers
(`--contention-workers 4`) share one allowed CPU in the observed process, so
the smoke matrix proves that scheduler latency was measured and that the
fixture itself reported contention, while the repeated evaluation records where
the scheduler cause ranked. The manifest does not require that cause to be
top-1.
Enable the evaluation with `RANK_EVAL=1 tools/qemu-run.sh` (the guest repeats
the matrix once more and gates on the deterministic checks).

### QEMU gate

Run the real-kernel tests inside QEMU without host root. Provide an appropriate
kernel image explicitly; the runner's built-in default points to a
machine-specific build path. The host needs `qemu-system-x86_64`, `cpio`, `busybox`, `e2fsprogs`, a C
compiler capable of static linking, and the source build requirements above.
KVM is used when `/dev/kvm` is usable; otherwise the runner falls back to TCG.
`ACCEL=auto|kvm|tcg` overrides that choice (`kvm` fails instead of falling
back, `tcg` forces the emulated path used by GitHub-hosted runners), and
`QEMU_TIMEOUT` bounds the guest.

```bash
KERNEL=/path/to/bzImage tools/qemu-run.sh --duration 5s
RANK_EVAL=1 KERNEL=/path/to/bzImage tools/qemu-run.sh
```

The runner builds release binaries and an initramfs, boots the guest under KVM
or TCG, runs `tools/qemu-smoke.sh` in the guest, and prints the results. `OUT_DIR`
selects the host staging directory; `CPUS`, `MEM_MB`, `FAST`, and `DURATION`
provide other overrides. `--keep` retains generated artifacts. The guest is
packed with root-owned files and normal permissions to exercise incident
storage as on a real root filesystem.

The matrix covers collector verifier/load paths, scheduler contention, CPU
sampling and stacks, block I/O attribution, off-CPU waits, memory and PSI,
diagnosis ranking, daemon triggers and storage, and the TCP ownership contract.
The TCP case attaches every TCP program, so the guest runs the real verifier
for them.

For support work, the hidden `fast debug tcp-sockets --pid <PID> [--format json]`
prints only what procfs proves about the target: the sockets it holds, their
inodes and kernel retransmission counters, and any listener address that more
than one socket binds. It runs no collector and prints no RTT or rate.

`QEMU_SMOKE_CASE=tcp-ownership` runs only that case, which is the one to use
while working on attribution. It starts two `net-hog` fixtures (the target and
an unrelated process), attaches after their connections already exist, and
then drives a `tcp-lifecycle` fixture through IPv6, a reused 4-tuple, a
starved handshake, two failed connects and a socket handed to a forked child
with `SCM_RIGHTS`. The assertions are in `check_tcp_ownership` in
`tools/qemu-smoke.sh`: an attributed endpoint the target does not hold, or an
endpoint from the unrelated process, fails the case.

The CI gate uses the pinned Linux 6.12.115 build with `CONFIG_PSI=y`, four
vCPUs, and TCG on GitHub-hosted runners. With a different local image, audit
`$OUT_DIR/guest.log` with `tools/check-qemu-results.sh`, passing the expected
kernel release with `--kernel` and its PSI setting with `--psi yes|no`.
Record the image and accelerator separately from the pinned CI results.
Latency and cost vary by accelerator and host; the daemon CPU budget is
reported but not enforced under TCG.
