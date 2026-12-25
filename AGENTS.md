# Working on rand-fast

- Start in `fast/src/` for CLI, collectors, reporting, and incident bundles.
  `fast-common/` and `fast-ebpf/` define the userspace-to-kernel boundary.
- Run `tools/verify.sh` for the host gate. It builds the eBPF object but does
  not exercise the kernel verifier. For runtime changes, run the real-kernel
  QEMU gate and audit the guest log as described in
  [Development](docs/development.md#qemu-gate).
- Consult the [CLI reference](docs/reference.md) before changing an output
  schema or an incident bundle. Keep compatibility tests with the code.

# Project tracking

- Issues and tasks for this repository are tracked in the shared GitHub Project
  `random6` (#4, owner `random6-xyz`):
  https://github.com/users/random6-xyz/projects/4
- Create work as repository issues, then add each issue to the project:
  `gh project item-add 4 --owner random6-xyz --url <issue-url>`.
- Set project fields when starting: Priority (P0-P3), Area
  (ebpf/cli/ci/docs/web/ops), Size (S/M/L).
- Status lifecycle: `Todo` -> `In Progress` -> `In Review` -> `Done`. Closing
  the issue marks it `Done` automatically.
- Break down work with sub-issues (auto-added to the project) or tasklists. Use
  draft items only for ad-hoc tasks that do not yet belong to a repository.
- Keep the repository issue as the source of truth; do not duplicate it as a
  draft item.
