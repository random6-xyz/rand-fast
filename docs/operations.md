# Operating the flight recorder

This guide is for the person who runs `fast daemon` on a server and reads what
it recorded later. It does not explain the measurements themselves; the
[reference](reference.md#flight-recorder) does that.

## Start the recorder

```bash
sudo fast daemon --pid 1234
```

The recorder runs until it is interrupted or the target exits. Run
`sudo fast daemon --pid 1234 --duration 0s` when you want an unbounded run
explicitly, and set `--output` when the default path is not the right place.

`fast daemon --help` lists the thresholds, the interval and window lengths, and
the retention options. The defaults are chosen for a long-running server: a one
second interval, a 60 second window, and a 512 MiB cap on the output directory.

Every trigger is on by default except `--trigger-cpu`. The retransmission
trigger counts connections whose socket owner is proven; if the recorder cannot
read the target's descriptors or socket tables it says so at startup and warns
that the trigger cannot fire, and `--trigger-retrans off` silences that
warning.

### Under systemd

`contrib/systemd/rand-fast@.service` is a template unit that starts a recorder
for one process ID. It runs `/usr/local/bin/fast`, and neither the release
archive nor a source build puts the binary there: the archive extracts a bare
`fast` into the unpacked directory and a build leaves `target/release/fast`.
Install the binary at the path the unit names before enabling it:

```bash
sudo install -D -m 0755 fast /usr/local/bin/fast
sudo install -D -m 0644 contrib/systemd/rand-fast@.service /etc/systemd/system/rand-fast@.service
sudo systemctl daemon-reload
sudo systemctl enable --now rand-fast@1234
```

A release archive ships a copy of the unit next to `fast`, so use
`rand-fast@.service` in place of `contrib/systemd/rand-fast@.service` on the
second line when installing from an archive rather than from a checkout.

The unit runs as root with `StateDirectory=rand-fast`, so bundles land in
`/var/lib/rand-fast/incidents`, and keeps the newest 200 bundles. It leaves
every trigger at its default, so a burst of attributed retransmissions writes
an incident as a slow scheduler or block device does. It writes at
most one bundle a minute (`--min-incident-interval 60s`, the default), so a
trigger that stays hot for ten minutes produces ten bundles rather than six
hundred near-identical ones. Raise the interval on a host whose
slow episodes last minutes, and set `0s` only when every firing interval has to
be a separate bundle. A value longer than `--window` is shortened to the window,
because a throttled interval reaches the next bundle only while it is still in
the window; the recorder warns when it shortens one. Restarting the unit
restores the previous window when it can.

A recorder is tied to a process ID, which is not stable across a redeploy.
Start a new instance with the new PID and stop the old one; do not point two
recorders at the same output directory, because both would rotate the other's
bundles.

#### What the unit can read

`CapabilityBoundingSet=` is an allowlist, not an addition: systemd runs the
service with those capabilities and no others, so a capability left out is one
root no longer has. The shipped unit grants six:

| Capability | Why the recorder needs it |
| --- | --- |
| `CAP_BPF`, `CAP_PERFMON` | Load the eBPF object and open perf events (kernel 5.8+) |
| `CAP_SYS_ADMIN` | The same, on kernels before 5.8 |
| `CAP_SYS_RESOURCE` | Raise `RLIMIT_MEMLOCK` for the maps and ring buffers the loader asks for |
| `CAP_SYS_PTRACE` | Pass procfs's ptrace check on `/proc/<pid>/fd` |
| `CAP_DAC_READ_SEARCH` | Read `/proc/<pid>/net/tcp{,6}` regardless of their ownership bits |

The two read capabilities are the ones a narrowed service needs and an
unconfined root shell hides. Socket ownership is evidenced by listing the
target's descriptors in `/proc/<pid>/fd` and matching their inodes against the
namespace's socket table. Listing another user's descriptors passes a ptrace
check, which needs `CAP_SYS_PTRACE` (or the same user as the target); a uid 0
process whose bounding set drops it is refused like anyone else. That is the
normal case for this unit, since it supervises a non-root service.

When a read is refused, the recorder says so and keeps measuring everything
else. `cannot list /proc/<pid>/fd: Permission denied` (or the `/proc/<pid>/net`
equivalent) makes socket ownership unavailable, so TCP is reported as
unavailable with that reason, no connection is attributed, no retransmission
count is published, and the recorder warns at startup that
`--trigger-retrans` is configured but cannot fire. The scheduler, CPU, block
I/O, off-CPU and memory collectors do not read those tables and are unaffected.
`--trigger-retrans off` silences the warning; the honest fix is to restore the
capability, or to run the recorder as the same user as the target.

The rest of the unit's hardening does not read the target at all:
`ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=yes`,
`RestrictAddressFamilies=AF_UNIX AF_NETLINK`, `LockPersonality=yes` and
`NoNewPrivileges=yes` leave `/proc` readable and `/var/lib/rand-fast`
writable, which is all the recorder needs. Verify a local change to the set
with `tools/test-systemd-unit.sh`; the host gate runs it.

## Read what was recorded

```bash
sudo fast incidents list
sudo fast incidents show latest
sudo fast incidents summary --since 24h
sudo fast incidents export latest --format markdown --output incident.md
```

`list` prints one row per incident, newest first. A bundle whose manifest cannot
be parsed is still listed, marked `unreadable` in the `COMPLETE` column, with
the reason it could not be parsed printed beneath the table. The "Not shown"
note counts only what was actually left out: unreadable bundles excluded by
`--since` (or past `--limit`), entries that are not bundles, and, when `--since`
is used, bundles that carry no recorded time. `show` prints one bundle in full.
`export` writes the bundle's own `summary.txt` (or a generated report when it
is missing) to a file or to standard output; it refuses to overwrite an
existing file without `--force`.

`summary` counts the bundles in the `--since` window. Its `Bundles:` line states
the window total (readable plus unreadable) and the directory total, so the
window counts always add up; without `--since` the window is the whole
directory.

Read commands never need eBPF and never write to the incident directory. They
require only the file permissions to read it, so a root-owned production
directory can be read with `sudo`, and a user's own recordings can be read
without it. `--dir` selects another directory; the default follows the same
rule as the daemon.

Rotation deletes the oldest bundles. A read command can only report what is
still on disk, and no command reconstructs a deleted incident: `summary` says so
explicitly. If you need a long history, export the bundles you care about.

### Bundles written before v0.4.0

A bundle written by v0.3.0 has no wall-clock time in its manifest; it records
only how far it was into its own recording. `fast incidents` shows such a
bundle as `-` in the time column, never guesses a time from the file's
modification time, and leaves it out of any `--since` window while counting it.
Everything else about the bundle is read normally.

## Retention

Two independent caps apply, and both are checked after each incident write:

- `--max-disk-bytes` (default `512m`) bounds the bytes the directory holds.
- `--max-incidents` (default off) bounds the number of bundles.

When the directory is over a cap, the oldest bundles are removed first, and the
incident that just triggered is never removed. Rotation only deletes bundles it
can prove the recorder created: the ownership marker, the expected file set,
and file ownership are re-checked immediately before deletion. Anything else,
including bundles from an older version and unrelated files, is counted and
left in place. Both caps are soft: an oversized or unreadable entry can leave
the directory over its cap, and the recorder warns when that happens.

For a host that trips often, set both: a byte cap alone bounds the disk but can
leave thousands of small bundles, which makes `list` and `summary` slow to read.

## Troubleshooting

- `unsafe incident output`: the output path has an untrusted ancestor, a
  symlink, or group/world-writable permissions. Choose a trusted path; see the
  [reference](reference.md#output-and-retention).
- `no readable incident`: the directory holds nothing a reader can use. Check
  `list` for the entries it skipped and why.
- `is unreadable` or `is damaged`: a bundle was changed after the recorder
  wrote it, or a write was interrupted. The message names the file; the bundle
  is not repaired or guessed at.
- `cannot list /proc/<pid>/fd: Permission denied`, followed by
  `--trigger-retrans is configured but cannot fire`: the recorder cannot read
  the target's descriptors, so no connection can be attributed. Under systemd
  this means the unit's `CapabilityBoundingSet` was narrowed further than the
  shipped one; `CAP_SYS_PTRACE` is what the ptrace check on `/proc/<pid>/fd`
  asks for, and the other collectors keep working without it.
- The systemd unit fails to start with `ExecStart` and status 203/EXEC: the
  binary is not at `/usr/local/bin/fast`. Install it there as shown under
  [Under systemd](#under-systemd).
- The daemon exits when the target exits. For a service that restarts often,
  supervise the recorder and restart it with the new process ID.
