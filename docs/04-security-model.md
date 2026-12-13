# 4. Security Model

## 4.1 Security goals

1. Atala must not make the host less secure than it was without Atala.
2. Atala must never change the system it observes (read-only policy).
3. Privilege is confined to the smallest possible component.
4. Collected data cannot be turned into actions (no command execution from
   event content).
5. Atala's own state (database, sockets, config) is protected from other
   unprivileged users.
6. Failures and blind spots are visible to the user.

## 4.2 Non-goals and honest limits

- **Kernel compromise.** An attacker with kernel or root control can disable,
  blind or deceive any local EDR, including Atala. Atala can at best detect
  some of the steps leading to that point.
- **Tamper-proofing.** Atala does not try to hide from or resist root. It
  reports when its own components stop unexpectedly [Planned].
- **Completeness.** Atala does not detect every malicious behaviour. Rules
  cover documented scenarios; everything else is a known gap.

## 4.3 Threat model (summary)

| Actor | Capability | Atala's stance |
|---|---|---|
| Malicious process running as the desktop user | Runs code, writes user files, adds user persistence | Primary detection target: rules for temporary/hidden-directory execution, user persistence and shell startup files [Implemented, Phase 4]. Alerts are raised when `atala detect` or `atala reconcile` runs, not in real time |
| Malicious process that obtained root | Full control | May detect the escalation or later persistence; cannot be trusted afterwards |
| Other local unprivileged user | Reads world-readable files, connects to sockets | Must not read Atala data or talk to the sensor |
| Crafted data in events (file names, process names) | Control characters, very long strings, fake paths | Treated as untrusted data: length-limited, escaped on display, never executed |
| Remote network attacker | — | No network-facing API exists or is planned |

## 4.4 Privilege separation [Implemented, Phase 7]

Per-user deployment ([ADR 0012](adr/0012-per-user-deployment.md)). The
planned system daemon `atalad` and its `atala` group were withdrawn.

| Component | Runs as | Capabilities | Can access |
|---|---|---|---|
| `atala-sensor@<UID>.service` | root until connected and attached, then `nobody` | bounding set `CAP_BPF CAP_PERFMON CAP_DAC_OVERRIDE CAP_SETUID CAP_SETGID`; none after the drop. Kernels without `CAP_BPF` (< 5.8) are not supported by the unit | BPF syscalls, the collector socket of user `<UID>`. No database, no rules, no network (`PrivateNetwork=`) |
| `atala-collector`, `atala-reconcile`, `atala-snapshot` (user units) | the monitored user | none | `/proc` (subject to `hidepid`), read-only inventory paths, the user's own database and runtime directory |
| `atala` CLI | invoking user | none | the invoking user's own database |

The unit files in [deployments/systemd/](../deployments/systemd/) list the
exact hardening; §4.5.2 summarizes it.

## 4.5 Permitted privileged operations

| Operation | Who | Why | Status |
|---|---|---|---|
| Load and attach observational eBPF programs | sensor | Runtime visibility of exec/exit/network | Phase 2 [Implemented] |
| Read BPF maps and ring buffers | sensor | Receive events and drop counters | Phase 2 [Implemented] |
| Create the collector socket in `/run/user/<UID>/atala/` | the collector, as the user | IPC | Phase 2 [Implemented] |
| Start the sensor as root with a reduced bounding set | systemd (`atala-sensor@.service`) | Load programs, reach the user's socket, drop privileges | Phase 7 [Implemented] |

Everything else is forbidden: no process signals, no file writes outside
Atala's own state directories, no permission changes, no firewall, account
or service changes, no BPF programs that can modify behaviour (e.g. no
`bpf_send_signal`, no `bpf_override_return`, no LSM programs that deny
operations, no XDP/TC programs that drop packets).

### Phase 1 inventory [Implemented]

- Runs as the invoking user; requires no privileges and never asks for them.
  Data that needs privileges is reported as partial coverage.
- Reads `/proc`, `/etc/passwd`, `/etc/group`, package databases, unit
  directories and the configured sensitive paths. Never reads `/etc/shadow`,
  `/proc/<pid>/cmdline`, `/proc/<pid>/environ` or process memory.
- Runs two read-only helper programs with fixed arguments, no shell, a
  timeout and a capped output size: `systemctl list-unit-files|list-units|
  is-system-running` and, on rpm systems, `rpm -qa --qf ...`. Collected data
  is never used to build a command line. Helper commands are looked up in
  the system directories only (`/usr/local/sbin` … `/bin`, not the user's
  `PATH`) and run with an empty environment except `HOME`,
  `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS`.
- Writes only its own database (directory `0700`, file `0600`). It refuses
  a state directory accessible by other users or owned by another user, and
  a database file that is a symbolic link or not the user's own regular
  file; permissions are tightened on the opened file, never on a link
  target.
- Files are read without blocking (`O_NONBLOCK`) and only if the opened
  descriptor is a regular file, so a FIFO or device put in place of a
  watched file, a configuration file (`--config /dev/zero`) or a package
  database file cannot hang or flood Atala. Files found by a directory
  walk or the integrity check are opened with `O_NOFOLLOW`.
- Output to the terminal escapes control and bidirectional-override
  characters from collected strings.

### Phase 3 persistence and integrity [Implemented]

Design: [ADR 0008](adr/0008-persistence-integrity-monitoring.md).

- `atala reconcile` runs as the invoking user, needs no privileges and
  runs no helper programs. It reads only the fixed catalogue of
  persistence locations, `inventory.sensitive_paths`, the direct children
  of `integrity.paths`, and the package databases (pacman `local/`, dpkg
  `info/`).
- Directory listings do not follow symbolic links and are bounded in depth
  (2) and size (`watch.max_entries`, `integrity.max_files`). Digests are
  bounded by `max_hash_bytes`, and decompressed pacman `mtree` files by
  64 MiB.
- File contents are hashed, never stored. From `authorized_keys` only key
  types, fingerprints and an options flag are kept.
- A location it cannot read is reported as not observable. It is never
  treated as empty, so an attacker cannot fake a "removal" by making a
  directory unreadable. They can still hide later changes there, and
  `coverage_lost` records that.
- Nothing is repaired, reinstalled or restored. Verdicts and changes are
  records only.
- Trust limits: root can rewrite the package database, Atala's database, or
  a file and its timestamps. The digest cache keys on ctime, which only
  root (or a clock change) can reset.

### Phase 2 runtime events [Implemented]

Design and rationale: [ADR 0006](adr/0006-sensor-design.md).

- **eBPF programs** (`sensor/ebpf`): four tracepoint programs only
  (`sched_process_exec`, `sched_process_fork`, `sched_process_exit`,
  `sock/inet_sock_set_state`). They read the tracepoint record, write a
  fixed-size record to a ring buffer, and return. No helper or program type
  that changes behaviour; `make check-repo` fails if one appears in the
  sources. Nothing is pinned: the kernel detaches everything when the sensor
  exits.
- **`atala-sensor`** is the only privileged component. It needs root (or
  `CAP_BPF` + `CAP_PERFMON`) to load. It reads no configuration file, opens
  no network socket and stores nothing. Order of operations: probe; connect
  to the collector socket and check its peer UID (refuses to send anything
  to an unexpected peer); load and attach; drop to `nobody`
  (`setgroups([])`, `setgid`, `setuid`, verified that root cannot be
  regained), clear every capability and verify none is left (this also
  covers a sensor started as a non-root user with `CAP_BPF` +
  `CAP_PERFMON`), then `PR_SET_NO_NEW_PRIVS`. Writes to the collector time
  out after 10 s, so a collector that stops reading makes the sensor stop
  and detach instead of hanging. The workspace forbids `unsafe`;
  the eBPF crate, which needs it, is outside the workspace.
- **Collector** (`atala events collect`) runs as the user: no privileges.
  Socket in a private runtime directory (`0700`, owned by the user; any
  other owner or mode is refused), socket `0600`, never in the abstract
  namespace. Stale sockets are replaced only if they are the user's own
  sockets and nobody is listening on them (a second collector refuses to
  start instead of taking over the first one's socket).
- **Peer checks**: every connection's `SO_PEERCRED` UID must equal
  `collector.sensor_uid` (default 0) before anything is read.
- **Untrusted input**: frames over `ipc.max_frame_bytes` are rejected before
  allocation; the first message must be `Hello` with protocol 1 within 5 s
  in total (not per read);
  unknown message types, unknown fields and oversized strings are rejected;
  invalid events are counted, not stored. The frame decoder is exercised
  with pseudo-random input in unit tests.
- **Bounded memory**: ring buffer size, sensor queue, collector queue and
  the lineage table are fixed; when full, data is dropped and counted.
- **Root follows a user-chosen path** when the sensor connects to the
  collector socket. The peer-UID check limits the effect to "connect and
  close". The Phase 7 unit fixes the path to `/run/user/<UID>/atala/`, but
  that user controls the directory's contents (§4.5.2).

## 4.5.1 Privilege review (Phase 6) [Implemented]

Design: [ADR 0011](adr/0011-security-performance-validation.md). Reviewed
on 2026-12-07 against the code, not the plans in 4.4: `atalad` and the
systemd deployment do not exist yet (Phase 7).

| Component | Runs as | Privileged operations it performs | Checked by |
|---|---|---|---|
| `atala-sensor run` | root (or `CAP_BPF` + `CAP_PERFMON`) until attached, then `nobody` with no capabilities and `no_new_privs` | read tracefs formats; connect to the collector socket and check its UID; load and attach four tracepoint programs; read the ring buffer and drop counter | VM test (`running as uid 65534`, attach, drops counted); unit test of the peer check |
| `atala-sensor probe` | any user | none; reads `/proc`, `/sys` and tracefs files | unit tests, VM probe mode |
| `atala` (CLI, collector, reconcile, detect) | the invoking user | none. Spawns only `systemctl` and `rpm` (fixed arguments, no shell, minimal environment, timeout); signals only that helper, after its timeout; writes only its state directory, runtime directory and socket | `security-checks.sh`, unit and end-to-end tests |
| `atala-loadgen` (tests only) | the invoking user | none; connects to a collector socket and sends synthetic events | unit tests |

`automation/testing/security-checks.sh` (`make test-security`) keeps this
table true. It fails when unreviewed code does any of the following:

- spawns a program, spawns a shell, or uses a helper program that is not a
  fixed literal;
- sends a signal, or changes uid, gid, groups or capabilities;
- writes, removes or changes the mode of a file outside the reviewed files;
- opens a TCP or UDP socket, or depends on a network or async-runtime crate;
- re-allows `unsafe`;
- adds an eBPF program that is not a tracepoint, or a behaviour-changing
  helper.

The script also checks that both ends of the sensor socket check
`SO_PEERCRED`.

Findings:

- **Root follows a user-chosen socket path** (already listed in 4.5): the
  sensor connects before it drops privileges. The peer-UID check limits the
  effect to connect and close. Phase 7 fixes the path in the unit file
  (§4.5.2); the user still controls the directory.
- **What the sensor parses while privileged:**
  - tracefs format files, which the kernel generates; the parser is bounded
    and unit-tested;
  - `/proc` and `/sys` capability files;
  - the user database, through `getpwnam` for `--user`. This follows
    `/etc/nsswitch.conf` and may load NSS modules.

  All of these are root-owned or kernel-generated. Nothing a user controls is
  parsed before the drop, except the socket path above.
- **The sensor's peak RSS is 18 MB** under an exec flood in the VM, with the
  default and the smallest buffers, because the queue and lineage table are
  fixed-size.
- **No new privileged operation** was found beyond those in 4.5.
- **IPC hostile-input tests** (`collector_security_tests.rs`) run against
  real sockets:
  - malformed messages mid-session: unknown type, unknown field, repeated
    hello, invalid JSON, empty frame, oversized length, truncated frame;
  - wrong protocol version, and an oversized hello;
  - 24 connections of pseudo-random bytes;
  - a sensor that goes quiet after hello;
  - a flood of 20,000 events with a 16-slot queue, and the storage cap.

  Every connection ends with a stated reason, earlier valid events are
  kept, nothing panics, and every event is stored or counted as a drop.
- **Detection evasion fixed:** memfd names containing `/` were not matched
  by `process.exec-from-memory` (see
  [07-detection-strategy.md](07-detection-strategy.md#77-evaluation)).

Not reviewed: the eBPF programs' behaviour on kernels other than 6.12. The
Phase 7 deployment is reviewed in §4.5.2.

## 4.5.2 Deployment privileges (Phase 7) [Implemented]

Design: [ADR 0012](adr/0012-per-user-deployment.md). Reviewed on
2026-12-09 against `deployments/`. `automation/testing/check-units.sh` keeps
it true.

| Unit | Hardening | Exposure (`systemd-analyze security`, systemd 262) |
|---|---|---|
| `atala-sensor@.service` | `CapabilityBoundingSet=` the five capabilities above, `AmbientCapabilities=` empty, no `NoNewPrivileges=` (the sensor sets `no_new_privs` itself after the drop; see findings), `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=`, `PrivateDevices=`, `PrivateNetwork=`, `IPAddressDeny=any`, `RestrictAddressFamilies=AF_UNIX`, the `ProtectKernel*`, `ProtectControlGroups=`, `ProtectClock=` and `ProtectHostname=` directives, `RestrictNamespaces=`, `LockPersonality=`, `MemoryDenyWriteExecute=`, `RestrictRealtime=`, `RestrictSUIDSGID=`, `SystemCallArchitectures=native`, `SystemCallFilter=@system-service bpf perf_event_open`, `UMask=0077` | 2.0 OK |
| user units | `NoNewPrivileges=`, `RestrictAddressFamilies=AF_UNIX`, `RestrictNamespaces=`, `LockPersonality=`, `MemoryDenyWriteExecute=`, `RestrictRealtime=`, `SystemCallArchitectures=native`, `SystemCallFilter=@system-service`, `UMask=0077` | 5.9 MEDIUM: a user manager cannot create mount namespaces |

`check-units.sh` fails when any of these happens:

- the sensor's capability set changes;
- the sensor gains a network or ambient capabilities;
- a user unit loses `NoNewPrivileges=`, the sensor unit gains it, or the
  sensor's drop step stops setting `no_new_privs` after `setuid`;
- a unit loses its system call filter or its umask;
- an exposure score rises above 2.5 for the sensor or 6.5 for a user unit;
- a unit fails `systemd-analyze verify`;
- the user units' commands do not run under their own hardening. These are
  checked in transient `systemd-run --user` units: config, snapshot,
  reconcile, and the collector storing 500 synthetic events.

Findings:

- **The sensor still follows a path inside a user-controlled directory.**
  `ExecStart=` fixes `/run/user/%i/atala/sensor.sock` and
  `--collector-uid %i`. The user owns `/run/user/<UID>`, and could place a
  link there to another socket. The sensor then connects as root with
  `CAP_DAC_OVERRIDE`, reads the peer's UID, and closes the connection if it
  is not `<UID>`. Nothing is sent before that check. Any other socket is
  only connected to and closed, so the exposure is the same as in Phase 6.
- **`CAP_DAC_OVERRIDE` is needed only to reach the 0700 runtime directory.**
  An alternative is a group-accessible directory created by systemd. It was
  not chosen, because it would weaken the collector's private-directory
  check.
- **The installer runs as root.** It only copies files from the checkout,
  writes the manifest and calls `systemctl`. `uninstall` removes only paths
  listed in the manifest, which must be absolute and contain no `..`.
  `--purge-data` removes one user's `~/.config/atala` and
  `~/.local/state/atala`, and requires `--yes`.
- **`NoNewPrivileges=yes` broke the privilege drop** (found 2026-12-09 on
  the first real start, systemd 262). With it, systemd starts the root
  service with `CAP_SETUID` in the bounding set but not in the permitted or
  effective set (`CapEff 000000c000000042`). `setuid(nobody)` then fails
  with `EPERM`, and the sensor restarts forever. A bisection over every
  directive in transient root units showed that only `NoNewPrivileges=` has
  this effect. The unit leaves it out. The sensor sets `no_new_privs`
  itself right after `setuid` and before it reads any event, and it never
  executes a program (`security-checks.sh`). `check-units.sh` fails if the
  directive comes back, or if the code stops setting `no_new_privs`.
  Exposure: 2.0 instead of 1.8.
- **Not yet confirmed end to end:** the sensor unit attaching, dropping to
  `nobody` and delivering events under systemd after this change (ADR 0012,
  Validation 1).

## 4.6 IPC security [Proposed]

Decided in [ADR 0003](adr/0003-local-ipc.md):

- Unix domain sockets in `/run/atala/` (filesystem permissions apply), never
  abstract-namespace sockets.
- Every connection's peer is checked with `SO_PEERCRED`: the sensor socket
  accepts only the sensor's UID; the CLI socket accepts root and group `atala`.
- Length-prefixed frames with a hard maximum size; oversized frames close the
  connection.
- Per-connection rate and queue limits; slow consumers are disconnected rather
  than allowed to exhaust memory.
- Versioned message schema; unknown versions are rejected.
- The frame decoder and message parsing are fuzzed with libFuzzer (target
  `frame`, [ADR 0013](adr/0013-appsec-baseline.md)) [Implemented].

## 4.7 Handling untrusted data

- All strings from the kernel or filesystem are length-bounded at the source.
- Terminal output escapes control characters to prevent terminal injection.
- No event field is ever passed to a shell, `exec`, a format string or a
  template engine that can execute code.
- Rule files are data; the rule language has no code execution, file access
  or network access [Implemented]. Rules are embedded in the binary at build
  time. Unknown keys and fields are rejected, globs are bounded (1 KiB) and
  matched in linear time, and condition lists are capped.
- Detection evidence copies stored fields verbatim (paths, task names). It
  is escaped on display like every other untrusted string.
- The allowlist (`[[detection.allow]]`) lives in the user's own
  configuration. Anyone who can edit that file can silence alerts, the same
  as anyone who can edit Atala's database. Every suppression is counted per
  run and named in the score explanation.

- Desktop notifications [Implemented] (ADR 0010) use a minimal D-Bus client:
  - Unix socket only. A socket path must be owned by the effective user.
  - `EXTERNAL` authentication, one `Hello` and one `Notify` per alert.
  - Replies are parsed with bounds checks, a 64 KiB cap and a 3 s timeout.
  - Notification text has markup escaped, control and bidirectional
    characters replaced, and a length cap.
  - Nothing received from the bus is executed or stored.
- `atala rules disable` writes only Atala's own database. Like the
  allowlist, anyone who can write that database can silence rules. The state
  and reason are shown by `atala rules`, `atala health` and
  `atala diagnostics`.

## 4.8 Automation safety [Implemented]

- No automation script requires root; `discover-host.sh` warns if run as root.
- Scripts that change state (`test-vm.sh`) support `--dry-run` and refuse
  destructive operations without `--yes`.
- No script installs packages, changes sysctls, loads modules or BPF programs.
- `--container` options are opt-in because they may pull images; containers
  run with `--network none`, `--read-only`, `--cap-drop ALL`,
  `no-new-privileges`. The one exception is osv-scanner (`sca.sh
  --container`), which needs network to query osv.dev and sends package names
  and versions only.
- Discovery output excludes hostname, user name, home paths, environment
  variables, serial numbers and network addresses (tested).

## 4.9 Application security program [Implemented]

Decided in [ADR 0013](adr/0013-appsec-baseline.md). The same scripts run
locally (`make security`, tools SKIPPED when missing) and in GitHub Actions
(`--strict`, a skipped tool fails). The `appsec` workflow runs on demand and
before every release tag; it does not run on each push or pull request, and
has no scheduled run (to save Actions minutes). Only a `v*` tag publishes a release (ADR 0014).

| Practice | Tool | Gate | Where |
|---|---|---|---|
| Secret scanning | gitleaks, working tree and full git history | any finding | `make security-secrets`, workflow `appsec` (manual, release) |
| Secret push protection | gitleaks `pre-commit` and `pre-push` hooks (opt-in per clone) | a finding blocks the commit or push | `make install-hooks` |
| Findings review | annotations on the scanned commit and a job summary, emitted by the scripts (replaces paid code scanning); reports as workflow artifacts | — | workflows `appsec`, `fuzz` |
| SAST | semgrep with the repository rules (`automation/security/semgrep/`); Clippy restriction lints as a report | semgrep `ERROR` | `make security-sast`, workflow `appsec` (manual, release) |
| SCA | cargo-deny per `deny.toml` (cargo-audit or osv-scanner as fallbacks), all three lock files | vulnerable, unmaintained, unsound or yanked crate; licence or source outside policy | `make security-sca`, workflow `appsec` (manual, release) |
| Dynamic testing | cargo-fuzz on eight parser targets; hostile-IPC tests; systemd unit checks | crash or sanitizer error; test failure | `make security-fuzz`, `make security-dynamic`, workflow `fuzz` |
| Dependency updates | manual (`cargo update -p <crate>`, action SHA bumps), prompted by `make security-sca` or the release SCA run | must pass the above | when needed |

Rules:

- A leaked secret is rotated first, then removed from history; an allowlist
  entry in `.gitleaks.toml` is only for a reviewed false positive.
- Every advisory is triaged in [docs/security/advisories.md](security/advisories.md),
  including "not affected". `deny.toml` is the only ignore list.
- A fuzz crash becomes a regression unit test in the parser's own module
  before it is fixed (example: `non_hex_addresses_are_rejected_without_panicking`
  in `internal/src/inventory/network.rs`).
- Workflows use a read-only token, no persisted credentials and actions
  pinned by commit SHA; semgrep enforces the pinning and rejects
  `pull_request_target` and untrusted `${{ github.event.* }}` expansion.
