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

## 4.4 Privilege separation [Proposed]

| Component | Runs as | Capabilities | Can access |
|---|---|---|---|
| `atala-sensor` | root-started, capabilities reduced at start, or a systemd unit with `AmbientCapabilities=` | `CAP_BPF`, `CAP_PERFMON` (Linux ≥ 5.8). `CAP_SYS_ADMIN` only on kernels without `CAP_BPF`, documented per kernel. `CAP_SYS_RESOURCE` only if memlock limits require it (kernels < 5.11). | BPF syscalls, its socket. No database, no rules, no network. |
| `atalad` | dedicated system user `atala` | none | `/proc` (subject to `hidepid`), configured read-only paths, its database and sockets |
| `atala` CLI | invoking user in group `atala` | none | `atalad`'s CLI socket only |

Planned systemd hardening for both services: `NoNewPrivileges=yes`,
`ProtectSystem=strict`, `ProtectHome=read-only` (where inventory needs it)
or `yes`, `PrivateTmp=yes`, `PrivateNetwork=yes` for the sensor,
`RestrictAddressFamilies=AF_UNIX`, `SystemCallFilter=@system-service bpf`,
`CapabilityBoundingSet=` limited to the list above, `MemoryDenyWriteExecute=yes`,
`LockPersonality=yes`, `RestrictNamespaces=yes`. See
[deployments/README.md](../deployments/README.md).

## 4.5 Permitted privileged operations

| Operation | Who | Why | Status |
|---|---|---|---|
| Load and attach observational eBPF programs | sensor | Runtime visibility of exec/exit/network | Phase 2 [Implemented] |
| Read BPF maps and ring buffers | sensor | Receive events and drop counters | Phase 2 [Implemented] |
| Create `/run/atala/` sockets | systemd (`RuntimeDirectory=`) | IPC | [Planned] |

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

Design: [ADR 0008](../adr/0008-persistence-integrity-monitoring.md).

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

Design and rationale: [ADR 0006](../adr/0006-sensor-design.md).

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
  close"; a system deployment (Phase 7) moves the socket to `/run/atala`.

## 4.6 IPC security [Proposed]

Decided in [ADR 0003](../adr/0003-local-ipc.md):

- Unix domain sockets in `/run/atala/` (filesystem permissions apply), never
  abstract-namespace sockets.
- Every connection's peer is checked with `SO_PEERCRED`: the sensor socket
  accepts only the sensor's UID; the CLI socket accepts root and group `atala`.
- Length-prefixed frames with a hard maximum size; oversized frames close the
  connection.
- Per-connection rate and queue limits; slow consumers are disconnected rather
  than allowed to exhaust memory.
- Versioned message schema; unknown versions are rejected.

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
  `no-new-privileges`.
- Discovery output excludes hostname, user name, home paths, environment
  variables, serial numbers and network addresses (tested).
