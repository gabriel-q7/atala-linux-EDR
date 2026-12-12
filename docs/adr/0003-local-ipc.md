# ADR 0003: Local IPC mechanism

- Status: **Accepted** for the sensor → collector channel (Phase 2,
  [ADR 0006](0006-sensor-design.md)); the CLI ↔ daemon channel is still
  provisional
- Date: 2026-12-06
- Deciders: project maintainer

## Context

Two channels are needed (see
[03-system-architecture.md](../03-system-architecture.md)):

1. `atala-sensor` (privileged) → `atalad` (unprivileged): high-rate event
   stream with drop counters.
2. `atala` CLI (user) ↔ `atalad`: low-rate request/response.

Constraints: local only, no network-facing API, peer authentication,
bounded message sizes, bounded queues with explicit backpressure, and no
risk that message content is executed.

## Considered options

1. **Unix domain sockets (UDS)**, `SOCK_STREAM` with length-prefixed frames.
2. **UDS `SOCK_SEQPACKET`** (kernel-preserved message boundaries).
3. **D-Bus** (system bus).
4. **gRPC over UDS**.
5. **Shared memory ring** between sensor and daemon.
6. **Pipes / stdin-stdout** with the daemon spawning the sensor.
7. **Loopback TCP**.

## Evaluation criteria

| Criterion | UDS stream | UDS seqpacket | D-Bus | gRPC/UDS | Shared mem | Pipes | TCP |
|---|---|---|---|---|---|---|---|
| Peer credentials (`SO_PEERCRED`) | yes | yes | via bus | yes (UDS) | n/a | implicit (parent) | no |
| Filesystem permissions on endpoint | yes | yes | bus policy | yes | yes | n/a | no |
| Message boundaries | app framing | kernel | yes | yes | app | app framing | app framing |
| Dependencies | std | std (+ small crate for async) | dbus daemon + library | protobuf, HTTP/2 stack | unsafe code | std | std |
| Network exposure risk | none | none | none | none | none | none | **yes** |
| Fits privilege separation (independent processes) | yes | yes | yes | yes | yes | ties lifetimes | yes |

## Decision

**Provisional: Unix domain sockets** for both channels, in
`/run/atala/` (systemd `RuntimeDirectory=`), with:

- Filesystem permissions: both sockets are created by `atalad`. The sensor
  socket is `0660` with a dedicated group that contains only the sensor's
  service account; the CLI socket is `0660`, group `atala`.
- `SO_PEERCRED` checks on every accepted connection (expected UID; the GID
  is not checked, because the sensor user's group carries no extra trust).
  The sensor checks the collector's UID the same way before sending.
- Length-prefixed frames (`u32` length) with a hard maximum
  (provisionally 64 KiB per frame); larger frames close the connection.
- Versioned messages; unknown versions are rejected.
- Bounded per-connection queues; the sensor counts and reports drops when the
  daemon is slow; the daemon disconnects CLI clients that do not read.
- Abstract-namespace sockets are not used (no filesystem permissions).

`SOCK_STREAM` vs `SOCK_SEQPACKET` and the serialization format (e.g. a
compact binary encoding vs. JSON for the low-rate CLI channel) are left to
the Phase 2 implementation, with the constraints above. D-Bus is reserved
for optional desktop notifications (Phase 5), not for internal IPC.
gRPC and TCP are rejected (dependencies, network exposure).

## Consequences

- No external IPC dependencies; framing and credential checks live in
  `internal/ipc` and get dedicated unit and fuzz tests.
- Deployment must create the `atala` user/group and runtime directory.
- The CLI can only talk to a running daemon; offline commands (e.g. `config
  validate`) work without IPC.

## Risks

- Hand-written framing code is a classic bug source; mitigate with size
  checks before allocation, fuzzing, and tests for truncated frames.
- `SO_PEERCRED` reflects credentials at `connect()` time; it is sufficient
  here because the endpoints are not passed between processes.
- Container/namespace setups may present unexpected UIDs; document.

## Validation still required

1. Implement and fuzz the frame decoder (Phase 2). Implemented in
   `internal/protocol/src/frame.rs` (`SOCK_STREAM`, `u32` LE length, JSON,
   default 64 KiB) with unit tests for oversized, truncated, empty and
   malformed frames and a pseudo-random input test. A coverage-guided fuzzer
   (cargo-fuzz target `frame`) was added on 2026-12-12
   ([ADR 0013](0013-appsec-baseline.md)). Peer-UID rejection and invalid-message handling are
   tested with real sockets in `internal/src/collector.rs`.
2. Done (Phase 6, ADR 0011): wrong UID rejected, oversized and malformed
   frames end the session with a reason, pseudo-random byte streams over
   real sockets, a stalled sensor is disconnected at shutdown, and a flood
   into a 16-slot queue drops and counts instead of growing
   (`internal/src/collector_security_tests.rs`). The CLI ↔ daemon channel
   does not exist yet; its tests come with it.
3. Throughput measured for the user-space path with `atala-loadgen`
   (`measure-ingest.sh`; numbers in
   [06-performance-requirements.md](../06-performance-requirements.md)).
   The coverage-guided fuzzer came later ([ADR 0013](0013-appsec-baseline.md)).
