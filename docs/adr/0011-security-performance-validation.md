# ADR 0011: Security and performance validation (Phase 6)

- Status: **Accepted** for Phase 6. Run on one Manjaro host (kernel 6.12)
  and in KVM guests booting the same kernel. Other kernels and
  distributions are still open.
- Date: 2026-12-07
- Deciders: project maintainer

## Context

Phase 6 must show, with evidence, how much of the security model and the
performance targets holds. The roadmap asks for six things: a privilege
review, IPC security tests, event-loss tests under load, resource
measurements, compatibility testing, and detection quality on benign
scenarios.

Constraints:

- [ADR 0001](0001-implementation-language.md) keeps the project in Rust
  only. Its Phase 5 review expected load generators and IPC tests in Rust.
- eBPF programs are loaded only inside disposable VMs. Host tests stay
  unprivileged.
- Results are reported with their environment. Targets that were not
  measured stay unvalidated (docs/06 §6.5).
- `atalad` and the system deployment do not exist yet (Phase 7). Anything
  that depends on them cannot be validated now.

## Considered options

Privilege review:

1. A written review only.
2. **A written review plus a static check** that fails on unreviewed
   sensitive call sites.
3. Runtime tracing (`strace`, seccomp audit) of every command.

IPC and event-loss testing:

1. Extend the Python fake sensor used by the end-to-end test.
2. **A Rust load generator** (`atala-loadgen`) using the real schema and
   framing, plus hostile-input tests in Rust against real sockets.
3. A coverage-guided fuzzer (`cargo fuzz`) on the frame decoder.

Kernel-side loss:

1. Measure on the host. This needs root and loads eBPF on the host, which
   the project rules forbid.
2. **A storm mode in the existing KVM test** (`test-sensor-vm.sh`): an exec
   flood with default and with minimal buffers.

Detection quality:

1. Run benign activity in a VM with the full pipeline.
2. **Benign scenarios written as facts** and run through the real rules, with
   the known false positives listed per scenario.
3. Wait for days of real use.

## Evaluation criteria

| Criterion | Review + static check | Runtime tracing |
|---|---|---|
| Catches regressions automatically | yes | only for paths exercised |
| Cost per run | seconds | needs every command run under a tracer |
| False sense of completeness | limited to listed patterns | limited to exercised paths |

| Criterion | Rust loadgen + tests | Python fake sensor | cargo fuzz |
|---|---|---|---|
| Fits ADR 0001 | yes | no (new Python code) | yes, but needs nightly |
| Builds valid messages from the real types | yes | hand-written JSON | n/a |
| Finds decoder crashes in unknown input | partly (pseudo-random) | no | best |
| Runs in `make check` | yes | yes | no |

| Criterion | Fact-level scenarios | Full pipeline in a VM | Real use |
|---|---|---|---|
| Repeatable, runs in seconds | yes | minutes per scenario | no |
| Covers collector, reconciliation, fact building | no | yes | yes |
| Gives a real false-positive rate | no | no | yes |

## Decision

- **Privilege review** in docs/04 §4.5.1. It is kept true by
  `automation/testing/security-checks.sh`. The script compares the
  non-test code with reviewed files for each of these:
  - process spawning, shells and helper programs (only `systemctl` and
    `rpm`);
  - signals (only the timed-out helper);
  - uid, gid and capability changes (only the sensor's drop step);
  - file writes (only Atala's state, runtime directory and socket);
  - TCP/UDP sockets and network crates (none);
  - `unsafe` (forbidden everywhere);
  - eBPF program types and helpers (tracepoints only).

  It also checks that every top-level item after a file's first
  `#[cfg(test)]` is test-only. It runs in `make test` and `make check`.
- **IPC security tests** in `internal/src/collector_security_tests.rs`,
  against a real collector and real sockets:
  - malformed messages mid-session, a wrong protocol version and an
    oversized hello;
  - 24 pseudo-random byte streams;
  - a sensor that stalls after hello;
  - a flood of 20,000 events into a 16-slot queue, and the storage cap.

  The pass condition is that the session ends with a stated reason, earlier
  valid events are kept, and `stored + drops = received` holds exactly.
- **`atala-loadgen`** (`tests/loadgen`, not installed): connects like the
  sensor and sends valid synthetic events at a fixed rate.
  `measure-ingest.sh` runs the collector in a throwaway home and feeds it at
  several rates. For each rate it records what was sent, stored and
  dropped, CPU and peak RSS, and an idle period. It fails if any event is
  unaccounted for.
- **Storm mode** in `test-sensor-vm.sh`, run as root inside the guest:
  1. an idle sensor run of 20 s, for CPU and RSS;
  2. two sensor runs with `/bin/true` executed N times (default 3,000),
     first with the default buffers, then with a 4 KiB ring and a 64-entry
     queue.

  Checks:
  - records read plus ring drops are at least 3 records per exec;
  - events written equal `events_sent`;
  - missing execs are no more than the counted drops;
  - peak RSS is below 100 MB;
  - idle CPU is below 1 % of one CPU;
  - drops occur with the smallest buffers.
- **Detection quality**: `tests/scenarios/benign/*.toml`, evaluated by
  `detect::scenario`. Facts go through signal rules, scoring and
  correlation, as in `atala detect`. Each scenario lists its known alerts
  with a reason, and the test fails on any difference.
- **Runner**: `run-tests.sh` suites `security`, `quality` and
  `performance`. `all` includes the static checks.
- **Compatibility**: no change. Other kernels need guest kernel images,
  which this phase did not download.

## Consequences

- A new spawn, signal, privilege change, file write or network use fails
  `make test` until `security-checks.sh` lists it with a reason. That is
  intended friction.
- The checks are textual. Code that hides a call behind a macro or a
  re-export defeats them, and so does code after a file's first
  `#[cfg(test)]` if rustfmt layout is not used. Review still matters.
- Detection-quality numbers come from synthetic facts. They show which rules
  fire on known benign patterns, not how often on a real machine.
- The storm mode measures the sensor with `--stdout` to a tmpfs file, not
  with the collector over the socket. The collector's share is measured
  separately on the host.
- `atala-loadgen` is a development binary in the workspace. It is never
  installed.

## Risks

- **Short measurement windows.** Idle figures come from 18 s (sensor) and
  60 s (collector) runs, not the 30-minute, three-run protocol of docs/06
  §6.3. They show the order of magnitude only.
- **One kernel, one host.** All kernel results are on 6.12.117 under KVM
  with 2 vCPUs. Verifier behaviour, ring-buffer sizing and drop rates may
  differ elsewhere.
- **Pseudo-random input is not coverage-guided.** Deep decoder paths may be
  untested; serde does the decoding, which limits the risk.
- **Allowlisted files can still grow new sites.** A second sensitive call
  in an allowed file passes the check. The review covers what was there on
  2026-12-07.

## Validation still required

1. The idle protocol of docs/06 §6.3 (30 minutes, three runs) for the
   sensor and the collector together on a real desktop.
2. Storm and probe on kernels 5.15, 6.1 and 6.6 and on other distributions
   (kernel and distribution matrices).
3. A coverage-guided fuzzer for the frame decoder. Set up on 2026-12-12
   ([ADR 0013](0013-appsec-baseline.md)); long runs are still open.
4. False-positive rates over days of normal use, and the curated Atomic Red
   Team atomics in a VM (ADR 0007).
5. Privilege review of the systemd units (Phase 7): done in docs/04
   §4.5.2 ([ADR 0012](0012-per-user-deployment.md)); `atalad` was
   withdrawn.
