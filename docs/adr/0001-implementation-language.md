# ADR 0001: Implementation language strategy

- Status: **Accepted** (2026-12-07, after Phases 0–5). Rust-only is kept
  for the remaining phases; see "Review after Phase 5" below.
- Date: 2026-12-06
- Deciders: project maintainer

## Context

The project brief proposes Rust + Go: Rust (Aya/libbpf) for the eBPF sensor,
and Go or Rust for collection, detection, storage and the CLI. It also asks
not to assume that a hybrid is better, and to evaluate Rust-only, Go-only and
Rust + Go.

Facts relevant to the decision:

- Atala needs one privileged component (eBPF loader) and unprivileged
  analysis/storage. Privilege separation is a **process** boundary, not a
  language boundary; any option can produce separate binaries.
- Performance targets: idle CPU < 1%, idle RSS 50–100 MB total, footprint
  < 500 MB (all unvalidated).
- Both toolchains are installed on the development host (rustc 1.99, Go 1.27).
- The team is small (one maintainer). Every extra toolchain, build system and
  dependency audit has a real cost.

## Considered options

1. **Rust-only.** Sensor loader with Aya (or libbpf-rs); daemon and CLI in
   Rust; one Cargo workspace.
2. **Go-only.** Sensor loader with cilium/ebpf (eBPF programs in C compiled
   by clang, embedded via `bpf2go`); daemon and CLI in Go.
3. **Rust + Go.** Rust sensor; Go daemon and CLI; communication over IPC.

## Evaluation criteria

| Criterion | Rust-only | Go-only | Rust + Go |
|---|---|---|---|
| eBPF ecosystem | Aya (pure Rust, can also load C CO-RE objects); libbpf-rs (wraps libbpf, mature CO-RE) | cilium/ebpf: very mature, widely used in production projects | Rust side as Rust-only |
| eBPF programs in same language | Possible with aya-ebpf (requires nightly + bpf-linker) or C | C only | C or Rust |
| Memory/CPU overhead | No GC, small static binaries; easiest path to the RSS target | GC and runtime add baseline RSS (typically tens of MB); likely still within target **[Unvalidated]** | Two runtimes; highest baseline |
| Safety | Memory safety without GC; strong typing for parsers of untrusted data | Memory-safe; simpler concurrency model | Both, plus a cross-language schema to keep in sync |
| Build/ops complexity | One toolchain, one lockfile, one lint/test flow | One toolchain; also needs clang for eBPF | Two toolchains, two dependency trees, two CI flows, IPC schema duplication |
| Contributor accessibility | Steeper learning curve | Gentler learning curve | Requires both skills |
| SQLite access | rusqlite (bundled or system) | modernc (pure Go) or mattn (cgo) | either |

## Decision

**Provisional: Rust-only**, in a single Cargo workspace producing separate
binaries for the CLI, the unprivileged daemon and the privileged sensor.

Reasons:

- The sensor must be in Rust (or Go) anyway; using Rust everywhere avoids a
  second toolchain and an internal cross-language protocol.
- No GC gives the most headroom against the memory target.
- Strong typing helps with parsing untrusted kernel and filesystem data.
- A hybrid offers no capability that either single-language option lacks;
  its main benefit (Go's productivity for the daemon) does not outweigh
  doubled build, audit and CI cost for a one-person project.

Go-only remains the fallback if the Aya prototype in Phase 2 shows blocking
problems (see ADR 0002); cilium/ebpf is the most mature alternative.

Repository layout note: the directory names `cmd/` and `internal/` were
requested by the project brief and are kept. In Rust they map to the CLI
crate (`cmd/atala`) and to modules or crates under `internal/`, created only
when there is code for them (see [internal/README.md](../../internal/README.md)).

## Consequences

- One `Cargo.toml` workspace, one `Cargo.lock`, `cargo fmt`/`clippy`/`test`.
- `unsafe` is forbidden workspace-wide; the sensor crate may need a narrowly
  scoped exception, reviewed explicitly.
- Building eBPF programs in Rust requires a nightly toolchain and
  `bpf-linker` for that crate only; the rest stays on stable.
- New contributors need Rust experience.

## Risks

- Aya's API is still pre-1.0 and changes between releases; pin versions and
  isolate it in the sensor crate.
- Compile times and binary size grow with async runtimes; avoid an async
  runtime unless the daemon design needs one.
- If Aya proves inadequate, switching the sensor to Go would reopen this ADR.

## Validation still required

1. Phase 2 spike: Aya loader attaching to `sched_process_exec` in a KVM guest
   on at least two kernels; record results in the compatibility matrix.
2. Measure idle RSS/CPU of a minimal Rust daemon + sensor with
   `measure-process.sh` and compare with the targets.
3. Optional: a comparable cilium/ebpf spike if (1) reveals blockers.

## Review after Phase 5

Reviewed on 2026-12-07 by the project maintainer. The Go-only fallback was
never triggered: the Aya sensor worked in Phase 2. Phases 0–5 are
implemented in Rust, and the Phase 6–7 work (IPC fuzzing, load generators,
resource measurement, packaging, systemd hardening) needs nothing Rust lacks.
Decision: **Rust only for now**. The only Go use considered was a separate
protocol client for IPC tests (Phase 6). It is not planned, and adding it
would need its own ADR. Running Go-based tools such as `nfpm` adds no Go
code and is not affected by this ADR.
