# Atala Linux

**Lightweight Personal Endpoint Detection and Response for Linux.**

Atala Linux is a local-first, privacy-focused security monitoring tool for
personal Linux workstations. Its goal is to observe system activity, collect
relevant security events, identify suspicious behaviour, correlate evidence
and notify the user:

```text
Observe → Collect → Normalize → Analyze → Alert
```

> **Project status: Phase 0 (repository foundation).**
> Atala does **not** monitor anything yet. There is no sensor, no inventory,
> no detection engine and no alerting. `atala status` says so explicitly.
> Atala does not, and will never claim to, detect every threat or provide
> complete protection.

## Principles

- Local-first. No mandatory cloud services, no telemetry by default.
- Read-only monitoring. Atala never kills processes, changes files,
  permissions, firewall rules, accounts or services.
- Least privilege. Only the kernel-facing sensor will hold eBPF
  capabilities; analysis and storage run unprivileged.
- Explainable detections. Every alert will name the rule and the evidence.
- Lightweight. Bounded queues, no full-system hashing, no excessive polling.
- Honest compatibility. Missing kernel features are reported, not hidden.
- Reproducible tests and evidence; automation first.

## What exists today

| Area | Status |
|---|---|
| Documentation, ADRs, roadmap | Implemented (Phase 0) |
| Host discovery and kernel/eBPF capability indicators | Implemented |
| Development automation (build, format, lint, tests, repo checks) | Implemented |
| Evidence collection, SHA-256 manifests, benchmark sampling, reports | Implemented |
| Disposable VM tooling (QEMU/KVM overlays, isolated command line) | Implemented |
| `atala` CLI | `version`, `status`, `help` only |
| Inventory, eBPF sensor, persistence monitoring, detection, alerts | Planned (Phases 1–5) |

## Quick start

Requirements: Bash, Git, Make, jq, coreutils, and a Rust toolchain (1.85+).
ShellCheck and shfmt are recommended. Run `make env` to see what is missing.

```bash
make help        # list targets
make env         # validate the development environment (read-only)
make discover    # host discovery report -> results/host/<timestamp>-discovery/
make build       # build the workspace
make check       # format check, lint, tests and repository checks
./target/debug/atala status
```

No target requires root, installs packages, or loads eBPF programs.

## Repository layout

| Path | Purpose |
|---|---|
| [docs/](docs/) | Project documentation (overview → roadmap) |
| [adr/](adr/README.md) | Architecture Decision Records |
| [cmd/atala/](cmd/atala/) | `atala` CLI crate |
| [internal/](internal/README.md) | Planned internal modules (documented, not yet built) |
| [sensor/](sensor/README.md) | Planned eBPF sensor |
| [rules/](rules/README.md) | Planned detection rules and rule format |
| [configs/](configs/atala.example.toml) | Example configuration |
| [deployments/](deployments/README.md) | systemd and virtualization notes |
| [automation/](automation/README.md) | Bash automation |
| [tests/](tests/README.md) | Test conventions and suites |
| [compatibility/](compatibility/README.md) | Kernel and distribution matrices |
| [results/](results/README.md) | Generated evidence (git-ignored) |
| [reports/](reports/README.md) | Report templates |

## Documentation

1. [Project overview](docs/01-project-overview.md)
2. [Requirements](docs/02-requirements.md)
3. [System architecture](docs/03-system-architecture.md)
4. [Security model](docs/04-security-model.md)
5. [Linux compatibility](docs/05-linux-compatibility.md)
6. [Performance requirements](docs/06-performance-requirements.md)
7. [Detection strategy](docs/07-detection-strategy.md)
8. [Testing strategy](docs/08-testing-strategy.md)
9. [Privacy policy](docs/09-privacy-policy.md)
10. [Development roadmap](docs/10-development-roadmap.md)

## License

Apache License 2.0; see [LICENSE](LICENSE). Future eBPF kernel programs are
expected to be dual-licensed (GPL-2.0 OR MIT) because the kernel requires a
GPL-compatible license for many BPF helpers; see
[ADR 0002](adr/0002-ebpf-framework.md).
