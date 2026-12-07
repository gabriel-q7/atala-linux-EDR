# 1. Project Overview

Status tags used in all documents:
**[Implemented]** exists and is tested · **[Planned]** scheduled on the
roadmap, not built · **[Proposed]** architecture direction, may change ·
**[Unvalidated]** assumption not yet confirmed by measurement or testing.

## 1.1 Purpose

Atala Linux is a **lightweight personal Endpoint Detection and Response
(EDR)** tool for Linux workstations. It is meant for one person who wants to
know what is happening on their own machine: which programs start, which ones
gain persistence, which configuration changes touch security-sensitive files,
and when that activity looks suspicious.

Workflow:

```text
Observe → Collect → Normalize → Analyze → Alert
```

| Stage | Meaning | Status |
|---|---|---|
| Observe | Read-only host inspection [Implemented, on demand]; persistence and integrity reconciliation [Implemented, Phase 3]; kernel instrumentation (eBPF tracepoints) | [Implemented] Phase 2 (validated on 6.12; other kernels untested) |
| Collect | Bounded transport of observations to the analysis process | [Implemented] Phase 2 (`atala events collect`) |
| Normalize | Convert raw observations into a versioned event schema | [Implemented] Phase 2 (`atala.event/v1`) |
| Analyze | Deterministic rules, baselines and correlation | [Implemented] Phase 4 (on demand: `atala detect`, also after `atala reconcile`) |
| Alert | Explainable alerts in the CLI; optional desktop notifications | CLI alerts [Implemented] Phase 4; notifications [Implemented] Phase 5 (off by default) |

## 1.2 Scope

In scope:

- Personal Linux workstations (laptops, desktops), single user or a few users.
- Read-only observation of processes, persistence mechanisms,
  security-sensitive files and selected network activity.
- Local storage and local alerts.
- Explicit reporting of what is and is not monitored on a given host.

Out of scope (now and by policy):

- Any active response: killing processes, blocking connections, quarantining
  or deleting files, changing permissions, accounts, services or firewall
  rules. Changing this would require a new ADR.
- Fleet management, central servers, cloud dashboards.
- Antivirus-style signature scanning of the whole filesystem.
- Guaranteeing detection of any class of attack. A local tool running on a
  compromised kernel can be blinded; see [04-security-model.md](04-security-model.md).

## 1.3 Principles

1. Local-first; no mandatory cloud services.
2. No telemetry by default; no automatic upload of anything.
3. Read-only monitoring.
4. Least privilege; only the sensor holds eBPF capabilities.
5. Explainable detection rules.
6. Lightweight background operation.
7. Explicit compatibility reporting and graceful degradation.
8. Reproducible tests and evidence.
9. Automation-first development.

## 1.4 Current state (Phase 1)

| Capability | Status |
|---|---|
| Documentation, ADRs, roadmap | [Implemented] |
| Host discovery, eBPF/virtualization/dependency checks | [Implemented] |
| Build, format, lint, test and repository-check automation | [Implemented] |
| Evidence (metadata, manifests, diagnostics), benchmarks, reports | [Implemented] |
| Disposable VM tooling | [Implemented] |
| On-demand read-only inventory (7 sources) with explicit coverage | [Implemented] |
| SQLite snapshots, baseline, retention, size cap | [Implemented] |
| `atala status`, `health`, `inventory`, `config validate`, `version`, `help` | [Implemented] |
| Runtime events: eBPF sensor, collector, `atala events` (Phase 2) | [Implemented] (KVM guest, kernel 6.12) |
| Persistence and integrity monitoring: `atala reconcile`, `changes`, `integrity` (Phase 3) | [Implemented] (fixtures; one pacman host) |
| Detection engine: 28 rules, scores, correlation, alerts: `atala detect`, `alerts`, `rules` (Phase 4) | [Implemented] (synthetic fixtures; end-to-end CLI test) |
| Inspection (`events show`, alert filters), rule enable/disable, `atala diagnostics`, desktop notifications (Phase 5) | [Implemented] (fake bus; one Xfce desktop; end-to-end CLI test) |

`atala status` prints `Monitoring: INACTIVE` unless a sensor session is
active: inventory runs only when the user invokes it (ADR 0005), and runtime
events are recorded only while `atala events collect` and `atala-sensor` run
(ADR 0006).

## 1.5 Users and environment

Primary user: a technically literate Linux user who installs Atala on their
own workstation.

Initial development host (discovered, not assumed; see
[05-linux-compatibility.md](05-linux-compatibility.md)): Manjaro Linux
(rolling), KDE Plasma on X11, AMD Ryzen 5 5500U, kernel 6.12 LTS. The
long-term target is mainstream Linux distributions generally.

## 1.6 Naming

| Item | Name |
|---|---|
| Project | Atala Linux |
| Repository | `atala-linux` |
| CLI executable | `atala` |
| Planned daemon | `atalad` [Proposed] |
| Planned sensor | `atala-sensor` [Proposed] |
