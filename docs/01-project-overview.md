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
| Observe | Kernel instrumentation (eBPF) and read-only host inspection | [Planned] Phases 1–2 |
| Collect | Bounded transport of observations to the analysis process | [Planned] Phase 2 |
| Normalize | Convert raw observations into a versioned event schema | [Planned] Phase 2 |
| Analyze | Deterministic rules, baselines and correlation | [Planned] Phase 4 |
| Alert | Explainable alerts in the CLI; optional desktop notifications | [Planned] Phases 4–5 |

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

## 1.4 Current state (Phase 0)

| Capability | Status |
|---|---|
| Documentation, ADRs, roadmap | [Implemented] |
| Host discovery, eBPF/virtualization/dependency checks | [Implemented] |
| Build, format, lint, test and repository-check automation | [Implemented] |
| Evidence (metadata, manifests, diagnostics), benchmarks, reports | [Implemented] |
| Disposable VM tooling | [Implemented] |
| `atala version`, `atala status`, `atala help` | [Implemented] |
| Any monitoring, detection or alerting | [Planned] |

`atala status` currently prints `Monitoring: INACTIVE`. That is accurate:
Phase 0 provides engineering foundations only.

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
