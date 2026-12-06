# 7. Detection Strategy

> All detection functionality is **[Planned]** (Phase 4). No rules exist yet.
> This document records the philosophy that rule development must follow.

## 7.1 Philosophy

1. **Deterministic and explainable.** Every alert must answer: *which rule*,
   *which evidence*, *why it matters*, *what is normal*. No opaque machine
   learning in the core engine.
2. **Behaviour over signatures.** Focus on what processes do (execute from
   temporary directories, gain persistence, touch credentials), not on file
   hashes of known malware.
3. **Baseline-aware.** A personal workstation has a small, fairly stable set
   of services and autostart entries. Changes to that set are high-signal.
4. **Correlation for severity.** Single weak signals are informational;
   sequences raise severity (e.g. download → chmod +x → execute → persist).
5. **Few, good rules.** Each rule needs a documented rationale, test fixture
   and expected false positives before it ships.
6. **Observe, never act.** Detections produce alerts, never remediation.

## 7.2 Signal sources

| Source | Examples | Phase |
|---|---|---|
| Inventory and baseline | New systemd unit, new SUID binary, new listening port | 1, 3 |
| Process events | Exec from `/tmp`, `/dev/shm`, hidden directories; unusual parent-child pairs (e.g. office suite → shell) | 2 |
| Persistence changes | `~/.config/autostart`, user systemd units, shell rc files, cron, `authorized_keys` | 3 **[Implemented]** as recorded changes (`atala changes`); rules are Phase 4 |
| Integrity | Changed binary in a system path without a package transaction | 3 **[Implemented]** as verdicts (`atala integrity`); rules are Phase 4 |
| Network | New listener; outbound connection from a process that never had one | 2, 4 |

## 7.3 Rule model (direction)

Rules live in [rules/](../rules/README.md), grouped by category
(`process`, `persistence`, `filesystem`, `network`). Intended fields:

```toml
id = "persistence.user-systemd-unit-created"
title = "New user systemd unit"
severity = "medium"            # info | low | medium | high
category = "persistence"
description = "A unit file appeared in ~/.config/systemd/user/."
rationale = "User units are a common persistence mechanism that needs no root."
false_positives = ["Installing desktop applications that ship user units"]
[match]
event = "file.created"
path_glob = "~/.config/systemd/user/*.service"
[score]
base = 40
```

The rule language must not support code execution, shell commands, file
reads or network access. Exact syntax will be decided with Phase 4 and may
be recorded in a new ADR.

## 7.4 Risk scoring (direction)

`score = base(rule) + Σ correlation bonuses − Σ baseline/allowlist reductions`,
capped to 0–100. Every alert stores each contributing term so that the
score is fully explainable in `atala alerts show <id>`.

## 7.5 Known limitations

- An attacker with root or kernel access can evade or disable detection.
- Short-lived processes may be missed if the sensor is unavailable and only
  `/proc` scanning is active; this is reported as reduced coverage.
- Interpreted code (scripts run by `python`, `bash`) appears as the
  interpreter; arguments are not collected by default for privacy reasons,
  which limits visibility. This is a deliberate trade-off.
- Containers and namespaces complicate path and PID attribution.
- Rules will produce false positives on developer workstations; tuning via
  allowlists is expected.
- Dropped events (backpressure) create blind spots; they are counted and
  shown, not hidden.

## 7.6 Evaluation [Planned, Phase 6]

Each rule ships with benign synthetic scenarios in `tests/fixtures/` that
trigger it in a VM, plus scenarios that must **not** trigger it. Detection
quality is reported as observed true/false positives for those scenarios
only — never as a general detection rate.
