# ADR 0007: Atomic Red Team as a source of test scenarios

- Status: **Provisional** (no atomic has been run against Atala yet)
- Date: 2026-12-06
- Deciders: project maintainer

## Context

[08-testing-strategy.md](../docs/08-testing-strategy.md) requires synthetic
"suspicious" scenarios to be benign imitations, run only in disposable VMs
and documented in `tests/fixtures/`. Phase 4 needs a trigger scenario for
every rule, and Phase 6 needs a repeatable set for detection-quality
evaluation ([07-detection-strategy.md](../docs/07-detection-strategy.md)
§7.6).

[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) (ART,
MIT licence, Red Canary) is a public library of small tests ("atomics")
mapped to MITRE ATT&CK techniques. Each atomic is YAML: supported
platforms, input arguments with defaults, optional prerequisite commands,
an executor (`sh`, `bash`, …), whether it needs root, and a cleanup
command. Each has a stable `auto_generated_guid`.

What Atala can observe today (Phases 1–2):

- On-demand inventory snapshots: processes, accounts, systemd units,
  packages, sockets and metadata/SHA-256 of the files in
  `inventory.sensitive_paths`. There is no snapshot diff yet (Phase 3–4).
- Sensor events: `process_exec` (exec path only, no arguments),
  `process_exit`, fork lineage, and, when the `network` source is enabled
  (off by default), TCP connect attempts and listens.
- No file-access, file-write or permission-change events; no rules; no
  alerts. (Phase 4 later added rules and alerts, ADR 0009; there are still
  no file-access, file-write or permission-change events.)

## Considered options

1. **Only self-written benign fixtures** in `tests/fixtures/`, as the
   testing strategy says today.
2. **Run ART wholesale** in a VM with its PowerShell runner
   (Invoke-AtomicRedTeam).
3. **Curated, pinned ART subset** next to self-written fixtures: an
   explicit allowlist of atomic GUIDs at one ART commit, with Atala-specific
   input overrides and expected outcomes, run in a disposable VM.

## Evaluation criteria

| Criterion | Own fixtures only | ART wholesale | Curated ART subset |
|---|---|---|---|
| ATT&CK mapping for coverage reports | manual | yes | yes |
| Independence from rule author (tests not written to pass) | no | yes | yes |
| Destructive or third-party payloads | none | some (overwrite files, download tools such as LinEnum) | excluded by review |
| Reproducibility | yes | no (upstream changes) | yes (pinned commit, GUIDs) |
| Network needed at run time | no | often | no (local overrides) |
| Extra tooling in the guest | none | PowerShell 7 | `bash`; `yq` or a small parser for the runner |
| Review effort | per fixture | none (unsafe) | per atomic added |

## Decision

**Option 3, alongside option 1.** ART atomics are allowed as test
scenarios under these rules:

- **Allowlist only.** Atomics run only if listed in
  [tests/atomic/curated.toml](../tests/atomic/curated.toml), by GUID, at
  the ART commit pinned there. Upgrading the pin requires re-reviewing every
  listed atomic's command, prerequisites and payload files.
- **Benign payloads only.** An atomic is excluded if it destroys or
  overwrites data, disables logging or security tools, fetches third-party
  tools or scripts, needs a second host, or targets another platform. The
  exclusions and their reasons are recorded in the same file.
- **No network at run time.** Atomics that download use input overrides
  pointing to a loopback HTTP server inside the guest that serves the pinned
  ART payload file. Network-scanning atomics are overridden to `127.0.0.1`.
  Prerequisites that need packages are installed in a separate preparation
  step, then the VM is snapshotted (as in
  [08-testing-strategy.md](../docs/08-testing-strategy.md) §8.3).
- **Disposable VM only**, snapshot before, **revert after** each run.
  ART cleanup commands are not relied on.
- **Runner**: a Bash runner (to be written) that reads the pinned YAML,
  substitutes input arguments and runs the executor command. The PowerShell
  runner is not used, to avoid PowerShell in the guest and keep automation
  in Bash.
- **Expected outcome per atomic and per phase**, recorded before running:
  which Atala signal should appear (inventory change, event, later a rule
  id) or that it is a known blind spot. Results use the existing evidence
  format (expected vs. actual, status derived, SHA-256 manifest).
- **Reporting**: results are reported only for the listed atomics, never as
  an overall ATT&CK coverage or detection rate.
- Discovery atomics (`uname`, `hostname`) are used as **controls that must
  not alert**.

ART content is not vendored into this repository; the runner fetches the
pinned files during VM preparation and verifies them against recorded
SHA-256 digests.

## Consequences

- The "benign imitations" rule in the testing strategy now reads
  "self-written fixtures or allowlisted ART atomics"; the testing strategy
  is updated accordingly.
- ART names its artefacts `evil_user`, `evilBinary` and similar; these
  appear in VM evidence only.
- Some atomics document blind spots rather than detections (for example
  reading `/etc/shadow` with `cat`: only the exec of `cat` is visible,
  because arguments and file access are not collected). Those rows are
  expected misses and help keep documentation honest.
- The port-scan atomic produces about 65,535 connect attempts and doubles
  as the Phase 6 event-storm scenario for drop accounting.

## Risks

- Upstream atomics change or are removed (three technique files fetched
  during review were missing at the pinned commit). Mitigated by pinning
  and by GUIDs.
- A reviewed atomic may still misbehave in the VM (for example
  `/etc/ld.so.preload` with a broken library makes every program in the
  guest fail). Mitigated by snapshot revert and VM-only execution.
- Rules could be tuned to ART's literal commands and file names instead of
  behaviour. Each rule must also pass a self-written fixture that does not
  reuse ART's names or paths.
- The ART licence (MIT) must be credited in reports that include atomic
  names.

## Validation still required

1. Write the Bash runner and a `make` target; run the Phase 2 rows of
   `curated.toml` in the KVM guest and record evidence.
   Done so far: `automation/testing/run-atomics.sh --render-only`
   (`make test-atomics-render`) fetches the pinned files, verifies their
   SHA-256 and renders each allowlisted atomic into a reviewable script with
   `art_render.py` (a small isolated Python step parses the YAML instead of
   `yq`). Running them in the guest is still to do.
2. Confirm the guest image has the tools each listed atomic needs
   (`useradd`, `crontab`, `setcap`, `gcc` for T1574.006).
3. Re-evaluate the "expected" column when Phase 3 (persistence and
   integrity) and Phase 4 (rules) land; promote this ADR to Accepted after
   the first full evidence-backed run. Both have landed; the predictions
   are in `expect_phase3` and `expect_phase4` and have not been run.
