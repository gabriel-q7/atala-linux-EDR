# ADR 0007: Atomic Red Team as a source of test scenarios

- Status: **Provisional** (no atomic has been run against Atala yet)
- Date: 2026-12-06
- Deciders: project maintainer

## Context

[08-testing-strategy.md](../08-testing-strategy.md) requires synthetic
"suspicious" scenarios to be benign imitations, run only in disposable VMs
and documented in `tests/fixtures/`. Phase 4 needs a trigger scenario for
every rule, and Phase 6 needs a repeatable set for detection-quality
evaluation ([07-detection-strategy.md](../07-detection-strategy.md)
§7.6).

[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) (ART,
MIT licence, Red Canary) is a public library of small tests ("atomics")
mapped to [MITRE ATT&CK®](https://attack.mitre.org/) Enterprise techniques. Each atomic is YAML: supported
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
  [tests/atomic/curated.toml](../../tests/atomic/curated.toml), by GUID, at
  the ART commit pinned there. Upgrading the pin requires re-reviewing every
  listed atomic's command, prerequisites and payload files.
- **Benign payloads only.** An atomic is excluded if it destroys or
  overwrites data, disables logging or security tools, fetches third-party
  tools or scripts, needs a second host, or targets another platform. The
  exclusions and their reasons are recorded in the same file.
- **No network at run time.** Atomics that download use input overrides
  pointing to a loopback HTTP server inside the guest that serves the pinned
  ART payload file. Network-scanning atomics are overridden to `127.0.0.1`.
  Packages the atomics need are installed when the guest root filesystem
  is built (see below), never while an atomic runs. *Amended 2026-12-13:*
  network rules ignore loopback, so the guest also adds the test address
  `192.0.2.10/32` (TEST-NET-1, RFC 5737, never routed) to `lo`. Download
  and scan overrides may target it; the server listens on it. Traffic still
  never leaves the guest, which has no network device and no route besides
  the local ones (the guest runner refuses otherwise), and the lint refuses
  any other address.
- **Disposable VM only**, a fresh guest for each atomic. ART cleanup
  commands are not relied on. *Amended 2026-12-12:* instead of a qcow2
  image with snapshot and revert, the guest root filesystem is built with
  Docker from a pinned Debian 13 image, repacked into an initramfs and
  booted in KVM with the host kernel, systemd as init, the root in RAM and
  no network device. Every boot starts from the same archive and nothing
  survives poweroff, so there is no revert step to forget, and no cloud
  image to download and verify by hand. Docker is a build tool only: no
  atomic runs in a container, because a container shares the host kernel
  (the sensor would load eBPF on the host, and root atomics in a privileged
  container are close to root on the host).
- **Runner**: Bash scripts plus a small isolated Python step
  (`python3 -I`, PyYAML) that reads the pinned YAML on the host,
  substitutes input arguments and renders a plain script per atomic for
  review; the guest runs only that rendered script. The PowerShell runner
  is not used, to avoid PowerShell in the guest.
- **Expected outcome per atomic and per phase**, recorded before running:
  which Atala signal should appear (inventory change, event, later a rule
  id) or that it is a known blind spot. Results use the existing evidence
  format (expected vs. actual, status derived, SHA-256 manifest).
- **ATT&CK references**: an atomic's technique is ART's mapping at the
  pinned commit. Documents cite ids with their ATT&CK name and a link to
  attack.mitre.org, checked against one named ATT&CK Enterprise release
  (the mapping table in
  [08-testing-strategy.md](../08-testing-strategy.md), currently v20.1),
  and carry MITRE's trademark notice. Upgrading the ART pin or the ATT&CK
  release means re-checking every id.
- **Reporting**: results are reported only for the listed atomics, never as
  an overall ATT&CK coverage or detection rate.
- Discovery atomics (`uname`, `hostname`) are used as **controls that must
  not alert**.

ART content is not vendored into this repository; the runner fetches the
pinned files on the host as data and verifies them against recorded
SHA-256 digests before rendering.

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
  guest fail). Mitigated by a fresh RAM-only guest per atomic and VM-only
  execution.
- Rules could be tuned to ART's literal commands and file names instead of
  behaviour. Each rule must also pass a self-written fixture that does not
  reuse ART's names or paths.
- The ART licence (MIT) must be credited in reports that include atomic
  names.

## Validation still required

1. ~~Write the runner and a `make` target; run the listed atomics in the
   KVM guest and record evidence.~~ Done 2026-12-12:
   `make test-atomics` (`automation/testing/run-atomics.sh`). First full
   run: all 19 atomics, one KVM boot each, evidence in
   `results/atomic/20261212T151750Z-run/` (not in Git; manifest verified).
   No guest error, no alert on the two controls or the seven blind spots.
   Triggers: 8 of 10 raised every rule id their `expect_phase4` names
   (T1136.001, T1543.002, T1053.003 #3, T1546.004, T1574.006, and three
   with no rule expected, which raised none). Two are `check` and agree with their conditional prediction:
   T1053.003 #1 (`persistence.cron` only when reconcile runs as root; it
   ran as the user) and T1098.004 (an unchanged rewrite of
   `authorized_keys` raises nothing). The T1046 port scan made 65,535
   loopback connects; all were stored, with no drop at any stage.
2. ~~Confirm the guest has the tools each atomic needs.~~ Done: the
   Docker-built guest installs them; the run exercised every one.
3. Findings from that run, not yet acted on:
   - ~~**False positive:** on systemd >= 255 the service manager starts
     units through `systemd-executor` by exec of a pinned descriptor, seen
     as an exec of `/proc/self/fd/N`. `process.exec-from-memory` fires on
     it, and with the new unit file `correlation.temp-exec-then-persistence`
     (high) fires as well (T1543.002 row).~~ Fixed 2026-12-12 with a
     `[[match.except]]` group (PID 1 parent, uid 0, unresolved
     `/proc/self/fd/N` or `/dev/fd/N`); T1543.002 rerun in the guest raises
     only the two predicted rules (`results/atomic/20261212T155300Z-run/`).
   - `expect_phase3`/`expect_phase4` assume a reconcile as root in places;
     the guest reconciles as the user (the per-user deployment of ADR
     0012). Either record per-identity predictions or add a root reconcile.
4. Second batch, 2026-12-13: 12 more atomics (31 listed), chosen to reach
   rules the first batch never exercised; predictions recorded before the
   run (`results/atomic/20261213T214319Z-run/`, the rc.local and `at`
   rows rerun in `results/atomic/20261213T215340Z-run/` after the marker
   fix below). No guest error, no unexpected alert:
   - Triggers that matched: T1136.001 #6 and T1546.004 #7
     (`filesystem.sensitive-config`, `baseline.new-user`), T1546.004 #1,
     #4 and #6 (`persistence.shell-startup`), T1053.006 #1
     (`persistence.system-systemd-unit`, `baseline.new-enabled-service`),
     T1556.003 #1 (`filesystem.sensitive-config` for `/etc/pam.d/su-l`).
   - Blind spots confirmed (no alert): transient system timer
     (`/run/systemd/transient` is not watched), `/etc/rc.local` (not
     watched, although systemd still runs it at boot through
     `systemd-rc-local-generator`), `LD_PRELOAD` in the environment, private
     SSH key discovery (file reads are not observed).
   - `check`: T1053.002 `at` job. Debian queues jobs in
     `/var/spool/cron/atjobs`, readable only by root and daemon, so a
     reconcile as the user sees nothing; the watched `/var/spool/at` does
     not exist on Debian.
   - Findings, not yet acted on: T1136.001 #6 is named "root UID and GID"
     but runs `useradd -g 0`, so `baseline.uid0-account` stays untested
     by ART and needs an own scenario; a second account's shell startup
     files are not watched when reconcile runs as another user (T1546.004
     #7); `/etc/rc.local` and transient units are candidates for the
     watched locations.
   - Runner fix: an atomic whose output lacked a final newline glued the
     next section marker to it and the host recorded an empty `attack_rc`
     (rc.local). The guest now ends every captured stream with a newline.
   - Full run of all 31 after the fix
     (`results/atomic/20261213T215637Z-run/`, manifest verified): 16
     match, 11 pass, 3 check (T1053.003 #1, T1098.004, T1053.002, as
     predicted), no unexpected alert; the port scan again stored 65,535
     events with no drop. One control (T1059.004 #13) was a guest-error
     because the host suspended during its boot (19:33 to 20:02, host
     journal); rerun alone, it passed (`results/atomic/20261213T230311Z-run/`).
     Do not let the host sleep during a run: the guest's duration timers
     expire on resume.
5. Test network, 2026-12-13: the guest adds `192.0.2.10/32` to `lo` (see
   the decision above). Runs: T1105 #27, T1048.003 #8 (new blind spot),
   T1136.001 #1 and both controls in
   `results/atomic/20261213T230959Z-run/`, as predicted; curl's connect is
   recorded to `192.0.2.10` (scope `public`). Port scan against the test
   address in `results/atomic/20261213T231347Z-run/` (manifest verified):
   65,535 events stored, no drop at any stage, but **no alert**, although
   `network.shell-outbound` was predicted. Two causes, both recorded and
   not tuned:
   - The atomic's `sensor_sources` is `network` only. Without exec events a
     connect has no program path, so the rule's `name` field is never set.
   - Even with exec events, the exec path of a shell script is the script
     (`/opt/atala-art/attack.sh`, as in the rc.local run), not the shell;
     the interpreter is not recorded. `network.shell-outbound` therefore
     catches `bash -c '… /dev/tcp/…'` but not a shell script that opens
     `/dev/tcp` itself. Closing this needs the interpreter of a script
     exec (or `comm`) as a field; until then it is a blind spot.
6. Promote this ADR to Accepted: the first full evidence-backed run exists;
   left to the maintainer after reviewing the findings above.
