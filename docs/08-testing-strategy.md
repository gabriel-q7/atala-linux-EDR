# 8. Testing Strategy

## 8.1 Test levels

| Level | Purpose | Where it runs | Status |
|---|---|---|---|
| Unit | Logic in isolation (CLI parsing, schema, framing, decoding, normalization, collector with real Unix sockets, storage, rule loading, glob matching, scoring, correlation, detection runs on a real database, D-Bus marshalling and a fake bus, rule overrides, event context, diagnostics redaction) | Host, `cargo test` | [Implemented] |
| Rule fixtures | Every rule ships synthetic facts that must and must not match; run by `cargo test` and `atala rules test` | Host | [Implemented] Phase 4 (29 rules, 83 fixtures) |
| Automation | Behaviour of Bash automation (exit codes, JSON shape, privacy, manifests) | Host, unprivileged, temp dirs | [Implemented] |
| Integration | Components together; anything touching the kernel (eBPF load/attach, IPC with real peers) | **KVM/QEMU VM** (`make test-sensor-vm`, `make test-integration`) | [Implemented] Phase 2: probe and run mode passed on kernel 6.12. `--mode e2e`: the unprivileged collector, the sensor over the socket, then `atala detect` and `atala alerts` in the guest; passed on 6.12 (2026-12-07) |
| Integration (no kernel) | Persistence reconcile and integrity end-to-end: real `atala` binary, isolated `XDG_*` state, throwaway `HOME` and executables directory, read-only reads of the host | Host, unprivileged (`tests/integration/test-automation.sh`) | [Implemented] Phase 3; Phase 4 adds `atala detect`/`alerts` on persistence changes with an allowlisted file; Phase 5 adds `events show` on synthetic sensor events, `rules disable/enable`, alert filters, redacted `diagnostics`, and `notifications` with no session bus; persistence atomics in a VM [Planned] (ADR 0007) |
| End-to-end | Install → run → synthetic activity → alert visible in CLI | VM with systemd | [Planned]. Phase 7 delivers the installation; booting a systemd guest is still open (ADR 0012) |
| Installation | `install.sh` staged with `--destdir`: modes, unit paths, `sensor.env` kept, uninstall by manifest, `--dry-run` changes nothing; `atala config init/path/show`; `makepkg` builds and checks the Arch package | Host, unprivileged (`tests/integration/test-automation.sh`, `make package-arch`) | [Implemented] Phase 7 |
| Security | Static privilege checks (`security-checks.sh`: spawning, signals, privilege changes, file writes, network code, `unsafe`, eBPF program types); hostile IPC input over real sockets; peer checks on both ends; terminal escaping; systemd units (`check-units.sh`: verify, exposure thresholds, hardening policy, user units run hardened) | Host (`make test-security`) | [Implemented] Phase 6; units Phase 7 |
| AppSec | Secret scanning (gitleaks, tree and history); SAST (semgrep repository rules, Clippy security report); SCA (cargo-deny on the three lock files); coverage-guided fuzzing of eight parser targets (cargo-fuzz). See [ADR 0013](adr/0013-appsec-baseline.md) and docs/04 §4.9 | Host (`make security`, `make security-*`); GitHub Actions (`appsec`, `fuzz`) | [Implemented] |
| Detection quality | Benign-scenario corpus (`tests/scenarios/benign/`) through the rules; known false positives listed per scenario | Host (`make test-quality`) | [Implemented] Phase 6 (7 scenarios, 75 facts, 26 known alerts) |
| Performance | Collector ingest (`measure-ingest.sh` with `atala-loadgen`): throughput, event accounting, CPU, peak RSS, idle; sensor idle and exec-flood loss in a VM (`test-sensor-vm.sh --mode storm`) | Host and KVM guest (`make test-performance`, `make benchmark-ingest`, `make test-sensor-storm`) | [Implemented] Phase 6; the 30-minute idle protocol of docs/06 §6.3 not yet run |
| Compatibility | Sensor and inventory across kernels and distributions | VMs per distro/kernel | Kernel 6.12 only (probe, run, storm); others [Planned] |

Run with:

```bash
make test            # unit + automation + static security checks, writes evidence
make test-quick      # same, no evidence
make test-security   # static checks + IPC/peer/framing tests
make test-quality    # rule fixtures + benign scenarios
make test-performance  # short ingest benchmark (about a minute)
make test-sensor-storm # kernel event loss in a KVM guest (needs make sensor)
make test-integration  # sensor → collector → detect in a KVM guest, with evidence
make security          # secrets, SAST, SCA, fuzz corpus replay, security suite
make security APPSEC_FLAGS=--container  # pinned scanner images for missing tools
make security-fuzz FUZZ_TIME=300        # fuzz every parser target (nightly + cargo-fuzz)
automation/testing/run-tests.sh --help
```

The `e2e` suite (install → activity → alert) does not exist yet and is
rejected by the runner as "not implemented" rather than reported as
passing. `integration` records a SKIP with the reason when KVM or a sensor
with the eBPF object is missing.

## 8.2 Isolation rules

| Need | Use | Not |
|---|---|---|
| Userspace tooling (linters, formatters) | Native tools, or opt-in pinned containers (`--container`) | — |
| Supporting services (none yet) | Docker/Compose | — |
| Anything that loads BPF programs or needs privileges | Disposable KVM VM with its own kernel | Privileged containers (`--privileged` shares the host kernel and is not a security boundary) |
| Synthetic "suspicious" behaviour | Disposable VM, snapshot first, or a RAM-only guest booted fresh for each scenario | Host |
| Guest root filesystem for KVM tests | Docker build, exported and booted as an initramfs in KVM | Running the scenario in the container |

Real malware, ransomware, exploits or destructive payloads are never used.
Scenarios are benign imitations (e.g. a script that copies itself into
`~/.config/autostart`), documented in `tests/fixtures/` [Planned], or
Atomic Red Team atomics reviewed and listed by GUID in
[tests/atomic/curated.toml](../tests/atomic/curated.toml) at a pinned commit
([ADR 0007](adr/0007-atomic-red-team-scenarios.md)), run by
[run-atomics.sh](../automation/testing/run-atomics.sh) (§8.3). Results are reported for the listed atomics only, never as an
overall ATT&CK coverage figure.

## 8.3 VM workflow [Implemented: tooling]

[test-vm.sh](../automation/testing/test-vm.sh) manages disposable overlays:

```bash
# 1. Obtain and verify a base cloud image yourself (checksum + signature).
# 2. Create an overlay; the base image is never modified. A "clean" snapshot is taken.
automation/testing/test-vm.sh create --name deb12 --base-image ~/images/debian-12.qcow2
# 3. Print the isolated QEMU command, review it, run it.
automation/testing/test-vm.sh command --name deb12
# 4. Snapshot before an experiment, revert afterwards.
automation/testing/test-vm.sh snapshot --name deb12 --snapshot before-exp1
automation/testing/test-vm.sh revert --name deb12 --snapshot clean --yes
```

Isolation defaults of the generated command: no network (`-nic none`;
`--network user` gives user-mode NAT with `restrict=on`), no shared folders,
no USB, no clipboard/SPICE agent, no graphics, serial console only, QEMU
seccomp sandbox on. Internet access, when required (e.g. package install in
the guest), should be enabled temporarily in a separate preparation step and
the result snapshotted.

The script does not download images, install packages or change host
virtualization settings. `/dev/kvm` access problems are reported with exit
code 4 and no changes.

### Atomic Red Team guest

[run-atomics.sh](../automation/testing/run-atomics.sh) (`make test-atomics`)
needs no disk image. [build-art-rootfs.sh](../automation/testing/build-art-rootfs.sh)
builds [art-guest/Dockerfile](../automation/testing/art-guest/Dockerfile)
(Debian 13 pinned by digest; network only during the build) and repacks it
into an initramfs. Each atomic then gets its own KVM boot with the host
kernel, systemd as init, the root filesystem in RAM, `-nic none` and the
QEMU seccomp sandbox; the guest powers off after the run and nothing it
changed survives. Docker is only the build tool: a container shares the
host kernel, so the sensor would load eBPF on the host and root atomics in
a privileged container would be close to root on the host.

```bash
make sensor                                    # sensor with embedded eBPF
automation/testing/run-atomics.sh --render-only  # review rendered scripts first
automation/testing/run-atomics.sh --role control # controls must raise nothing
automation/testing/run-atomics.sh              # every allowlisted atomic
```

The guest runner refuses to start without `atala.art=1` on the kernel
command line, the guest marker file, a KVM/QEMU platform and an `lo`-only
network. Evidence (`output.log` per atomic, `results.json`, `summary.txt`,
`manifest.sha256`) is written under `results/atomic/<UTC>-run/`.

**Test network.** The guest has no network device. To exercise rules that
ignore loopback traffic (`network.shell-outbound`,
`network.connect-from-temp`, `network.listen-from-user-location`,
`baseline.new-listening-socket`), the guest runner adds the test address
`192.0.2.10/32` to `lo`. The address is in TEST-NET-1 (RFC 5737), a block
reserved for documentation and never routed, so every packet stays inside
the guest, yet Atala classifies it as `public`, not `loopback`. The runner
refuses an address outside `192.0.2.0/24` and refuses to continue if any
route other than the local ones exists. The renderer's lint accepts only
loopback and this address as network targets, and `serve` directories are
served on `http://192.0.2.10:8000/`.

### ATT&CK mapping of the curated atomics

Atomics and rules are referenced by [MITRE ATT&CK®](https://attack.mitre.org/)
Enterprise technique ids. The table lists every technique that a curated
atomic exercises or that a rule names in its `attack` field.

- **Source of the ids.** The technique of an atomic is ART's own mapping at
  the commit pinned in [curated.toml](../tests/atomic/curated.toml). The ids
  of a rule are chosen by its author ([rules/README.md](../rules/README.md)).
  A rule naming a technique states what it is meant to catch; it is not
  evidence that it does.
- **Names, tactics and links** come from ATT&CK Enterprise **v20.1** (the
  `enterprise-attack-20.1.json` STIX bundle of
  [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data),
  modified 2026-11-05). Checked 2026-12-13: every id below exists in v20.1,
  none is deprecated or revoked, and every one lists the Linux platform. In
  v20, Defense Evasion (TA0005) is named **Stealth**, and **Defense
  Impairment** (TA0112) is a separate tactic.
- **Re-check** when the ART pin moves, when a rule's `attack` field
  changes, or when ATT&CK publishes a release: look each id up in the new
  bundle (type `attack-pattern`, `external_references` with
  `source_name: mitre-attack`), and update this table, the version above
  and any id that was revoked or deprecated.
- **Results** are those of the last evidence-backed runs recorded in
  [ADR 0007](adr/0007-atomic-red-team-scenarios.md). They describe the
  listed atomics only: this is not a coverage figure, and a technique with
  an atomic that raised an alert is not "covered" by that alone.

| Technique | Name | Tactics | Rules that name it | Curated atomics (test: role → alerts raised) |
|---|---|---|---|---|
| [T1003.008](https://attack.mitre.org/techniques/T1003/008/) | OS Credential Dumping: /etc/passwd and /etc/shadow | Credential Access | — | #1: blind-spot → no alert |
| [T1027.011](https://attack.mitre.org/techniques/T1027/011/) | Obfuscated Files or Information: Fileless Storage | Stealth | `process.exec-from-memory` | — |
| [T1036.005](https://attack.mitre.org/techniques/T1036/005/) | Masquerading: Match Legitimate Resource Name or Location | Stealth | `integrity.modified-executable`, `integrity.new-unowned-executable` | — |
| [T1037.004](https://attack.mitre.org/techniques/T1037/004/) | Boot or Logon Initialization Scripts: RC Scripts | Persistence, Privilege Escalation | — | #3: blind-spot → no alert |
| [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery | Discovery | — | #1: load → no alert (predicted `network.shell-outbound`; why it missed: ADR 0007) |
| [T1048.003](https://attack.mitre.org/techniques/T1048/003/) | Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol | Exfiltration | — | #8: blind-spot → no alert |
| [T1053.002](https://attack.mitre.org/techniques/T1053/002/) | Scheduled Task/Job: At | Execution, Persistence, Privilege Escalation | `persistence.cron` | #2: trigger → no alert |
| [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | Scheduled Task/Job: Cron | Execution, Persistence, Privilege Escalation | `persistence.cron` | #1: trigger → no alert<br>#3: trigger → `persistence.cron` |
| [T1053.006](https://attack.mitre.org/techniques/T1053/006/) | Scheduled Task/Job: Systemd Timers | Execution, Persistence, Privilege Escalation | `baseline.new-enabled-service`, `persistence.system-systemd-unit`, `persistence.user-systemd-unit` | #1: trigger → `baseline.new-enabled-service`, `persistence.system-systemd-unit`<br>#3: blind-spot → no alert |
| [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter | Execution | `process.exec-from-temp` | — |
| [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | Command and Scripting Interpreter: Unix Shell | Execution | `correlation.document-shell-then-network`, `network.shell-outbound`, `process.shell-from-document-app` | #1: blind-spot → no alert<br>#5: blind-spot → no alert<br>#13: control → no alert<br>#14: trigger → no alert |
| [T1070.003](https://attack.mitre.org/techniques/T1070/003/) | Indicator Removal: Clear Command History | Stealth | — | #1: blind-spot → no alert |
| [T1071](https://attack.mitre.org/techniques/T1071/) | Application Layer Protocol | Command and Control | `network.connect-from-temp` | — |
| [T1078.003](https://attack.mitre.org/techniques/T1078/003/) | Valid Accounts: Local Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | `baseline.uid0-account` | — |
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery | Discovery | — | #8: control → no alert |
| [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | Account Manipulation: SSH Authorized Keys | Persistence, Privilege Escalation | `correlation.ssh-key-and-sshd-config`, `filesystem.sshd-config`, `persistence.ssh-authorized-keys` | #1: trigger → no alert |
| [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | Command and Control | `network.connect-from-temp` | #27: trigger → no alert |
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Create Account: Local Account | Persistence | `baseline.new-user`, `baseline.uid0-account`, `filesystem.sensitive-config` | #1: trigger → `baseline.new-user`, `filesystem.sensitive-config`<br>#6: trigger → `baseline.new-user`, `filesystem.sensitive-config` |
| [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | User Execution: Malicious File | Execution | `correlation.document-shell-then-network`, `correlation.temp-exec-then-persistence`, `process.exec-from-temp`, `process.shell-from-document-app` | — |
| [T1543](https://attack.mitre.org/techniques/T1543/) | Create or Modify System Process | Persistence, Privilege Escalation | `correlation.temp-exec-then-persistence` | — |
| [T1543.002](https://attack.mitre.org/techniques/T1543/002/) | Create or Modify System Process: Systemd Service | Persistence, Privilege Escalation | `baseline.new-enabled-service`, `persistence.system-systemd-unit`, `persistence.user-systemd-unit` | #1: trigger → `baseline.new-enabled-service`, `persistence.system-systemd-unit` |
| [T1546](https://attack.mitre.org/techniques/T1546/) | Event Triggered Execution | Persistence, Privilege Escalation | `persistence.ssh-rc` | — |
| [T1546.004](https://attack.mitre.org/techniques/T1546/004/) | Event Triggered Execution: Unix Shell Configuration Modification | Persistence, Privilege Escalation | `persistence.shell-startup` | #1: trigger → `persistence.shell-startup`<br>#2: trigger → `persistence.shell-startup`<br>#4: trigger → `persistence.shell-startup`<br>#6: trigger → `persistence.shell-startup`<br>#7: trigger → `baseline.new-user`, `filesystem.sensitive-config` |
| [T1547.013](https://attack.mitre.org/techniques/T1547/013/) | Boot or Logon Autostart Execution: XDG Autostart Entries | Persistence, Privilege Escalation | `persistence.autostart` | — |
| [T1548.001](https://attack.mitre.org/techniques/T1548/001/) | Abuse Elevation Control Mechanism: Setuid and Setgid | Privilege Escalation | `filesystem.setid-executable` | #3: blind-spot → no alert<br>#8: trigger → no alert |
| [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Privilege Escalation | `filesystem.sensitive-config` | — |
| [T1552.004](https://attack.mitre.org/techniques/T1552/004/) | Unsecured Credentials: Private Keys | Credential Access | — | #2: blind-spot → no alert |
| [T1554](https://attack.mitre.org/techniques/T1554/) | Compromise Host Software Binary | Persistence | `integrity.exec-modified-binary`, `integrity.modified-executable` | — |
| [T1556](https://attack.mitre.org/techniques/T1556/) | Modify Authentication Process | Persistence, Defense Impairment, Credential Access | `filesystem.sshd-config` | — |
| [T1556.003](https://attack.mitre.org/techniques/T1556/003/) | Modify Authentication Process: Pluggable Authentication Modules | Persistence, Defense Impairment, Credential Access | `filesystem.sensitive-config` | #1: trigger → `filesystem.sensitive-config` |
| [T1564.001](https://attack.mitre.org/techniques/T1564/001/) | Hide Artifacts: Hidden Files and Directories | Stealth | `process.exec-from-hidden-dir` | #1: blind-spot → no alert |
| [T1571](https://attack.mitre.org/techniques/T1571/) | Non-Standard Port | Command and Control | `baseline.new-listening-socket`, `network.listen-from-user-location` | — |
| [T1574.006](https://attack.mitre.org/techniques/T1574/006/) | Hijack Execution Flow: Dynamic Linker Hijacking | Execution, Stealth | `filesystem.ld-preload` | #1: trigger → `filesystem.ld-preload`<br>#2: blind-spot → no alert |
| [T1620](https://attack.mitre.org/techniques/T1620/) | Reflective Code Loading | Stealth | `process.exec-from-memory` | — |

Rule-only rows have no curated atomic yet. The rules they name need their
own scenarios: ART has no Linux atomic for them that is safe to run in the
guest, or none at all at the pinned commit (for example XDG autostart).

MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE
Corporation. Technique names and ids are used to reference the public
ATT&CK knowledge base, © The MITRE Corporation.

## 8.4 Evidence conventions [Implemented]

Every test or benchmark run can write a timestamped evidence directory:

```text
results/<category>/<UTC timestamp>-<scenario>/
├── metadata.json     timestamp, pseudonymous host id, distro, kernel, arch, tool versions, git commit
├── summary.json      kind (tests|benchmark), totals/measurements, targets, status
├── results.json/.csv per-test: suite, test, expected, actual, status   (tests)
├── samples.csv       raw measurements                                  (benchmarks)
├── logs/             raw tool output
├── report.md         rendered by generate-report.sh (optional)
└── manifest.sha256   SHA-256 of every file above
```

Rules:

- Expected and actual results are recorded separately; status is derived.
- Missing data is recorded as missing, never filled in.
- `generate-report.sh` refuses to report on evidence whose manifest no
  longer verifies.
- `results/` is git-ignored (machine-specific, potentially large). Scripts,
  templates and documentation are versioned instead.

## 8.5 Writing tests

- Rust: unit tests next to the code (`#[cfg(test)]`); integration tests in a
  crate's `tests/` directory once there is a library to test.
- Automation: add a function to
  [tests/integration/test-automation.sh](../tests/integration/test-automation.sh)
  and register it with `t "<description>" <function>`. Tests must be
  unprivileged and write only below `$TMP`.
- Every bug fix comes with a test that fails without the fix.

See [tests/README.md](../tests/README.md) for directory conventions.
