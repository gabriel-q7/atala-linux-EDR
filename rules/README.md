# rules/

Detection rules. **[Planned] for Phase 4; no rules exist yet.**

Rules will be grouped by category in subdirectories created with the first
rule of each kind:

| Directory | Examples of future rules |
|---|---|
| `process/` | Execution from `/tmp` or `/dev/shm`; office or browser process spawning a shell |
| `persistence/` | New user systemd unit; new XDG autostart entry; `authorized_keys` change |
| `filesystem/` | Change to a security-sensitive configuration file; new SUID binary |
| `network/` | New listening socket; first outbound connection from a process |

## Requirements for every rule

- Declarative data only (TOML, format to be fixed in Phase 4); no code
  execution, shell commands, file reads or network access.
- Fields: `id`, `title`, `severity`, `category`, `description`, `rationale`,
  `false_positives`, match conditions, score contribution.
- A benign synthetic test scenario that triggers it and one that must not.
- Output is an alert only. Rules never trigger remediation.

See [07-detection-strategy.md](../docs/07-detection-strategy.md) for the
draft rule model and scoring approach.
