# rules/

Detection rules. **[Implemented]** in Phase 4 ([ADR 0009](../docs/adr/0009-detection-engine.md)).

Each file holds one rule. Files are embedded in the `atala` binary at build
time; a unit test fails if a file here is missing from
[builtin.rs](../internal/src/detect/builtin.rs), or if its id does not match
its path (`process/exec-from-temp.toml` → `process.exec-from-temp`).

List the rules with their state with `atala rules`, inspect one with
`atala rules show ID`, and run every rule's fixtures with `atala rules test`.
Stop evaluating a rule with `atala rules disable ID --reason TEXT`, which
writes Atala's own database, or list it in `detection.disabled_rules`.
`atala rules enable ID` undoes the first.

| Directory | Rules |
|---|---|
| `process/` | Execution from `/tmp`, `/var/tmp`, `/dev/shm`; from hidden directories in a home; from a memfd or an unresolved descriptor; shell started by a browser, office suite or document viewer |
| `network/` | Outbound connection from a program in a temporary directory; a shell opening a connection; a listener running from a home or temporary directory |
| `persistence/` | User and system systemd units, XDG autostart, shell startup files, cron and at, SSH keys added, SSH rc scripts |
| `filesystem/` | `/etc/ld.so.preload`, sshd configuration, other security-sensitive configuration, new setuid/setgid executables |
| `integrity/` | Executable that differs from the package database; new unowned executable; a modified executable being run |
| `baseline/` | Account, UID 0 account, listening socket or enabled service not in the baseline snapshot |
| `monitoring/` | A watched location became unreadable |
| `correlation/` | Temporary/hidden exec then persistence; SSH key plus sshd change; document-app shell then network |

## Rule format

```toml
id = "persistence.autostart"          # <category>.<name>, matches the path
title = "Desktop autostart entry created or changed"
category = "persistence"              # process | network | persistence | filesystem |
                                      # integrity | baseline | monitoring | correlation
description = "What was observed."
rationale = "Why it matters."
false_positives = ["What is normal"]  # at least one; shown with every alert
attack = ["T1547.013"]                # optional MITRE ATT&CK ids (see below)

[match]
source = "change"                     # event | change | baseline
all  = [ { field = "category", in = ["autostart"] },
         { field = "kind", in = ["added", "modified"] } ]
any  = [ ... ]                        # at least one must hold (if present)
none = [ { field = "path", glob = ["/tmp/**"] } ]

[[match.except]]                      # optional, repeatable
reason = "Why this exact case is benign"
all = [ { field = "ppid", in = ["1"] },  # excluded only when every
        { field = "uid", in = ["0"] } ]  # condition holds (2 or more)

[score]
base = 50                             # 1-100
package_activity = -35                # optional, change rules only, -100..0

[[test]]
name = "new entry"
expect = true
fields = { category = "autostart", kind = "added", path = "/home/u/.config/autostart/x.desktop" }
```

A condition has a `field` and exactly one operator:

- `in`: the value equals one of the strings.
- `glob`: the value matches one pattern. `*` stays within one path
  component, `**` crosses components, `?` is one character, and a leading
  `~/` is the invoking user's home.
- `present`: the field exists (`true`) or not (`false`).

A missing field fails `in` and `glob`.

`none` excludes a fact when any one of its conditions holds. When only a
combination is benign, use a `[[match.except]]` group instead: the fact is
excluded only if every condition of the group holds, and `reason` is shown
by `atala rules show`. Keep groups narrow and add fixtures for the excluded
case and for each near miss (one condition different).

Correlation rules use `kind = "correlation"`, `category = "correlation"`, a
`[sequence]` table (`steps` with two rule ids or prefixes ending in `*`,
`within_s`, optional `ordered` and `join`), and `score.bonus`. Their tests
give two `signals`.

### ATT&CK ids

`attack` lists [MITRE ATT&CK®](https://attack.mitre.org/) Enterprise
technique ids, which `atala rules show` and alerts display.

- Use the most specific id that fits: the sub-technique
  (`T1543.002`, Systemd Service) when the rule targets it, the technique
  (`T1543`) only when the rule spans several sub-techniques.
- List every technique the rule is meant to catch, and only those. An id
  states intent; it is not evidence that the rule detects the technique.
  Evidence comes from scenarios, such as the curated atomics in
  [docs/08-testing-strategy.md](../docs/08-testing-strategy.md) ("ATT&CK
  mapping of the curated atomics").
- The id must exist in the ATT&CK release named there (currently v20.1),
  not be deprecated or revoked, and list the Linux platform. Look it up on
  `https://attack.mitre.org/techniques/T1543/002/` (a dot in the id becomes
  a slash), and update the mapping table in the same change.
- The loader checks the form only (`T` and four digits, optionally `.` and
  three digits; tactic ids such as `TA0003` are refused), not that the id
  exists.

MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE
Corporation.

### Fields

Fields are strings. Unknown field names are rejected when a rule is loaded.

- **Every source:** `source`, `subject`.
- **`event`:** `kind` (`process_exec`, `process_exit`, `net_connect`,
  `net_listen`), `session`, `pid`, `ppid`, `uid`, `gid`, `comm`, `path`,
  `name`, `dir`, `path_truncated`, `path_raw`, `path_unresolved`,
  `path_inherited`, `interpreter`, `interpreter_name`, `parent_path`,
  `parent_name`,
  `integrity`, `package`, `local_addr`, `local_port`, `remote_addr`,
  `remote_port`, `local_scope`, `remote_scope`.
  - Scopes are `loopback`, `private`, `link_local`, `multicast`,
    `unspecified` or `public`.
  - `path` for network events, and `parent_*`, are known only when the exec
    was seen in the same sensor session.
  - `path` is the resolved program path: relative and descriptor exec
    paths are resolved by the collector when it can, and every path is
    normalized. `path_raw` holds the path as received when it differs;
    `path_unresolved = "true"` marks a relative or descriptor path that
    could not be resolved; `path_inherited = "true"` marks a non-exec event
    whose `path` is the parent's program (forked, no exec of its own).
  - `interpreter` is set when the program is a script run directly
    (`./x.sh`): the program the kernel runs for its `#!` line, read by the
    collector from `/proc/<pid>/exe` (the collector user's processes only).
    `path` and `name` stay the script's; non-exec events inherit both
    through lineage. Match `interpreter_name` next to `name` to cover
    scripts (as `network.shell-outbound` does).
  - `integrity` and `package` come from the latest reconciliation; `/bin`,
    `/sbin` and `/usr/sbin` paths are matched through their canonical path.
- **`change`:** `kind` (`added`, `removed`, `modified`, `coverage_lost`,
  `coverage_restored`), `category`, `path`, `name`, `dir`, `changed` (field
  names), `reason`, `type`, `link_target`, `mode`, `owner`, `owner_uid`,
  `package`, `verdict`, `setid`, `keys_added`, `keys_removed`,
  `package_activity`.
  - `*_before` variants exist for changed attributes.
- **`baseline`:** `kind` (`added`, `removed`, `changed`), `inventory`
  (`users`, `groups`, `services`, `sockets`, `packages`, `files`), `key`,
  `changed`, and the record's own fields (for example `name`, `uid`,
  `shell`, `unit`, `unit_file_state`, `state`, `local_address`,
  `local_scope`).

The exact lists are in [rule.rs](../internal/src/detect/rule.rs).

## Requirements for every rule

- Declarative data only. The format cannot run code or commands, read
  files, or reach the network.
- A rationale and at least one documented benign cause.
- At least one fixture that must match and one that must not. The unit
  tests and `atala rules test` run them. Fixtures are synthetic: they
  check the rule's logic, not how well it detects real attacks.
- The output is an alert only. Rules never trigger remediation.
