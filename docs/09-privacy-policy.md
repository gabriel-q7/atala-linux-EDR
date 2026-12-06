# 9. Privacy Policy

Atala monitors the computer of the person who installs it. That makes it a
sensitive data collector by nature. This policy defines what it may and may
not collect. Collection features are **[Planned]**; the policy applies from
the first line of collection code.

## 9.1 Commitments

1. **Local only.** All data stays on the machine. There is no telemetry, no
   crash reporting service, no update check and no automatic upload.
2. **No network.** Atala components open no network sockets by default.
3. **Minimal collection.** Each collected field must be needed by a
   documented detection or diagnostic. "Might be useful later" is not a
   reason.
4. **User control.** Collection, retention and notification settings are in
   one configuration file; the user can inspect and delete all stored data.
5. **Transparency.** `atala status` / `atala health` will show which sources
   are collecting.

## 9.2 Never collected by default

| Data | Reason |
|---|---|
| Command-line arguments | Frequently contain passwords, tokens, URLs with credentials |
| Environment variables | Frequently contain API keys and tokens |
| Process memory | Contains everything, including secrets |
| User file contents | Personal data; only metadata and hashes of configured files are needed |
| Passwords, password hashes, keys, tokens | Never needed |
| Keystrokes, screen content, clipboard | Out of scope |
| Network payloads | Out of scope; only connection metadata |
| Browser history, documents, messages | Out of scope |

Command-line collection may become an **opt-in** setting later, with
redaction of common secret patterns, a clear warning, and a short retention
window. It is `false` in [configs/atala.example.toml](../configs/atala.example.toml).

## 9.3 Collected (when implemented)

| Data | Purpose | Phase |
|---|---|---|
| Process metadata: PID, PPID, UID/GID, executable path, start/exit time | Process trees, exec-from-temp detection | 1–2 |
| Account metadata: user/group names and IDs (no hashes) | New-account and privilege detection | 1 |
| Service and autostart metadata | Persistence detection | 1, 3 |
| Package names and versions | Integrity context | 1 |
| Socket metadata: local/remote address, port, protocol, owning process | New listener / unusual connection detection | 1–2 |
| File metadata and SHA-256 of configured sensitive files | Integrity checks | 1, 3 |
| Alerts with their evidence references | Explainability | 4 |

## 9.4 Retention [Planned]

| Data | Default retention |
|---|---|
| Raw events | 7 days |
| Alerts | 90 days |
| Baseline | until reset by the user |
| Diagnostics/evidence produced by automation | until deleted by the user (`results/`, git-ignored) |

Retention is enforced by periodic deletion in `atalad`; the database is
stored with `0600` permissions owned by the `atala` system user.

## 9.5 Development automation

Automation scripts follow the same rules [Implemented]:

- Host discovery collects no hostname, user name, home directory paths,
  environment variables, serial numbers, MAC or IP addresses, or file
  contents.
- The host is identified by `sha256("atala:" + machine-id)` truncated to 12
  hex characters; the raw machine-id is never written.
- Kernel-log diagnostics keep only lines matching `bpf|btf|atala`, rendered
  as timestamp and message only (journal formats that include the hostname
  are not used).
- An automated test checks discovery output for user name, hostname, home
  path and raw machine-id leaks.

Before sharing any evidence directory publicly, review it anyway.
