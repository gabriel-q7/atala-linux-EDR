# Atala Linux Security Review Report

| Field | Value |
|---|---|
| Date | |
| Reviewer | |
| Scope (commit / components) | |
| Environment (host / VM, kernel, distribution) | |
| Evidence directories | |

## 1. Summary

One paragraph: what was reviewed, overall result, most important findings.

## 2. Read-only policy

| Check | Method | Result |
|---|---|---|
| No process signals / termination | code search + tests | |
| No file writes outside Atala state directories | code review + strace in VM | |
| No permission, account, service or firewall changes | code review | |
| No behaviour-changing BPF helpers or program types | eBPF object inspection | |
| CLI exposes no remediation commands | unit test | |

## 3. Privileges

| Component | Expected privileges | Observed (`/proc/<pid>/status` CapEff, systemd-analyze security) | Result |
|---|---|---|---|
| atala-sensor | CAP_BPF, CAP_PERFMON | | |
| atalad | none | | |
| atala CLI | none | | |

## 4. IPC

| Test | Expected | Actual | Result |
|---|---|---|---|
| Connection from unauthorized UID | rejected | | |
| Oversized frame | connection closed, no allocation | | |
| Malformed / truncated frame | rejected | | |
| Slow reader | bounded memory, drops counted | | |

## 5. Untrusted input

Control characters in process/file names, very long paths, malformed rule
files: expected handling vs. observed.

## 6. Privacy

Confirm default configuration does not collect command lines, environment,
memory or file contents; check stored data and logs.

## 7. Findings

| ID | Severity | Description | Evidence | Recommendation | Status |
|---|---|---|---|---|---|
| | | | | | |

## 8. Not covered

List areas outside this review's scope.
