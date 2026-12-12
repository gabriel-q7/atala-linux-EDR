#!/usr/bin/env bash
#
# Static privilege and security checks (Phase 6, ADR 0011). Each check
# compares where the source code does something sensitive (spawn programs,
# send signals, change privileges, write files, open network sockets) with a
# reviewed list. A new call site fails the check until it is reviewed and
# added here, together with the reason it is acceptable.
#
# Only non-test code is checked: a file is read up to its first
# `#[cfg(test)]` line (tests live at the end of each file by convention).
# Read-only; prints TAP.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: security-checks.sh [--help]

Static checks of the Rust sources and the dependency lock file:
unsafe code, network code, process spawning, signals, privilege changes,
filesystem writes and eBPF program types. Prints TAP.

Exit codes:
  0  All checks passed.
  1  At least one check failed.
  2  Invalid arguments.
EOF
}

while (($# > 0)); do
  case "$1" in
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
done

cd "${ATALA_ROOT}"

# Reviewed call sites, as "file" entries (line numbers change too often).
# Process spawning: fixed read-only helpers (systemctl, rpm) with no shell,
# a minimal environment, a timeout and a capped output (docs/04 §4.5).
readonly ALLOW_SPAWN="internal/src/platform.rs"
# Signals: only the helper child spawned above, killed after its timeout.
readonly ALLOW_KILL="internal/src/platform.rs"
# Privilege changes: the sensor dropping to an unprivileged user and
# clearing its capabilities after loading (ADR 0006).
readonly ALLOW_PRIV="sensor/rust/src/run.rs"
# Filesystem writes: Atala's own database and state directory, the
# collector's runtime directory and socket, removal of that socket on exit,
# the per-user configuration file written by `atala config init` (0600, never
# replaced without --force), and the generated eBPF include file in Cargo's
# OUT_DIR at build time.
readonly ALLOW_WRITE="cmd/atala/src/commands.rs
internal/src/collector.rs
internal/src/storage.rs
sensor/rust/build.rs"

n=0
failed=0
ok() {
  n=$((n + 1))
  printf 'ok %d - %s\n' "${n}" "$1"
}
not_ok() {
  n=$((n + 1))
  failed=$((failed + 1))
  printf 'not ok %d - %s\n' "${n}" "$1"
  [[ -z "${2:-}" ]] || printf '#   %s\n' "${2//$'\n'/$'\n'#   }"
}

# Workspace Rust sources outside the eBPF crate (which needs unsafe and is
# outside the workspace).
mapfile -t sources < <(git ls-files '*.rs' | grep -v '^sensor/ebpf/' | sort)

# sites <ERE> : "file:line: text" for non-test, non-comment matches.
sites() {
  local f
  for f in "${sources[@]}"; do
    # The pattern goes through the environment: awk -v would interpret
    # its backslashes.
    PAT="$1" awk -v f="${f}" '
      /^#\[cfg\(test\)\]/ { exit }
      $0 ~ /^[[:space:]]*\/\// { next }
      $0 ~ ENVIRON["PAT"] { sub(/^[[:space:]]+/, ""); print f ":" NR ": " $0 }' "${f}"
  done
}

# only_in <description> <ERE> <allowed files> : every site is in an allowed file.
only_in() {
  local found bad
  found="$(sites "$2")"
  bad="$(grep -vF -f <(printf '%s:\n' "${3//$'\n'/$':\n'}") <<<"${found}" | grep . || true)"
  if [[ -z "${bad}" ]]; then
    ok "$1 ($(grep -c . <<<"${found}" || true) reviewed sites)"
  else
    not_ok "$1: unreviewed call sites" "${bad}"
  fi
}

# 0. The checks below read each file up to its first #[cfg(test)]. After
#    it, every top-level item must itself be gated by #[cfg(test)], or code
#    could hide there.
layout="$(for f in "${sources[@]}"; do
  awk -v f="${f}" '
    /^#\[cfg\(test\)\]/ { t = 1; gated = 1; next }
    !t { next }
    # Inside a gated item. rustfmt closes a braced item with "}" in column
    # 0; a multi-line string constant ends with "\";".
    item == "brace" { if ($0 ~ /^}/) item = ""; next }
    item == "string" { if ($0 ~ /";[[:space:]]*$/) item = ""; next }
    /^([[:space:]]|$|#\[|\/\/)/ { next }
    gated {
      gated = 0
      if ($0 ~ /\{[[:space:]]*$/) item = "brace"
      else if ($0 !~ /;[[:space:]]*$/) item = "string"
      next
    }
    { print f ":" NR ": " $0 }' "${f}"
done)"
if [[ -z "${layout}" ]]; then
  ok "after the first #[cfg(test)], every item is test-only"
else
  not_ok "after the first #[cfg(test)], every item is test-only" "${layout}"
fi

# 1. Unsafe code is forbidden in the whole workspace.
if grep -qE '^unsafe_code = "forbid"' Cargo.toml; then
  ok "workspace forbids unsafe code"
else
  not_ok "workspace forbids unsafe code" "Cargo.toml: [workspace.lints.rust] unsafe_code is not \"forbid\""
fi
members="$(sed -n 's/^members = \[\(.*\)\]/\1/p' Cargo.toml | tr -d '" ' | tr ',' '\n')"
missing=""
while IFS= read -r m; do
  [[ -n "${m}" ]] || continue
  grep -qE '^workspace = true' <(sed -n '/^\[lints\]/,/^\[/p' "${m}/Cargo.toml") || missing+="${m}/Cargo.toml"$'\n'
done <<<"${members}"
if [[ -z "${missing}" ]]; then
  ok "every workspace crate inherits the workspace lints"
else
  not_ok "every workspace crate inherits the workspace lints" "${missing}"
fi
allow_unsafe="$(sites 'allow\(unsafe_code\)|#!\[allow\(unsafe')"
if [[ -z "${allow_unsafe}" ]]; then
  ok "no source re-allows unsafe code"
else
  not_ok "no source re-allows unsafe code" "${allow_unsafe}"
fi

# 2. No network code: no TCP/UDP sockets, no HTTP or async network crates.
# (AF_INET constants alone are fine: they decode addresses in kernel records.)
net="$(sites 'TcpStream|TcpListener|UdpSocket|to_socket_addrs|AddressFamily::INET|net::socket\(')"
if [[ -z "${net}" ]]; then
  ok "no TCP/UDP sockets in the sources"
else
  not_ok "no TCP/UDP sockets in the sources" "${net}"
fi
net_crates="$(grep -E '^name = "(reqwest|hyper|ureq|curl|isahc|attohttpc|surf|tokio|async-std|mio|socket2)"' Cargo.lock || true)"
if [[ -z "${net_crates}" ]]; then
  ok "no network or async runtime crate in Cargo.lock"
else
  not_ok "no network or async runtime crate in Cargo.lock" "${net_crates}"
fi

# 3. Processes are spawned in one place, never through a shell, and only for
#    the reviewed helper programs.
only_in "programs are spawned only by the helper runner" 'Command::new|process::Command' "${ALLOW_SPAWN}"
shell="$(sites 'Command::new\("(/(usr/)?bin/)?(ba|da|z|k)?sh"')"
if [[ -z "${shell}" ]]; then
  ok "no shell is ever spawned"
else
  not_ok "no shell is ever spawned" "${shell}"
fi
# The first argument of every call, which may be on the next line.
helpers="$(sites 'run_command\(' | grep -v 'pub fn run_command' | while IFS=: read -r file line _; do
  sed -n "${line},$((line + 1))p" "${file}" | tr -d '\n' | grep -oE 'run_command\([[:space:]]*[^,]*' |
    sed -E 's/run_command\([[:space:]]*//'
done | sort -u)"
if [[ -z "$(grep -vxE '"(systemctl|rpm)"' <<<"${helpers}" | grep . || true)" ]]; then
  ok "helper programs are fixed literals: $(tr '\n' ' ' <<<"${helpers}")"
else
  not_ok "helper programs are fixed literals" "${helpers}"
fi

# 4. No signals to other processes.
only_in "signals are sent only to Atala's own timed-out helper" \
  '[.]kill\(|signal::kill|process::kill|pidfd_send_signal|SIGKILL|SIGTERM|SIGSTOP' "${ALLOW_KILL}"

# 5. Privilege changes only in the sensor's drop-privileges code.
only_in "privilege changes only in the sensor's drop step" \
  'setuid|setgid|setgroups|setresuid|set_capabilities|capset|set_no_new_privs|seteuid' "${ALLOW_PRIV}"

# 6. Filesystem writes only for Atala's own state.
only_in "filesystem writes only for Atala's own state and socket" \
  'remove_file|remove_dir|set_permissions|fs::rename|fs::write|File::create|OpenOptions::new|DirBuilder::new|create_dir|fs::copy|fs::hard_link|os::unix::fs::symlink|chown|fchmod' \
  "${ALLOW_WRITE}"

# 7. eBPF: tracepoint programs only, no helper that changes behaviour.
ebpf_types="$(grep -hoE '#\[[a-z_]+(\(|\])' sensor/ebpf/src/*.rs | sort -u |
  grep -vE '#\[(tracepoint|map|no_mangle|inline|panic_handler|repr|derive|allow|cfg|unsafe)(\(|\])' || true)"
if [[ -z "${ebpf_types}" ]]; then
  ok "eBPF programs are tracepoints only ($(grep -c '#\[tracepoint' sensor/ebpf/src/main.rs) programs)"
else
  not_ok "eBPF programs are tracepoints only" "${ebpf_types}"
fi
ebpf_helpers="$(grep -nE 'send_signal|override_return|probe_write_user|bpf_sys_bpf|skb_store_bytes|xdp|lsm' sensor/ebpf/src/*.rs |
  grep -vE '^[0-9]+:[[:space:]]*//' || true)"
if [[ -z "${ebpf_helpers}" ]]; then
  ok "eBPF programs use no helper that changes behaviour"
else
  not_ok "eBPF programs use no helper that changes behaviour" "${ebpf_helpers}"
fi

# 8. Peer checks are in place on both ends of the sensor socket.
if grep -q 'peer::peer_cred(&stream)' internal/src/collector.rs &&
  grep -q 'peer::peer_cred(&stream)' sensor/rust/src/run.rs; then
  ok "collector and sensor both check SO_PEERCRED"
else
  not_ok "collector and sensor both check SO_PEERCRED"
fi

printf '1..%d\n' "${n}"
if ((failed > 0)); then
  log_error "${failed} of ${n} security checks failed"
  exit "${EXIT_FAILURE}"
fi
log_ok "All ${n} security checks passed"
