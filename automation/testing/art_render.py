#!/usr/bin/env python3
"""Render allowlisted Atomic Red Team atomics into reviewable shell scripts.

Decision and rules: docs/adr/0007-atomic-red-team-scenarios.md.

This program only reads data: tests/atomic/curated.toml and the pinned ART
files in a cache directory. It never executes anything from ART. It refuses
to render an atomic unless it is allowlisted, not excluded, Linux, uses an
`sh` or `bash` executor, has an elevation flag matching curated.toml, and its
rendered commands pass a static lint (network targets limited to loopback
and the guest's test address, no destructive commands).

Run it isolated so nothing from the cache directory can be imported:

    python3 -I art_render.py verify  --curated FILE --cache DIR
    python3 -I art_render.py render  --curated FILE --cache DIR --out DIR \
        [--guid GUID ...] [--role ROLE ...] [--guest-atomics PATH]

Exit codes follow automation/common/lib.sh: 0 ok, 1 refused or failed,
2 usage error, 3 missing dependency.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import tomllib

try:
    import yaml
except ImportError:  # pragma: no cover - environment dependent
    print("[ERROR] Python module 'yaml' (PyYAML) is required", file=sys.stderr)
    sys.exit(3)

EXIT_OK, EXIT_FAILURE, EXIT_USAGE = 0, 1, 2
ROLES = ("trigger", "blind-spot", "control", "load")
EXECUTORS = {"sh": "/bin/sh", "bash": "/bin/bash"}
# Where the pinned ART tree is in the guest (initramfs payload appended by
# run-atomics.sh; see automation/testing/art-guest/guest-run.sh).
DEFAULT_GUEST_ATOMICS = "/opt/atala-art/atomics"

# Static lint: (reason, regex). A hit refuses the atomic. This is a second net
# behind the human review recorded in curated.toml, not a sandbox.
DENY = [
    ("recursive delete of a top-level path", r"\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)+/(\s|$|\*)"),
    ("raw write to a block device", r"\bdd\b[^\n]*\bof=/dev/"),
    ("redirect into a block device", r">\s*/dev/(sd|nvme|vd|hd|xvd|mmcblk)"),
    ("filesystem creation", r"\bmkfs(\.\w+)?\b"),
    ("secure delete", r"\bshred\b"),
    ("firewall change", r"\b(iptables|ip6tables|nft|ufw|firewall-cmd)\b"),
    ("security or logging disabled", r"\b(setenforce|auditctl|aa-disable|aa-teardown)\b"),
    ("service stopped or disabled", r"\bsystemctl\s+(stop|disable|mask|kill)\b"),
    # Command position only, so paths such as ~/.ssh/authorized_keys pass.
    ("remote shell or copy", r"(^|[\s;|&(`]|\$\()(sudo\s+)?(ssh|scp|sftp|rsync|nc|ncat|socat|telnet)(\s|$)"),
    ("fork bomb", r":\(\)\s*\{"),
    ("pipe into a shell from a download", r"\b(curl|wget)\b[^\n|;&]*\|\s*(sudo\s+)?(ba)?sh\b"),
    ("package manager", r"\b(apt|apt-get|dnf|yum|zypper|pacman|pip3?|npm|gem)\s+install\b"),
]
URL_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://([^/\s:'\"]+)")
DEVTCP_RE = re.compile(r"/dev/(?:tcp|udp)/([^/\s'\"]+)")
IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
# The guest's test address: TEST-NET-1 (RFC 5737, documentation only, never
# routed). guest-run.sh adds it to `lo`, so traffic to it never leaves the
# guest (which has no network device), yet Atala classifies it as a
# non-loopback address and the network rules apply. Written to plan.env as
# ART_TEST_ADDR; this is the only definition.
TEST_ADDR = "192.0.2.10"
ALLOWED_HOSTS = LOOPBACK_HOSTS | {TEST_ADDR}


class Refused(Exception):
    """An atomic or the cache failed a safety rule."""


def log(level, msg):
    print(f"[{level}] {msg}", file=sys.stderr)


def load_curated(path):
    with open(path, "rb") as fh:
        cur = tomllib.load(fh)
    src = cur.get("source", {})
    if not re.fullmatch(r"[0-9a-f]{40}", src.get("commit", "")):
        raise Refused("curated.toml: [source].commit must be a full 40-character SHA-1")
    if not src.get("sha256"):
        raise Refused("curated.toml: [source.sha256] is empty")
    guids = [a["guid"] for a in cur.get("atomic", [])]
    if len(guids) != len(set(guids)):
        raise Refused("curated.toml: duplicate GUID in [[atomic]]")
    excluded = {e["guid"] for e in cur.get("excluded", [])}
    both = excluded.intersection(guids)
    if both:
        raise Refused(f"curated.toml: GUID both allowlisted and excluded: {sorted(both)}")
    return cur


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_join(base, rel):
    """Join a curated.toml relative path to the cache without escaping it."""
    if os.path.isabs(rel) or ".." in rel.split("/"):
        raise Refused(f"unsafe path in curated.toml: {rel}")
    return os.path.join(base, rel)


def verify(cur, cache):
    """Check every pinned file against its recorded SHA-256."""
    bad = []
    for rel, want in sorted(cur["source"]["sha256"].items()):
        path = safe_join(cache, rel)
        if not os.path.isfile(path):
            bad.append(f"missing: {rel}")
            continue
        got = sha256_file(path)
        if got != want:
            bad.append(f"SHA-256 mismatch: {rel} (expected {want}, got {got})")
    if bad:
        raise Refused("pinned files failed verification:\n  " + "\n  ".join(bad))


def technique_yaml(cur, cache, technique):
    rel = f"atomics/{technique}/{technique}.yaml"
    if rel not in cur["source"]["sha256"]:
        raise Refused(f"{technique}: {rel} is not pinned in [source.sha256]")
    path = safe_join(cache, rel)
    # Re-check the digest right before use: the cache is untrusted data.
    if sha256_file(path) != cur["source"]["sha256"][rel]:
        raise Refused(f"{technique}: {rel} changed since verification")
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def substitute(text, args, guest_atomics):
    # Arguments first: defaults may themselves contain PathToAtomicsFolder.
    for key, value in args.items():
        text = text.replace("#{" + key + "}", str(value))
    text = text.replace("PathToAtomicsFolder", guest_atomics)
    left = re.findall(r"#\{[^}]*\}|PathTo\w+", text)
    if left:
        raise Refused(f"unresolved placeholders: {sorted(set(left))}")
    return text


def lint(text):
    """Return a list of reasons the rendered text is refused."""
    reasons = [reason for reason, rx in DENY if re.search(rx, text)]
    for host in URL_RE.findall(text) + DEVTCP_RE.findall(text):
        if host.lower() not in ALLOWED_HOSTS:
            reasons.append(f"network target outside the guest: {host}")
    for ip in IPV4_RE.findall(text):
        if not ip.startswith("127.") and ip != TEST_ADDR:
            reasons.append(f"IPv4 address outside the guest: {ip}")
    return sorted(set(reasons))


def render_one(cur, cache, entry, guest_atomics):
    guid, technique = entry["guid"], entry["technique"]
    doc = technique_yaml(cur, cache, technique)
    tests = [t for t in doc.get("atomic_tests", []) if t.get("auto_generated_guid") == guid]
    if len(tests) != 1:
        raise Refused(f"{guid}: found {len(tests)} tests with this GUID in {technique}.yaml")
    test = tests[0]
    if "linux" not in test.get("supported_platforms", []):
        raise Refused(f"{guid}: not a Linux atomic")
    executor = test.get("executor", {})
    shell = EXECUTORS.get(executor.get("name"))
    if shell is None:
        raise Refused(f"{guid}: executor {executor.get('name')!r} is not sh or bash")
    elevated = bool(executor.get("elevation_required"))
    if elevated != bool(entry.get("root")):
        raise Refused(f"{guid}: curated root={entry.get('root')} but ART elevation_required={elevated}")
    if entry.get("role") not in ROLES:
        raise Refused(f"{guid}: role must be one of {ROLES}")
    serve = entry.get("serve", "")
    if serve:
        pinned_dirs = {os.path.dirname(rel) for rel in cur["source"]["sha256"]}
        if serve not in pinned_dirs:
            raise Refused(f"{guid}: serve={serve!r} is not a directory of pinned files")

    declared = test.get("input_arguments") or {}
    overrides = entry.get("overrides") or {}
    unknown = set(overrides) - set(declared)
    if unknown:
        raise Refused(f"{guid}: overrides for undeclared input arguments: {sorted(unknown)}")
    args = {k: v.get("default", "") for k, v in declared.items()}
    args.update(overrides)

    command = substitute(executor.get("command") or "", args, guest_atomics)
    if not command.strip():
        raise Refused(f"{guid}: empty executor command")

    # Prerequisites are preparation, not the scenario: rendered separately and
    # run before the sensor starts. Only get_prereq_command is used, guarded
    # by the prereq check, as ART's own runner does.
    deps = test.get("dependencies") or []
    prereq = ""
    if deps:
        dep_shell = EXECUTORS.get(test.get("dependency_executor_name") or executor.get("name"))
        if dep_shell is None:
            raise Refused(f"{guid}: dependency executor is not sh or bash")
        parts = []
        for dep in deps:
            check = substitute(dep.get("prereq_command") or "", args, guest_atomics).strip()
            get = substitute(dep.get("get_prereq_command") or "", args, guest_atomics).strip()
            parts.append(f"if ! ( {check}\n); then\n{get}\nfi")
        prereq = f"#!{dep_shell}\nset -e\n" + "\n".join(parts) + "\n"

    reasons = lint(command) + lint(prereq)
    if reasons:
        raise Refused(f"{guid}: rendered commands refused by lint: {reasons}")

    header = (
        f"# ART {technique} test {entry.get('test')}: {test.get('name')}\n"
        f"# GUID {guid} at {cur['source']['repository']} commit {cur['source']['commit']}\n"
        f"# Atomic Red Team (c) Red Canary, MIT licence. Rendered by art_render.py;\n"
        f"# run only inside the disposable Atala KVM guest.\n"
    )
    attack = f"#!{shell}\n{header}{command.rstrip()}\n"
    if prereq:
        prereq = prereq.replace("\n", "\n" + header, 1)
    return {
        "guid": guid,
        "technique": technique,
        "test": entry.get("test"),
        "name": test.get("name"),
        "role": entry["role"],
        "root": elevated,
        "shell": shell,
        "sensor_sources": entry.get("sensor_sources", []),
        "serve": serve,
        "expect_phase4": entry.get("expect_phase4", ""),
        "attack": attack,
        "prereq": prereq,
    }


def write_text(path, text, mode=0o644):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(path, mode)


def render(cur, cache, out, guids, roles, guest_atomics):
    allowed = {a["guid"]: a for a in cur.get("atomic", [])}
    excluded = {e["guid"]: e.get("reason", "") for e in cur.get("excluded", [])}
    for guid in guids:
        if guid in excluded:
            raise Refused(f"{guid}: excluded in curated.toml ({excluded[guid]})")
        if guid not in allowed:
            raise Refused(f"{guid}: not allowlisted in curated.toml")
    # --guid and --role add up (union); neither selects every atomic.
    selected = [
        a for a in cur.get("atomic", [])
        if (not guids and not roles) or a["guid"] in guids or a.get("role") in roles
    ]
    if not selected:
        raise Refused("no atomic matches the selection")

    verify(cur, cache)
    rendered = [render_one(cur, cache, a, guest_atomics) for a in selected]

    os.makedirs(out, exist_ok=False)
    index = []
    for r in rendered:
        d = os.path.join(out, r["guid"])
        os.mkdir(d)
        write_text(os.path.join(d, "attack.sh"), r["attack"], 0o755)
        files = {"attack.sh": hashlib.sha256(r["attack"].encode()).hexdigest()}
        if r["prereq"]:
            write_text(os.path.join(d, "prereq.sh"), r["prereq"], 0o755)
            files["prereq.sh"] = hashlib.sha256(r["prereq"].encode()).hexdigest()
        # plan.env is sourced by the guest runner: values are fixed tokens.
        write_text(os.path.join(d, "plan.env"), "".join([
            f"ART_GUID={r['guid']}\n",
            f"ART_TECHNIQUE={r['technique']}\n",
            f"ART_ROLE={r['role']}\n",
            f"ART_ROOT={'1' if r['root'] else '0'}\n",
            f"ART_SOURCES={','.join(r['sensor_sources'])}\n",
            f"ART_SERVE={r['serve']}\n",
            f"ART_TEST_ADDR={TEST_ADDR}\n",
            # Seconds the atomic may run. The port scan ("load")
            # reaches about 90 ports/s in the guest: 65,535 ports need ~12 min.
            f"ART_BUDGET={900 if r['role'] == 'load' else 20}\n",
        ]))
        index.append({k: r[k] for k in ("guid", "technique", "test", "name", "role", "root", "shell",
                                         "sensor_sources", "serve", "expect_phase4")}
                     | {"sha256": files})
    write_text(os.path.join(out, "index.json"), json.dumps({
        "repository": cur["source"]["repository"],
        "commit": cur["source"]["commit"],
        "license": cur["source"].get("license", "MIT"),
        "atomics": index,
    }, indent=2) + "\n")
    return index


def main(argv):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("verify", "render"):
        s = sub.add_parser(name)
        s.add_argument("--curated", required=True)
        s.add_argument("--cache", required=True)
        if name == "render":
            s.add_argument("--out", required=True)
            s.add_argument("--guid", action="append", default=[])
            s.add_argument("--role", action="append", default=[], choices=ROLES)
            s.add_argument("--guest-atomics", default=DEFAULT_GUEST_ATOMICS)
    a = p.parse_args(argv)
    try:
        cur = load_curated(a.curated)
        if a.cmd == "verify":
            verify(cur, a.cache)
            log("OK", f"{len(cur['source']['sha256'])} pinned files match their SHA-256")
        else:
            index = render(cur, a.cache, a.out, a.guid, a.role, a.guest_atomics)
            for r in index:
                print(f"{r['guid']}  {r['technique']:<10} {r['role']:<10} root={int(r['root'])}  {r['name']}")
            log("OK", f"rendered {len(index)} atomic(s) into {a.out}")
    except Refused as exc:
        log("ERROR", str(exc))
        return EXIT_FAILURE
    except (OSError, tomllib.TOMLDecodeError, yaml.YAMLError, KeyError) as exc:
        log("ERROR", f"{type(exc).__name__}: {exc}")
        return EXIT_FAILURE
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
