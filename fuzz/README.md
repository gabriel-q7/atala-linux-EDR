# fuzz/

Coverage-guided fuzz targets (cargo-fuzz, libFuzzer with AddressSanitizer)
for the parsers that read untrusted input. Decision and results:
[ADR 0013](../docs/adr/0013-appsec-baseline.md).

| Target | Input |
|---|---|
| `frame` | Sensor IPC frames and JSON messages |
| `raw_record` | Kernel ring-buffer records |
| `tracefs_format` | tracefs `format` files, kernel release and lockdown strings |
| `config` | Configuration TOML |
| `rules` | Rule and scenario TOML, glob patterns |
| `mtree` | pacman mtree files |
| `dbus` | D-Bus replies and bus addresses |
| `inventory` | passwd, group, dpkg status, pacman desc, `/proc/net`, `/proc/<pid>/stat` and `status` |

```bash
make security-fuzz FUZZ_TIME=300   # every target, 300 s each
make security-fuzz-smoke           # replay corpus and seeds only
automation/security/fuzz.sh --target frame --time 600
```

Needs nightly Rust (`rust-toolchain.toml` here) and
`cargo install cargo-fuzz --locked`. `seeds/` is versioned; `corpus/`,
`artifacts/` and `target/` are not. A crash input becomes a unit test in the
parser's module before the fix.
