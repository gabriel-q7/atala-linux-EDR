# Atala Linux - development entry points.
#
# Every target is unprivileged: none installs packages, needs root, changes
# system configuration or loads eBPF programs on the host. Only
# `make test-sensor-vm` loads the sensor, as root inside a disposable KVM
# guest without network or disk. Targets are thin wrappers around scripts in
# automation/, which carry the logic and --help text.

SHELL := bash
.SHELLFLAGS := -Eeuo pipefail -c
.DEFAULT_GOAL := help
MAKEFLAGS += --no-builtin-rules --warn-undefined-variables

AUTO := automation

# Optional: PID=<pid> DURATION=<s> SCENARIO=<name> for `make benchmark`.
PID ?=
DURATION ?= 60
SCENARIO ?= idle
# Optional: EVIDENCE=<dir> for `make report`.
EVIDENCE ?=

.PHONY: help
help: ## Show this help
	@printf 'Atala Linux make targets:\n\n'
	@grep -hE '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | \
		awk -F ':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

##@ Environment
.PHONY: env discover check-ebpf check-virt deps
env: ## Validate the development environment (read-only)
	@$(AUTO)/development/validate-env.sh

deps: ## List development tools and versions
	@$(AUTO)/host/check-dependencies.sh

discover: ## Write a host discovery report under results/host/
	@$(AUTO)/host/discover-host.sh

check-ebpf: ## Show kernel/eBPF capability indicators (no BPF loaded)
	@$(AUTO)/host/check-ebpf.sh

check-virt: ## Show virtualization capabilities
	@$(AUTO)/host/check-virtualization.sh

##@ Build and quality
.PHONY: build release fmt fmt-check lint lint-strict check-repo
build: ## Debug build of the workspace
	@$(AUTO)/development/build.sh

release: ## Release build of the workspace
	@$(AUTO)/development/build.sh --release

fmt: ## Apply formatting (shfmt, rustfmt)
	@$(AUTO)/development/format.sh --write

fmt-check: ## Check formatting without changing files
	@$(AUTO)/development/format.sh --check

lint: ## Static analysis (bash -n, ShellCheck, Clippy); missing tools are SKIPPED
	@$(AUTO)/development/lint.sh

lint-strict: ## Static analysis where skipped tools count as failures
	@$(AUTO)/development/lint.sh --strict

check-repo: ## Repository structure, naming, links, JSON/TOML and ADR checks
	@$(AUTO)/development/check-repo.sh

##@ Sensor (Phase 2)
.PHONY: sensor sensor-check sensor-probe test-sensor-vm test-sensor-storm test-sensor-e2e test-atomics-render art-rootfs test-atomics
sensor: ## Build the eBPF object and embed it in atala-sensor (nightly + bpf-linker)
	@$(AUTO)/development/build-sensor.sh

sensor-check: ## Type-check the eBPF programs (nightly + rust-src; no bpf-linker)
	@$(AUTO)/development/build-sensor.sh --check

sensor-probe: ## Unprivileged kernel capability probe for the sensor (loads nothing)
	@cargo run --quiet --locked -p atala-sensor -- probe

test-sensor-vm: ## Kernel test of atala-sensor in a disposable KVM guest (no network)
	@cargo build --quiet --locked -p atala-sensor
	@$(AUTO)/testing/test-sensor-vm.sh

test-sensor-storm: ## Event-loss and sensor CPU/RSS test in a KVM guest (needs make sensor)
	@$(AUTO)/testing/test-sensor-vm.sh --mode storm

test-sensor-e2e: ## Sensor -> collector -> detect in a KVM guest (needs make sensor)
	@cargo build --quiet --locked -p atala
	@$(AUTO)/testing/test-sensor-vm.sh --mode e2e

test-atomics-render: ## Fetch, verify and render the curated ART atomics for review (runs nothing)
	@$(AUTO)/testing/run-atomics.sh --render-only

art-rootfs: ## Build the ART guest root filesystem with Docker (initramfs; no container runs atomics)
	@$(AUTO)/testing/build-art-rootfs.sh

test-atomics: ## Run the curated ART atomics, one KVM boot each (needs make sensor and Docker)
	@cargo build --quiet --locked -p atala
	@$(AUTO)/testing/run-atomics.sh

##@ Tests and evidence
.PHONY: test test-unit test-automation test-quick test-security test-quality test-performance test-integration
.PHONY: check-units diagnostics benchmark benchmark-ingest report summary
test: ## Run all suites and write evidence under results/tests/
	@$(AUTO)/testing/run-tests.sh --suite all

test-unit: ## Rust unit tests with evidence
	@$(AUTO)/testing/run-tests.sh --suite unit

test-automation: ## Automation behaviour tests with evidence
	@$(AUTO)/testing/run-tests.sh --suite automation

test-quick: ## All suites without writing evidence
	@$(AUTO)/testing/run-tests.sh --suite all --no-evidence

test-security: ## Static privilege checks, IPC security tests and systemd unit checks, with evidence
	@$(AUTO)/testing/run-tests.sh --suite security

test-quality: ## Rule fixtures and benign-scenario false-positive corpus, with evidence
	@$(AUTO)/testing/run-tests.sh --suite quality

test-performance: ## Short collector ingest benchmark (event accounting), with evidence
	@$(AUTO)/testing/run-tests.sh --suite performance

test-integration: ## Whole pipeline in a KVM guest, with evidence (skips without KVM/eBPF object)
	@$(AUTO)/testing/run-tests.sh --suite integration

check-units: ## Verify the systemd units, score their exposure, run user units hardened
	@$(AUTO)/testing/check-units.sh

diagnostics: ## Collect kernel/eBPF diagnostics under results/diagnostics/
	@$(AUTO)/evidence/collect-diagnostics.sh

benchmark: ## Sample a process: make benchmark PID=<pid> [DURATION=60] [SCENARIO=idle]
	@if [[ -z "$(PID)" ]]; then echo "Usage: make benchmark PID=<pid> [DURATION=60] [SCENARIO=idle]" >&2; exit 2; fi
	@$(AUTO)/benchmarking/measure-process.sh --pid "$(PID)" --duration "$(DURATION)" --scenario "$(SCENARIO)"

benchmark-ingest: ## Collector throughput, loss, CPU and RSS under synthetic load
	@$(AUTO)/benchmarking/measure-ingest.sh

report: ## Render report.md for one evidence dir: make report EVIDENCE=<dir>
	@if [[ -z "$(EVIDENCE)" ]]; then echo "Usage: make report EVIDENCE=<evidence-dir>" >&2; exit 2; fi
	@$(AUTO)/reporting/generate-report.sh "$(EVIDENCE)"

summary: ## Aggregate all evidence into reports/generated/summary.md
	@$(AUTO)/reporting/aggregate-results.sh --output reports/generated/summary.md

##@ AppSec (ADR 0013)
# Optional: APPSEC_FLAGS=--container to use pinned scanner images when a tool
# is not installed (may pull images); FUZZ_TIME=<s> per fuzz target.
APPSEC_FLAGS ?=
FUZZ_TIME ?= 60
SEC := $(AUTO)/security

.PHONY: security security-strict security-secrets security-sast security-sca security-fuzz security-fuzz-smoke security-dynamic
.PHONY: install-hooks uninstall-hooks
install-hooks: ## Install gitleaks pre-commit/pre-push hooks in this clone (secret push protection)
	@$(SEC)/git-hooks.sh install $(APPSEC_FLAGS)

uninstall-hooks: ## Remove the hooks written by install-hooks
	@$(SEC)/git-hooks.sh uninstall

security-secrets: ## Secret scan of the tree and git history (gitleaks)
	@$(SEC)/scan-secrets.sh --history $(APPSEC_FLAGS)

security-sast: ## SAST: semgrep repository rules (gate) and a Clippy security report
	@$(SEC)/sast.sh $(APPSEC_FLAGS)

security-sca: ## SCA: advisories, licences, sources of all lock files (cargo-deny)
	@$(SEC)/sca.sh $(APPSEC_FLAGS)

security-fuzz: ## Fuzz every parser target for FUZZ_TIME seconds (nightly + cargo-fuzz)
	@$(SEC)/fuzz.sh --time "$(FUZZ_TIME)"

security-fuzz-smoke: ## Replay the fuzz corpus and seeds only (quick regression)
	@$(SEC)/fuzz.sh --smoke

security-dynamic: ## Dynamic checks: fuzz corpus replay, hostile IPC tests, systemd unit checks
	@rc=0; \
	$(SEC)/fuzz.sh --smoke || rc=1; \
	$(AUTO)/testing/run-tests.sh --suite security || rc=1; \
	exit $$rc

security: ## All AppSec checks (secrets, SAST, SCA, dynamic); missing tools are SKIPPED
	@rc=0; \
	$(SEC)/scan-secrets.sh --history $(APPSEC_FLAGS) || rc=1; \
	$(SEC)/sast.sh $(APPSEC_FLAGS) || rc=1; \
	$(SEC)/sca.sh $(APPSEC_FLAGS) || rc=1; \
	$(SEC)/fuzz.sh --smoke || rc=1; \
	$(AUTO)/testing/run-tests.sh --suite security || rc=1; \
	exit $$rc

security-strict: ## Like security, but a skipped tool fails (CI)
	@rc=0; \
	$(SEC)/scan-secrets.sh --history --strict $(APPSEC_FLAGS) || rc=1; \
	$(SEC)/sast.sh --strict $(APPSEC_FLAGS) || rc=1; \
	$(SEC)/sca.sh --strict $(APPSEC_FLAGS) || rc=1; \
	$(SEC)/fuzz.sh --smoke --strict || rc=1; \
	$(AUTO)/testing/run-tests.sh --suite security || rc=1; \
	exit $$rc

##@ Release (ADR 0014)
.PHONY: version release-check dist
version: ## Print the version (Cargo.toml [workspace.package])
	@$(AUTO)/release/check-version.sh 2>/dev/null

release-check: ## Check the version in Cargo.toml, PKGBUILD and CHANGELOG agree
	@$(AUTO)/release/check-version.sh >/dev/null

dist: ## Build the release archive and SHA256SUMS under dist/ (nightly + bpf-linker)
	@$(AUTO)/release/build-release.sh

##@ Installation (Phase 7)
.PHONY: install-dry-run package-arch
install-dry-run: ## Show what deployments/install.sh would install (changes nothing)
	@deployments/install.sh install --dry-run --no-enable

package-arch: ## Build the Arch/Manjaro package from this checkout (makepkg; needs nightly + bpf-linker)
	@cd deployments/arch && makepkg -f --nodeps

##@ Aggregates
.PHONY: check check-strict clean
check: fmt-check lint test-quick check-repo ## Everything a PR must pass (tools may be SKIPPED)

check-strict: ## Like check, but missing ShellCheck/shfmt fail (CI)
	@$(AUTO)/development/format.sh --check --strict
	@$(AUTO)/development/lint.sh --strict
	@$(AUTO)/testing/run-tests.sh --suite all --no-evidence
	@$(AUTO)/development/check-repo.sh

clean: ## Remove build output (target/). Evidence in results/ is kept.
	@cargo clean
