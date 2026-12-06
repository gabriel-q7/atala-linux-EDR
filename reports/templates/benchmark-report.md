# Atala Linux Benchmark Report

<!-- Measured values come only from samples.csv / summary.json. Targets are
     engineering goals from docs/06-performance-requirements.md. -->

| Field | Value |
|---|---|
| Timestamp | {{metadata.timestamp}} |
| Host ID (pseudonymous) | {{metadata.host_id}} |
| Execution environment | {{metadata.execution_environment}} |
| Distribution / kernel | {{metadata.system.distribution}} / {{metadata.system.kernel}} |
| Repository commit | {{metadata.repository.commit}} |
| Scenario | {{summary.scenario}} |
| Process(es) measured | {{summary.process_name}} |
| Duration / interval | {{summary.requested.duration_s}} s / {{summary.requested.interval_s}} s |
| Evidence manifest | verified / not verified |

## Protocol

Describe warm-up, system load, configuration and number of repetitions
(see the idle protocol in docs/06).

## Measurements vs. targets

| Metric | Measured | Target | Within target |
|---|---:|---:|---|
| CPU avg (% of one core) | | < 1 | |
| CPU max (% of one core) | | — | |
| RSS avg (MB) | | — | |
| RSS max (MB) | | 50–100 total | |
| Footprint (MB) | | < 500 | |
| Network activity | | none | |

## Repetitions

| Run | CPU avg | RSS max | Notes |
|---|---:|---:|---|
| | | | |

## Interpretation and limitations

State what the numbers do and do not show (e.g. single host, RSS includes
shared pages, sampler overhead excluded).
