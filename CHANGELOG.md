# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Robust multi-layer detector (`detect-advanced`).** Combines three
  complementary layers over a snapshot sequence: a per-IP MAD/robust z-score
  over incomplete count, age, transfer rate and idle time (needs two breached
  features, resists outliers); a source-entropy channel that buckets newly seen
  IPs by timestamp and scores how widely they spread over subnet prefixes; and
  a two-state HMM over the mean robust z-score that distinguishes a sustained
  regime change from a single spike (duration contribution capped at 3 samples
  so a long weak regime cannot become `critical`). Tuned via `--z-threshold`, `--mad-floor`,
  `--bucket-seconds`, `--min-new-sources`, `--min-distinct-prefixes`,
  `--entropy-threshold`, `--stay`, `--persist`, `--max-tracked-ips`,
  `--history-ttl-seconds`, `--alert-p-threshold` and `--calibrated-threshold`.
  New JSON fields: findings `p_value`, report `fused_p_value`, `severity`,
  `tracked_ips`, `alert_p_threshold`, `timestamp_guard_triggers`; benchmark
  fields `holdout_negatives`, `sufficient_negatives`, `fp_upper_bound_per_day`
  and `upper_bound_meets_target`. `--report-html` and
  `--report-prometheus` emit `slowloris_defense_advanced_*` artifacts including
  `fused_p` and `severity`.
  `benchmark_advanced()` is the go/no-go gate: tie-grouped step-function PR-AUC
  and FP/day from labelled snapshots, with `meets_target` at PR-AUC ≥ 0.95 and
  FP/day ≤ 1. Fixtures carry `probe_failed` evidence; empty fixtures, negatives
  below 10k connections or below 10x the largest positive volume are rejected.
  `min_negatives` defaults to 48, leaving a 24-hour holdout; the Wilson bound
  on FP/day is reported because a zero-FP holdout still has an upper bound.
  FP is counted at the alert threshold (`p < threshold`), not at `score > 0`;
  `target_fp_per_day` and an optional empirical-null threshold calibration keep
  the decision consistent with the alert rule.
- **Unified alert decision and timestamp guard.** `attack_detected`, CLI exit
  code and Prometheus `attack_detected` now use
  `fused_p_value < --alert-p-threshold` (default `0.05`), not layer finding
  count. A backward timestamp is held at the last trusted time; a forward jump
  beyond `--history-ttl-seconds` re-anchors to the newest timestamp so TTL
  expiry keeps working. Per-sample outliers are clamped around the anchor. Both
  snapshot-level guards increment `timestamp_guard_triggers`.
  New JSON fields `alert_p_threshold` / `timestamp_guard_triggers` and metrics
  `slowloris_defense_advanced_alert_p_threshold` /
  `slowloris_defense_advanced_timestamp_guard` make the rule observable.
- **Strongest sequential detector (`detect-sprt`).** Wald's sequential
  probability ratio test accumulates a Poisson log-likelihood ratio for each
  client IP and for the global count of distinct slow IPs. Error budgets
  `--alpha`/`--beta` derive the decision bound, `--lift` sets the attack rate
  ratio, and `--smoothing`/`--min-baseline` tune the baseline. The source-count
  channel detects botnets spread across many subnets — a case the `/24` / `/64`
  grouping and per-IP CUSUM both miss. JSON findings carry `scope`, `subject`,
  `baseline`, `latest`, `llr`, `verdict`; `--report-html` and
  `--report-prometheus` emit `slowloris_defense_sprt_*` metrics; exit code 1 on
  detection.
- **Statistical trend detection (`detect-trend`).** Compares a sequence of
  connection snapshots instead of judging one instant: an EWMA baseline plus a
  one-sided CUSUM flags clients whose incomplete-request count drifts above
  *their own* normal load. Configurable via `--alpha`, `--slack`, and
  `--threshold`; CI-gatable exit code, JSON report to stdout or `--report`.
  `--report-html` and `--report-prometheus` write a self-contained trend report
  and `slowloris_defense_trend_*` metrics.
- **Distributed slow-HTTP detection.** The snapshot detector now groups slow
  clients by IP subnet (IPv4 `/24`, IPv6 `/64`) and escalates a group to
  `malicious` when `distributed_min_ips` distinct IPs share the footprint —
  catches low-and-slow botnets that evade per-IP caps. New `risk` (0-100)
  and `confidence` fields give a continuous signal next to the legacy score.
- **Distributed flood detection.** `detect-flood` aggregates flows from many
  sources so sub-threshold SYN/UDP/ICMP streams are flagged as
  `distributed_flood` when their combined rate and source count cross the
  configured thresholds.
- **nftables hardening target.** `harden-net nftables` emits an `inet`
  table with connection tracking, amplifier source-port drops and SYN/UDP/ICMP
  rate limits — the modern replacement for the iptables ruleset.
- **Comment-aware config audit.** `audit` ignores `#` comments (while keeping
  `#` inside quoted values), so a directive that was merely documented out can
  no longer satisfy a hardening check.

### Changed
- Detection JSON reports include `subnet_findings`; Prometheus output gained
  `slowloris_defense_ip_risk` and `slowloris_defense_distributed_subnets`, and
  the HTML report shows risk plus distributed footprints.
- `detect` accepts `--distributed-min-ips`, `--subnet-v4-prefix`, and
  `--subnet-v6-prefix` for tuning distributed footprints.

### Fixed
- Fisher fusion now uses one p-value per layer instead of one per finding, so
  many subjects at p=0.04 no longer manufacture a `critical` verdict.
- `benchmark_advanced` rejects fewer than 24 negatives or no positives, and
  measures FP on held-out negatives; `meets_target` can no longer pass on an
  empty or in-sample null.
- A stale timestamp clamps only its own sample; the remaining snapshot keeps
  real time buckets instead of falling back to the snapshot index.
- Entropy requires `--min-distinct-prefixes` (default 4), so a two-prefix
  office/VPN burst is not reported as a botnet.
- `--calibrated-threshold` injects the benchmark's `alert_p_threshold` into
  `detect-advanced`; `severity` now scales with the active threshold instead of
  a fixed 0.05 grid.

### Added (earlier in this cycle)
- **Defensive tooling (`slowloris-defend`).** A server-side counterpart in
  `defense.py` with two subcommands: `detect` scores a JSON snapshot of
  in-progress connections for slowloris signatures (per-IP concurrency,
  stalled/idle incomplete requests, slow transfer rates) and exits non-zero
  when an attack is detected; `harden` generates request-timeout, per-IP
  connection-cap and rate-limit configuration for nginx, Apache, and HAProxy.
  CI now also type-checks `defense.py`.
- **Volumetric & amplification detection (`detect-flood`).** Analyses a JSON
  network-flow snapshot for SYN floods (high-rate SYNs with no completed
  handshake), UDP/ICMP floods, and reflection/amplification from abused UDP
  source ports (NTP, DNS, memcached, SSDP, SNMP, CLDAP, chargen). Classifies
  each offending flow with a severity and exits non-zero on detection.
- **Network-layer hardening (`harden-net`).** Generates `linux-sysctl` kernel
  tuning (SYN cookies, backlog, rp_filter, ICMP) and `iptables` SYN/UDP/ICMP
  rate-limiting plus amplifier-port blocking.
- **Defensive observability outputs.** `detect` and `detect-flood` gained
  `--report-html` (self-contained HTML report with a risk summary + per-IP /
  per-flow table) and `--report-prometheus` (metrics such as
  `slowloris_defense_attack_detected`, `slowloris_defense_ip_score`,
  `slowloris_defense_flood_by_type`, `slowloris_defense_flood_max_bps`). Public
  `render_detection_html/prometheus` and `render_flood_html/prometheus` helpers.
- **Config audit (`audit`).** Checks an existing nginx/Apache/HAProxy config
  file for the hardening directives that matter against slow-HTTP attacks
  (read timeouts, per-IP connection caps, request-rate limits, keep-alive
  bounds), reporting each gap with severity and remediation. Exits non-zero
  when a gap is at least `--fail-severity` (default `high`); `harden <server>`
  output is guaranteed to pass its own audit.
- **Audit value validation.** `audit` now also validates directive values, not
  just presence: findings gain a `status` (`ok`/`missing`/`weak`) and `observed`
  value. Oversized timeouts (with unit parsing — `10s`, `500ms`, `2m`; bare
  HAProxy numbers read as milliseconds) and overly high per-IP connection caps
  are reported as `weak` gaps that count toward the `--fail-severity` gate.

## [0.6.0]

### Added
- **Observability outputs for benchmark/adaptive modes.** `--report-html` writes a self-contained HTML report (summary + per-level table + inline SVG success-rate chart, no external assets). `--report-prometheus` writes Prometheus text-exposition metrics (`slowloris_probe_success_rate`, `slowloris_avg_latency_ms`, and `slowloris_critical_sockets` for adaptive runs) suitable for a node_exporter textfile collector.
- Each measured level/trial now records a `timestamp`, giving a degradation timeline.
- Public `render_html()` / `render_prometheus()` helpers.

## [0.5.0]

### Added
- **Adaptive benchmark mode (`--adaptive`)**: closed-loop search for a target's critical concurrency threshold. Grows concurrency exponentially until legitimate probes start failing, then binary-searches the bracket to converge (within `--tolerance` sockets) on the highest number of held connections the server still tolerates — far fewer trials than a dense static ramp.
- Options `--start`, `--max-sockets`, `--tolerance`, and `--min-capacity` (exit non-zero when the measured threshold is below a required capacity, for CI gating).
- Report includes `critical_sockets`, `first_degraded_at`, `converged`, and per-trial metrics.
- Public `AdaptiveBenchmark` class; shared `_measure_level` helper reused by both benchmark modes.

## [0.4.0]

### Added
- **Resilience benchmark mode (`--benchmark`)**: ramps concurrency through `--levels`, holds partial connections at each level while sending legitimate probe requests, and measures probe success rate + latency. Reports the level where the success rate drops below `--fail-under` (`degraded_at`).
- `--report` writes a structured JSON report (per-level metrics + target + threshold); prints to stdout otherwise.
- Benchmark exits non-zero when degradation is detected, so it can gate CI/authorized resilience tests.
- Public `probe()` helper and `Benchmark` runner; `Slowloris.start_workers()` / `stop_and_join()` extracted for reuse.

## [0.3.2]

### Fixed
- `-v/--verbose` now actually controls the log level (INFO by default, DEBUG with `-v`); previously INFO/DEBUG logs were silently suppressed.
- Non-blocking DNS resolution via `loop.getaddrinfo`; the synchronous `socket.getaddrinfo` used to block the event loop for every worker.
- `writer.drain()` calls (initial request and keep-alive loop) are wrapped in `asyncio.wait_for`, so a stalled socket can no longer hang a worker indefinitely.

### Added
- `--connect-timeout` option (default 10s) with validation, applied to connect and write operations.
- pytest test suite and GitHub Actions CI (Ruff, mypy, pytest on Python 3.10–3.13).
- pre-commit configuration (Ruff lint + format) and a `dev` extra.

### Changed
- Fail fast with a clear error when `--useproxy` is used without `python-socks` installed.
- Keep-alive header value uses `random` instead of `secrets` (no need for a cryptographic RNG).
- Packaging migrated from `setup.py` to PEP 621 `pyproject.toml`; minimum Python raised to 3.10; type hints modernized to PEP 585/604.
- Dependencies and browser user-agent strings updated to current releases.
