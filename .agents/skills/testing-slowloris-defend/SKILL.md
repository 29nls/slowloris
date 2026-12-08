---
name: testing-slowloris-defend
description: Test the slowloris CLI end-to-end, especially the defensive slowloris-defend tool (detect/trend/sprt/advanced/harden). Use when verifying changes to defense.py or slowloris.py.
---

# Testing slowloris / slowloris-defend

Python CLI project (single `slowloris.py` + `defense.py`). Two console scripts:
`slowloris` (attack/benchmark) and `slowloris-defend` (defensive detect/harden).

## Setup
```bash
python -m pip install --upgrade pip setuptools wheel   # local pip may be too old for PEP 660 editable installs
pip install -e ".[proxy,dev]"
pre-commit install
```
Checks (mirror CI): `ruff check .` · `ruff format --check .` · `mypy slowloris.py defense.py` · `pytest -q`.

## Testing approach
This is a CLI, so testing is **shell-only — do NOT record** (nothing visual). Build small
JSON/text fixtures in a scratch dir and run the console scripts, asserting on stdout + exit code.

### slowloris-defend detect
- Input: JSON array of connection objects
  `{client_ip, age_seconds, bytes_received, request_complete, idle_seconds}`.
- Key behavior to prove: **exits 1 when an attack is detected, 0 otherwise** (CI-gatable).
  A slowloris footprint = many old, incomplete, slow (low bytes/sec), idle connections from one IP.
- Prove thresholds are wired by flipping a flag (e.g. `--max-conns`) and showing the same
  input changes verdict. A test that doesn't change result when a flag changes is weak.

### snapshot-sequence detectors: `detect-trend`, `detect-sprt`, `detect-advanced`
- Input: JSON **array of snapshots**; each snapshot is the same connection array
  `detect` takes. Optional per-connection `timestamp` enables real time buckets;
  without it, bucket keys fall back to the snapshot index.
- Prove catch + quiet cases for each method, not just one attack fixture.
- `detect-advanced` has three independent layers:
  - MAD: needs >=3 history samples and >=2 breached features (e.g. zero mad
    floor + stable baseline makes a 12-connection, slow/idle shift obvious).
  - entropy: needs >= `--min-new-sources` (default 5) *newly seen* IPs spread
    over >= `--min-distinct-prefixes` (default 4) distinct `/24`s; 4 new IPs
    stay silent at the default. Reuse the same prefix to prove a
    single-prefix burst is not a finding; 5 IPs over 2 prefixes must also
    stay silent.
  - HMM: needs a sustained shift (>=3 consecutive elevated observations);
    one spike followed by quiet produces no HMM finding. Duration contribution
    is capped at 3 samples so a long weak regime cannot become `critical`.
- Check all twelve knobs in one CLI test: `--z-threshold`, `--mad-floor`,
  `--bucket-seconds`, `--min-new-sources`, `--min-distinct-prefixes`,
  `--entropy-threshold`, `--stay`, `--persist`, `--max-tracked-ips`,
  `--history-ttl-seconds`, `--alert-p-threshold`, `--calibrated-threshold`.
  Assert JSON + `--report-html` + `--report-prometheus` artifacts. New fields:
  per-finding `p_value`, report `fused_p_value`, `severity`, `tracked_ips`,
  `alert_p_threshold`, `timestamp_guard_triggers`.
- Fisher fuses **one p-value per layer** (min per `method`), not one per
  finding: 60 weak findings at p=0.04 must not become `critical`. `severity`
  cutoffs scale with the active threshold (`threshold/50`, `threshold/5`,
  `threshold`). `--calibrated-threshold <benchmark.json>` injects the
  benchmark's `alert_p_threshold` into the decision and renderers.
- Alert, severity and exit code use `fused_p < alert_p_threshold` (default
  0.05), not finding count. Benchmark FP/day counts at that same threshold on
  held-out negatives; `benchmark_advanced(..., alert_p_threshold=None)` fits on
  half the negatives and measures FP on the other half, with
  `min_negatives=48` (one fixture = one hour) and `>=1` positive required for
  `meets_target`. New benchmark fields `holdout_negatives`,
  `sufficient_negatives`, `fp_upper_bound_per_day` and
  `upper_bound_meets_target`; fixtures carry `probe_failed` evidence;
  empty fixtures, negatives below 10k or 10x the largest positive volume are
  rejected; PR-AUC is tie-grouped and ranking uses no 1e-12 clip.
  Fisher dependence remains unvalidated.
- Reject clock skew: backward timestamps are held at the last trusted time; a
  forward jump beyond `--history-ttl-seconds` re-anchors to the newest timestamp
  and increments `timestamp_guard_triggers`. Clamp the offending sample only: a
  stale sample keeps its older bucket (a burst at t=1004 with one stale t=5
  stays `bucket:1004`).
- Update `last_seen` only **after** entropy scoring; otherwise the same snapshot's
  IPs count as seen and no entropy finding ever fires.
- Prometheus renderer must emit paired `# HELP`/`# TYPE` lines for every metric
  (`snapshots`, `attack_detected`, `findings`, `score`, `fused_p`, `severity`,
  `alert_p_threshold` gauge, `timestamp_guard` counter).
- `benchmark_advanced()` is a Python API: step-function PR-AUC and FP/day from
  labelled snapshots, `meets_target` at PR-AUC ≥ 0.95, FP/day ≤ 1.0,
  ≥1 positive and ≥48 negatives with FP measured on held-out negatives. No new
  Prometheus metrics; keep a synthetic test for it and do not claim real
  flash-crowd validation from fixtures.
- Last verified run: `182 passed in 4.13s`; `ruff check .` clean;
  `ruff format --check .` → `12 files already formatted`;
  `mypy defense.py slowloris.py` clean; `detect-advanced` smoke exit 1 with
  `attack_detected: true`.

### slowloris-defend harden <nginx|apache|haproxy>
- Emits config text to stdout (or `--output`). Assert param values appear literally, e.g.
  `--header-timeout 8` → `client_header_timeout 8s;`, `--max-conns 15` (haproxy) → `sc0_conn_cur gt 15`.

## Gotchas / future-proofing
- The old system pip may reject editable installs ("missing build_editable hook"); upgrading
  pip/setuptools/wheel first fixes it. If that ever stops working, run tests against the module
  directly (`python -m pytest`) or `python defense.py ...` without installing.
- `detect` exiting non-zero on attack is intended, not a failure — don't treat exit 1 as broken.
- Verdict scoring lives in `_assess_ip` in `defense.py`; if thresholds change, update fixtures
  (e.g. connection count vs `max_connections_per_ip`) so they still cross the intended boundary.

## Devin Secrets Needed
- None. Testing is fully local; no external services or credentials.
