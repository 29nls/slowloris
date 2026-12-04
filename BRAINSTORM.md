# Modernization Decision Record — `slowloris-defend`

Fokus: `defense.py`. Mesin benchmark `slowloris.py` tidak diubah.

## Starting state

- Public surface preserved: CLI `detect`, `detect-flood`, `harden`, `harden-net`,
  `audit`, `detect-trend` (baru); exit code non-zero saat temuan; JSON keys
  `assessments`, `score`, `Verdict`, `attack_detected`; config dataclasses
  `DetectorConfig`, `FloodDetectorConfig`, `TrendConfig`,
  `NetworkMitigationParams`; 143 tes baseline.
- Green baseline: `143 passed`; `ruff check .` clean; `ruff format --check .`
  clean; `mypy slowloris.py defense.py` clean.
- Repo-local instruction: `.agents/skills/testing-slowloris-defend/SKILL.md`
  (CLI-only, shell-only tests, exit 1 on attack is intended).

## Ideas assessed

| Idea | Impact | Effort | Decision | Reason if not chosen |
| --- | --- | --- | --- | --- |
| Rolling baseline + one-sided CUSUM over snapshots | High | Low | Adopt | — |
| Cross-source slow-HTTP aggregation by subnet (v4 `/24`, v6 `/64`) | High | Low | Adopt | — |
| Cross-source flood aggregation | High | Low | Adopt | — |
| Continuous `risk` + `confidence` beside discrete verdict | Medium | Low | Adopt | — |
| Comment-aware config audit | Medium | Low | Adopt | — |
| nftables generator | Medium | Low | Adopt | — |
| HTTP/2 CONTINUATION / Rapid Reset detection | Medium | High | Defer | Needs frame-level telemetry absent from `ConnectionSample` |
| Unsupervised ML (Isolation Forest / autoencoder) | Medium | High | Reject | Needs labeled training data + new dependency; CUSUM gives the same drift signal with stdlib |
| eBPF / kernel-level collector | High | High | Reject | Out of scope: this CLI consumes snapshots, it does not collect them |

## Principles applied

- Additive changes only. Legacy names, scores, and exit semantics preserved.
- Thresholds validated at config construction.
- Every knob wired through config validation, algorithm, JSON/HTML/Prometheus
  output, CLI option, README/CHANGELOG, and focused test.
- Prometheus `HELP`/`TYPE` lines stay paired for every added metric.

## Deliberate non-changes

- `slowloris.py` benchmark engine: already asyncio, TLS 1.3, SOCKS5, adaptive
  threshold search; no modernization needed for this pass.
- No new runtime dependency; EWMA/CUSUM and aggregation are stdlib-only.
- No ML, no collector layer, no frame-level HTTP/2 model.

## Known tradeoffs

- `/24` can contain legitimate NAT users; tune with `--distributed-min-ips`,
  `--subnet-v4-prefix`, `--subnet-v6-prefix`.
- CUSUM and SPRT need several snapshots; single-snapshot input still uses `detect`.
- SPRT's `--lift` fixes the effect size; smaller drifts need a lower lift and
  therefore more snapshots to cross the same error-budgeted bound.
- `nftables` output is a ready-to-apply example, not a stateful rule manager.

## Second brainstorm — strongest detector

Pertanyaan: method paling ampuh untuk sinyal yang tersedia (`ConnectionSample`
+ urutan snapshot), tanpa telemetry baru dan tanpa dependency baru.

| Idea | Impact | Effort | Decision | Reason if not chosen |
| --- | --- | --- | --- | --- |
| Wald SPRT with explicit error budgets (`alpha`/`beta`) over per-IP counts | High | Low | Adopt | Statistically optimal sequential test: minimum expected samples at fixed false-alarm/miss rates; CUSUM's threshold was hand-picked |
| Second SPRT channel on distinct slow-source count across all subnets | High | Low | Adopt | Catches distributed botnets spread over many `/24`s; subnet grouping and per-IP CUSUM stay quiet |
| Robust multivariate z-scores (age, bytes/s, idle, count) with MAD scaling | Medium | Medium | Adopt (`detect-advanced`) | Resists outliers; combined with entropy and HMM it covers shifts SPRT's count-only channel misses |
| Synchronised-onset clustering by source IP entropy | Medium | Medium | Adopt (`detect-advanced`) | `timestamp` stays optional: legacy snapshots fall back to the snapshot index, so the input contract does not break |
| Hidden Markov / change-point models | Medium | Low | Adopt (`detect-advanced`) | Implemented as a small self-contained two-state Viterbi filter; no dependency or training data, distinguishes sustained regime change from a single spike |

`detect-sprt` and `detect-advanced` are additive: `detect`, `detect-trend`,
their JSON shapes, exit semantics, and all earlier tests stay unchanged.

## Verification

Commands and results: `169 passed in 3.42s`; `ruff check .` → `All checks
passed!`; `ruff format --check .` → `12 files already formatted`;
`mypy defense.py` → `Success: no issues found in 1 source file`.
Real CLI smokes: `detect-trend --input scratch/trend-input.json` exited 1 with
`"attack_detected": true`, `"cusum": 16.5`; `detect-sprt --input
scratch/sprt-input.json` exited 1 with `"attack_detected": true`,
`"upper_threshold": 4.553876891600541`, `"llr": 15.97`, and paired
`slowloris_defense_sprt_*` HELP/TYPE metrics; `detect-advanced --input
scratch/advanced-input.json` exited 1 with findings `entropy/bucket:4`,
`hmm/snapshots:4-4`, `mad/11.1.1.1`, observations
`[0.0, 0.0, 0.0, 0.0, 64.08]`, and paired `slowloris_defense_advanced_*`
HELP/TYPE metrics; `harden-net nftables` emitted the `inet slowloris_filter`
table. `tests/test_modern_detection.py` covers catch cases, quiet cases,
cross-subnet botnets missed by the older detectors, timestamp buckets, legacy
JSON shape, renderers, and CLI wiring. Full command set:

```bash
.venv/bin/python -m pytest -q
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/mypy slowloris.py defense.py
.venv/bin/slowloris-defend --help
```
