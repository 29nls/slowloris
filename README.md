# slowloris.py - Low Bandwidth HTTP Denial of Service Tool

[![CI](https://github.com/29nls/slowloris/actions/workflows/ci.yml/badge.svg)](https://github.com/29nls/slowloris/actions/workflows/ci.yml)

## What is Slowloris?

Slowloris is an HTTP Denial of Service attack tool that affects threaded servers. It works by:

1. Opening multiple concurrent HTTP connections to the target server
2. Sending HTTP request headers slowly and periodically to keep connections alive
3. Maintaining connections without completing the request to exhaust the server's thread pool
4. Preventing the server from accepting new legitimate connections

This technique is particularly effective against servers with limited thread pools or connection limits.

## Security Disclaimer

**For authorized penetration testing and educational purposes only.**

Always ensure you have explicit written permission before testing any system you do not own. Unauthorized DoS attacks are illegal and unethical.

## Citation

If you found this work useful, please cite it as:

```bibtex
@software{maceng_slowloris,
  title = "Slowloris",
  author = "MACENG",
  year = "2025",
  url = "https://github.com/29nls/slowloris"
}
```

Original Slowloris concept by Gokberk Yaltirakli (gkbrk)

## Installation

Install slowloris using pip:

```bash
pip install slowloris
```

Or install from source:

```bash
git clone https://github.com/29nls/slowloris.git
cd slowloris
pip install -e .
```

### SOCKS5 Proxy Support

For SOCKS5 proxy support, install with the proxy extra:

```bash
pip install slowloris[proxy]
# or: pip install python-socks
```

## Configuration Options

All options can be passed as command-line arguments:

```bash
slowloris [OPTIONS] HOST
```

### Example Usage

```bash
# Basic usage
slowloris example.com

# Specify port (default: 80)
slowloris example.com -p 8080

# More concurrent connections
slowloris example.com -s 300

# Use HTTPS (port 443)
slowloris example.com --https -p 443

# Verbose logging
slowloris example.com -v

# Randomize user-agents per connection
slowloris example.com -ua

# Use SOCKS5 proxy
slowloris example.com -x --proxy-host 127.0.0.1 --proxy-port 9050

# Adjust keep-alive timing
slowloris example.com --sleeptime 20 --jitter 5
```

### Available Options

| Option | Short | Type | Default | Description |
|--------|-------|------|---------|-------------|
| `HOST` | - | string | required | Target hostname or IP address |
| `--port` | `-p` | integer | 80 | Target port (1-65535) |
| `--sockets` | `-s` | integer | 150 | Number of concurrent connections |
| `--verbose` | `-v` | flag | false | Enable verbose logging output |
| `--randuseragents` | `-ua` | flag | false | Randomize user-agent per connection |
| `--useproxy` | `-x` | flag | false | Use SOCKS5 proxy for connections |
| `--proxy-host` | - | string | 127.0.0.1 | SOCKS5 proxy host |
| `--proxy-port` | - | integer | 8080 | SOCKS5 proxy port |
| `--https` | - | flag | false | Use HTTPS instead of HTTP |
| `--sleeptime` | - | float | 15.0 | Seconds between keep-alive headers |
| `--jitter` | - | float | 3.0 | Random jitter for sleep time (±seconds) |
| `--connect-timeout` | - | float | 10.0 | Timeout for connecting and writing (seconds) |
| `--benchmark` | - | flag | false | Resilience benchmark mode (ramp + report) |
| `--levels` | - | string | 10,50,100,200 | Comma-separated concurrency levels for `--benchmark` |
| `--step-duration` | - | float | 5.0 | Seconds to probe at each benchmark level |
| `--fail-under` | - | float | 0.9 | Probe success-rate threshold for degradation |
| `--adaptive` | - | flag | false | Adaptive mode: closed-loop search for the critical threshold |
| `--start` | - | integer | 10 | Starting concurrency for `--adaptive` search |
| `--max-sockets` | - | integer | 1000 | Upper bound on concurrency for `--adaptive` search |
| `--tolerance` | - | integer | 5 | Stop `--adaptive` when the bracket is within this many sockets |
| `--min-capacity` | - | integer | none | Fail (exit 1) if `--adaptive` threshold is below this value |
| `--report` | - | path | stdout | Write benchmark report as JSON to this path |
| `--report-html` | - | path | none | Write a self-contained HTML report (table + chart) |
| `--report-prometheus` | - | path | none | Write Prometheus text-exposition metrics |
| `--version` | - | - | - | Show version information |

## Resilience benchmark mode

Instead of just flooding a target, `--benchmark` turns slowloris into a
measurement tool for systems **you own or are authorized to test**. It ramps
concurrency through `--levels`, holds partial connections at each level while
sending legitimate probe requests, and records the point where the server
starts refusing legitimate traffic.

```bash
slowloris 127.0.0.1 -p 8080 --benchmark \
    --levels 10,50,100,200 --step-duration 5 \
    --fail-under 0.9 --report report.json
```

The JSON report contains per-level probe success rate and latency plus
`degraded_at` (the first level below `--fail-under`, or `null`). The process
exits non-zero when degradation is detected, so it can gate a CI job.

### Adaptive mode

`--adaptive` is a closed-loop variant: instead of a fixed list of levels, it
reacts to the server's responsiveness. It grows concurrency exponentially until
legitimate probes start failing, then binary-searches the bracket to converge
(within `--tolerance` sockets) on the highest number of held connections the
server still tolerates — using far fewer trials than a dense ramp.

```bash
slowloris 127.0.0.1 -p 8080 --adaptive \
    --start 10 --max-sockets 1000 --tolerance 5 \
    --min-capacity 200 --report report.json
```

The report includes `critical_sockets` (the measured threshold),
`first_degraded_at`, `converged`, and per-trial metrics. With `--min-capacity`
the process exits non-zero when the measured threshold is below the required
value, so a CI job can assert "must sustain at least N concurrent connections".

### Observability outputs

Both benchmark modes can emit richer artifacts alongside (or instead of) the
JSON report:

- `--report-html report.html` — a self-contained HTML report (summary,
  per-level table, and an inline SVG success-rate chart; no external assets).
- `--report-prometheus metrics.prom` — Prometheus text-exposition metrics
  (`slowloris_probe_success_rate`, `slowloris_avg_latency_ms`, and
  `slowloris_critical_sockets` for adaptive runs), e.g. for a node_exporter
  textfile collector.

Each measured level also records a `timestamp`, giving a degradation timeline.

## Defensive tooling (`slowloris-defend`)

The package also ships a **defensive** counterpart. Where the benchmark modes
*measure* how a server you own tolerates slow-HTTP load, `slowloris-defend`
helps you *detect* and *mitigate* slow-HTTP / slowloris attacks server-side.

### Detect

Feed it a JSON snapshot of your server's in-progress connections. It groups
connections per client IP, scores slowloris signatures (many concurrent
connections, stalled/idle incomplete requests, abnormally slow transfer
rates), and classifies each IP as `ok`/`suspicious`/`malicious`.

```bash
# snapshot.json is an array of observed connections:
# [{"client_ip": "6.6.6.6", "age_seconds": 30, "bytes_received": 40,
#   "request_complete": false, "idle_seconds": 10}, ...]

slowloris-defend detect --input snapshot.json --report detection.json
```

It exits non-zero when an attack is detected, so it can gate a monitoring job.
Thresholds are tunable (`--min-age`, `--slow-bps`, `--max-conns`, `--max-idle`,
`--distributed-min-ips`, `--subnet-v4-prefix`, `--subnet-v6-prefix`). The
snapshot is produced by *your* server/LB (access logs, `ss`/`netstat`, or
application middleware); the detector never opens connections itself.

Slow clients are also grouped into IPv4 `/24` / IPv6 `/64` subnets: six
different addresses in one subnet each holding a few incomplete requests are
flagged as a distributed slowloris even when no single IP crosses its cap.
Each assessment carries a continuous `risk` (0-100) and `confidence` alongside
the legacy `score`.

### Detect sustained growth across snapshots

A single snapshot cannot tell a flash crowd from a ramp-up. Feed a JSON **array
of snapshots** (same shape as `detect --input`, one array element per interval)
to compare each IP against its own moving baseline:

```bash
slowloris-defend detect-trend --input snapshots.json --report trend.json \
    --alpha 0.3 --slack 0.5 --threshold 6 \
    --report-html trend.html --report-prometheus trend.prom
```

Internally an EWMA tracks the normal incomplete-request count and a one-sided
CUSUM accumulates drift above it; noise under `--slack` is ignored, sustained
growth crosses `--threshold` and exits non-zero. Stable legitimate load stays
silent.

### Detect with the strongest sequential test (SPRT)

CUSUM needs a hand-picked threshold. `detect-sprt` replaces that with Wald's
sequential probability ratio test: you set the false-alarm budget `--alpha`, the
miss budget `--beta`, and the effect size `--lift` (attack rate / normal rate).
The detector accumulates a log-likelihood ratio per client IP **and** for the
global count of distinct slow IPs, then crosses an error-rate-derived bound.
The second channel catches botnets whose sources are spread across many
subnets, where subnet aggregation and per-IP drift both stay quiet.

```bash
slowloris-defend detect-sprt --input snapshots.json --report sprt.json \
    --alpha 0.01 --beta 0.05 --lift 3 --smoothing 0.3 --min-baseline 1 \
    --report-html sprt.html --report-prometheus sprt.prom
```

Findings carry `scope` (`ip` or `sources`), `subject`, `baseline`, `latest`,
`llr`, and `verdict`; the JSON also includes `upper_threshold`. Exit code is 1
when evidence crosses the bound, so it gates monitoring like the other
commands. Quiet traffic produces no findings.

### Robust multi-layer detection (`detect-advanced`)

SPRT assumes a stable Poisson baseline. `detect-advanced` combines three
complementary layers over a snapshot sequence, without requiring a parametric
arrival distribution:

- **MAD / robust z-score** — per client IP, compares the latest incomplete-count,
  age, transfer rate and idle time against that IP's own history. Median and
  median absolute deviation resist outliers; `--z-threshold` (default `3`) and
  `--mad-floor` (default `1`) control sensitivity. A finding needs at least two
  breached features, so one noisy metric stays quiet.
- **Source entropy** — within each timestamp bucket (`--bucket-seconds`, legacy
  snapshots without timestamps use the snapshot index) and for each subnet
  prefix, scores how evenly *newly seen* clients are spread across prefixes.
  `--min-new-sources` (default `5`), `--min-distinct-prefixes` (default `4`)
  and `--entropy-threshold` (default `0.8`) catch a cross-subnet burst even
  when every individual IP looks harmless; a burst spread over fewer than four
  prefixes stays silent.
- **HMM regime change** — a two-state Hidden Markov Model over the per-snapshot
  mean robust z-score. `--stay` (default `0.9`) and `--persist` (default `0.9`)
  set the state-transition probabilities. A single spike is absorbed; a
  sustained shift into the attack state produces a finding with `start`, `end`,
  `peak_z` and `mean_z`.
- **Bounded state and calibrated fusion** — each layer emits a `p_value`
  (`exp(-3 * ratio)` against its threshold). Fisher's method combines them into
  one `fused_p_value` and a single `severity` (`ok`/`medium`/`high`/`critical`).
  Fisher uses **one p-value per layer** (the strongest finding in each of MAD,
  entropy, HMM), so more subjects do not manufacture degrees of freedom.
  Severity cutoffs scale with the active threshold (`threshold/50`,
  `threshold/5`, `threshold`). Per-IP history is capped at
  `--max-tracked-ips` (default `10000`) and entries expire after
  `--history-ttl-seconds` (default `1800`) of pseudo-time, so a long-running
  collector does not grow without limit. A backward jump is held at the last
  trusted time; a forward jump beyond the TTL re-anchors to the newest timestamp
  instead of freezing time, so TTL expiry keeps working. Both increment
  `timestamp_guard_triggers`. Per-sample outliers are clamped around the anchor
  (a stale sample keeps its older bucket), so the rest of that snapshot keeps
  its real time buckets. The alert and exit code use `fused_p_value < --alert-p-threshold` (default `0.05`), not finding
  count. `--calibrated-threshold <benchmark.json>` injects the calibrated
  `alert_p_threshold` from a `benchmark_advanced` report into the decision and
  renderer instead of relying on the config default.

```bash
slowloris-defend detect-advanced --input snapshots.json --report advanced.json \
    --z-threshold 3 --mad-floor 1 --bucket-seconds 1 \
    --min-new-sources 4 --min-distinct-prefixes 4 --entropy-threshold 0.8 \
    --stay 0.9 --persist 0.95 \
    --max-tracked-ips 10000 --history-ttl-seconds 1800 --alert-p-threshold 0.05 \
    --calibrated-threshold benchmark.json \
    --report-html advanced.html --report-prometheus advanced.prom
```

Findings carry `method` (`mad`, `entropy`, `hmm`), `subject`, `snapshot`,
`verdict`, `p_value` and layer-specific `detail`. The JSON also carries
`fused_p_value`, `severity`, `hmm_observations`, `tracked_ips`,
`alert_p_threshold` and `timestamp_guard_triggers`; exit code is 1 only when
`fused_p_value < alert_p_threshold`. Stable load, single-prefix bursts and
transient spikes produce no findings. The Prometheus text output adds
`slowloris_defense_advanced_fused_p`,
`slowloris_defense_advanced_severity{severity="..."}`,
`slowloris_defense_advanced_alert_p_threshold` and
`slowloris_defense_advanced_timestamp_guard` (counter), and the HTML report
shows the fused p, threshold, severity and tracked-IP count.

`benchmark_advanced(labelled_snapshots, alert_p_threshold=None, min_negatives=48,
min_negative_connections=10000, flash_crowd_multiplier=10)` is the go/no-go gate.
Each fixture is `(snapshots, is_attack, probe_failed)`; empty fixtures, missing
or contradictory probe evidence, negatives below `min_negative_connections`,
and negatives below `flash_crowd_multiplier` times the largest positive volume
are rejected. It computes a tie-grouped step-function PR-AUC from fused scores
(`-log10(fused_p)`, no 1e-12 clip before ranking), so fixture order cannot flip
the score for equal p-values. Positive label means attack active **and** a
legitimate probe fails or exceeds 5s for at least 10s; negative label means a
flash crowd at roughly 10x normal volume with no attack and a healthy probe.
The detector is a passive observer of connection metadata — it never sees
`down` directly; each negative fixture represents one hour at 10k connections.
FP/day is counted at the alert threshold (`p < threshold`) on **held-out**
negatives: with `alert_p_threshold=None`, half the negatives calibrate the
threshold and the other half measure FP; an explicit float skips fitting so all
negatives are held out. `min_negatives=48` leaves a 24-hour holdout.
`meets_target` needs at least one positive, `negatives >= min_negatives`,
`pr_auc >= 0.95` and `fp_per_day <= target_fp_per_day`; the JSON also reports
`holdout_negatives` and `sufficient_negatives` so a zero-FP result from an
empty null cannot pass. Because zero FP in 24 hours still has a Wilson upper
bound above 1/day, the report also includes `fp_upper_bound_per_day` and
`upper_bound_meets_target`; the point-estimate gate alone is optimistic.
`--calibrated-threshold` feeds the returned `alert_p_threshold` back into
`detect-advanced`. In-sample calibration is optimistic, and Fisher's
independence assumption is still unvalidated: calibrated thresholds fix the
decision cut, not the layer dependence. `benchmark_advanced` itself is a Python
API, not a CLI command.

### Harden

Generate ready-to-apply hardening configuration (request-read timeouts, per-IP
connection caps, and request-rate limiting) for common servers/proxies:

```bash
slowloris-defend harden nginx   --header-timeout 10 --max-conns 20 --rate-per-minute 120
slowloris-defend harden apache  --output apache-hardening.conf
slowloris-defend harden haproxy
```

### Detect volumetric & amplification attacks

Beyond slow-HTTP, `detect-flood` analyses a JSON snapshot of aggregated network
flows for volumetric signatures — **SYN floods** (high-rate SYNs with no
completed handshake), **UDP/ICMP floods**, and **reflection/amplification**
(large UDP responses from abused source ports: NTP `123`, DNS `53`, memcached
`11211`, SSDP `1900`, SNMP `161`, CLDAP `389`, chargen `19`).

```bash
# flows.json: [{"protocol": "udp", "src_ip": "6.6.6.6", "src_port": 11211,
#               "dst_port": 80, "packets": 5000, "bytes": 50000000,
#               "syn_only": false, "window_seconds": 1.0}, ...]

slowloris-defend detect-flood --input flows.json --report flood.json
```

It classifies each offending flow (`syn_flood`/`udp_flood`/`icmp_flood`/`amplification`/`distributed_flood`)
with a severity and exits non-zero when an attack is found. Thresholds are
tunable (`--syn-pps`, `--udp-pps`, `--icmp-pps`, `--amp-bytes`, `--amp-pps`,
`--distributed-total-pps`, `--distributed-min-sources`). Flows from many
sources that stay individually under a cap are aggregated into a
`distributed_flood` finding when their combined rate crosses
`distributed_total_pps`. Flow data comes from your netflow/sflow/conntrack/
`tcpdump` accounting.

### Harden the network layer

```bash
slowloris-defend harden-net linux-sysctl        # SYN cookies, backlog, rp_filter, ICMP
slowloris-defend harden-net iptables --syn-rate 25 --udp-rate 100 --icmp-rate 10
slowloris-defend harden-net nftables --syn-rate 25 --udp-rate 100 --icmp-rate 10
```

`linux-sysctl` emits `/etc/sysctl.d` kernel tuning (enables `tcp_syncookies`,
raises the SYN backlog, drops spoofed/martian packets); `iptables` emits
rate-limiting rules for SYN/UDP/ICMP plus blocking of amplifier source ports.
`nftables` emits the equivalent modern `inet` table with a named amplifier-port
set and connection tracking — prefer it on current kernels.

### Audit an existing config

`audit` checks a server config file you already run for the hardening
directives that matter against slow-HTTP attacks. Each finding has a `status`:
`missing` (directive absent) or `weak` (present but the value is too permissive
— e.g. `client_header_timeout 600s;` or a per-IP cap of 5000), with severity
and remediation. Directive time values understand units (`10s`, `500ms`, `2m`;
bare HAProxy numbers are treated as milliseconds):

```bash
slowloris-defend audit nginx /etc/nginx/nginx.conf
slowloris-defend audit haproxy haproxy.cfg --fail-severity medium --report audit.json
```

It exits non-zero when any gap (missing **or** weak) is at least
`--fail-severity` (default `high`), so it can gate CI/config review. Lines
whose directive is commented out with `#` count as absent; `#` inside quoted
values is preserved. The output generated by `harden <server>` is guaranteed to
pass `audit <server>` with zero gaps.

### Observability outputs

Both detectors, the trend command, `detect-sprt`, and `detect-advanced` can emit
monitoring artifacts alongside (or instead of) the JSON report, mirroring the
benchmark modes:

```bash
slowloris-defend detect       --input snapshot.json --report-html detect.html \
                              --report-prometheus detect.prom
slowloris-defend detect-flood --input flows.json    --report-prometheus flood.prom
slowloris-defend detect-trend --input snapshots.json --report-prometheus trend.prom
slowloris-defend detect-sprt  --input snapshots.json --report-prometheus sprt.prom
slowloris-defend detect-advanced --input snapshots.json --report-prometheus advanced.prom
```

- `--report-html` — a self-contained HTML report (risk summary + per-IP / per-flow
  table, no external assets).
- `--report-prometheus` — Prometheus text-exposition metrics
  (`slowloris_defense_attack_detected`, `slowloris_defense_flagged_ips`,
  `slowloris_defense_ip_score`, `slowloris_defense_ip_risk`,
  `slowloris_defense_distributed_subnets`, `slowloris_defense_flood_by_type`,
  `slowloris_defense_flood_max_bps`, `slowloris_defense_sprt_log_likelihood`,
  `slowloris_defense_advanced_score`, `slowloris_defense_advanced_fused_p`,
  `slowloris_defense_advanced_severity`, …) for a node_exporter textfile
  collector.

When only `--report-html`/`--report-prometheus` are given (no `--report`), the
JSON is not echoed to stdout; the non-zero exit-on-detection behaviour is unchanged.

## Features (v0.6.0)

- **Defensive tooling (`slowloris-defend`)**: server-side `detect` (score connection snapshots for slowloris signatures, CI-gatable exit code), `detect-trend` (EWMA + one-sided CUSUM drift detection over a snapshot sequence), `detect-sprt` (Wald SPRT with error-budgeted thresholds and a cross-subnet source-count channel — the strongest single-model detector), `detect-advanced` (MAD/robust z-score + source entropy + HMM regime change — strongest multi-layer detector), and `harden` (generate nginx/Apache/HAProxy timeout, connection-cap and rate-limit config); plus `detect-flood` (SYN/UDP/ICMP flood, amplification, and distributed-source flood detection), `harden-net` (linux-sysctl/iptables/nftables kernel & firewall hardening), and `audit` (flag hardening gaps in an existing server config)
- **Observability outputs**: `--report-html` (self-contained HTML + SVG chart) and `--report-prometheus` (metrics) for both benchmark modes
- **Adaptive threshold search**: `--adaptive` closed-loop binary search for the critical concurrency the target tolerates (efficient, CI-gatable via `--min-capacity`)
- **Resilience benchmark**: `--benchmark` ramps load, probes with legitimate requests, and reports the degradation threshold (JSON + CI exit code)
- **Asyncio-based**: Uses Python asyncio for maximum concurrent connections
- **Non-blocking DNS**: Async name resolution via `loop.getaddrinfo` (never blocks the event loop)
- **Connection/write timeouts**: Configurable `--connect-timeout` guards connects and writes
- **Click CLI**: Modern command-line interface with Click framework
- **Structured logging**: Uses structlog; `-v/--verbose` toggles DEBUG (INFO by default)
- **Class-based architecture**: Clean OOP design without global state
- **No monkey-patching**: Proper async/await methods throughout
- **Type hints**: Full type annotation support (PEP 585/604)
- **Modern user agents**: Updated 2026 browser user-agent strings
- **IPv6 support**: Automatic IPv4/IPv6 detection via getaddrinfo
- **HTTPS/TLS 1.3**: Full TLS support with secure ciphers
- **Signal handling**: Graceful shutdown on Ctrl+C with cleanup
- **Jitter**: Configurable random variation in keep-alive timing
- **Exponential backoff**: Automatic retry with exponential backoff via Tenacity
- **Configuration validation**: Validated config with helpful error messages
- **Statistics tracking**: Tracks connection success/failure metrics
- **Tested & linted**: pytest suite with Ruff, mypy, and pre-commit in CI

## Requirements

- **Python**: 3.10 or higher
- **Core dependencies**:
  - `click` >= 8.1.8 (CLI framework)
  - `structlog` >= 25.4.0 (Structured logging)
  - `tenacity` >= 9.0.0 (Retry logic)

**Optional dependencies**:
- `python-socks` >= 2.5.0 (For SOCKS5 proxy support)

All dependencies are automatically installed via pip.

## Development

Install with the development extras and run the checks:

```bash
git clone https://github.com/29nls/slowloris.git
cd slowloris
pip install -e ".[proxy,dev]"

# Lint, format, type-check and test
ruff check .
ruff format --check .
mypy slowloris.py
pytest -q
```

Pre-commit hooks run Ruff (lint + format) automatically on commit:

```bash
pip install pre-commit
pre-commit install
```

## License

The code is licensed under the MIT License. See LICENSE file for details.
