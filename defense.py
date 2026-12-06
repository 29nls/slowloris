#!/usr/bin/env python3
"""Defensive counterpart to slowloris: detect and mitigate slow-HTTP attacks.

Where ``slowloris.py`` *measures* how a server you own tolerates slow-HTTP
load, this module helps you *defend* against it:

1. Detection - analyse a snapshot of in-progress server connections for
   slowloris / slow-HTTP signatures (many concurrent connections from one
   client, stalled/idle connections, and abnormally slow request transfer
   rates) and score each client IP.
2. Mitigation - generate ready-to-apply hardening configuration for common
   web servers / proxies (nginx, Apache, HAProxy): request-read timeouts,
   per-IP connection caps, and request-rate limiting.

Everything here is server-side and defensive. The detector consumes a JSON
snapshot of observed connections (see ``ConnectionSample``); it does not open
or manipulate any connection itself.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import statistics
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field, replace
from enum import Enum
from html import escape
from pathlib import Path

import click
import structlog

__version__ = "0.1.0"

log = structlog.get_logger()


class Verdict(str, Enum):
    """Risk classification for a single client IP."""

    OK = "ok"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


@dataclass(frozen=True)
class ConnectionSample:
    """A point-in-time observation of one in-progress server connection.

    These are meant to be produced by the server / load balancer being
    protected (e.g. from access logs, ``ss``/``netstat`` output, or an
    application middleware) and fed to the detector as a snapshot.
    """

    client_ip: str
    age_seconds: float
    bytes_received: int
    request_complete: bool
    idle_seconds: float
    # Optional observation time. Legacy snapshots omit it; the advanced
    # detectors then use the snapshot index as the time bucket.
    timestamp: float = 0.0

    def __post_init__(self) -> None:
        if not self.client_ip:
            raise ValueError("client_ip cannot be empty")
        if self.age_seconds < 0:
            raise ValueError("age_seconds cannot be negative")
        if self.bytes_received < 0:
            raise ValueError("bytes_received cannot be negative")
        if self.idle_seconds < 0:
            raise ValueError("idle_seconds cannot be negative")
        if self.timestamp < 0:
            raise ValueError("timestamp cannot be negative")

    @property
    def bytes_per_second(self) -> float:
        """Average request-transfer rate; 0 age is treated as instantaneous."""
        if self.age_seconds <= 0:
            return float(self.bytes_received)
        return self.bytes_received / self.age_seconds


@dataclass(frozen=True)
class DetectorConfig:
    """Thresholds that define what looks like a slow-HTTP attack.

    Defaults are conservative starting points; tune them to the legitimate
    traffic profile of the service you are protecting.
    """

    # Only connections at least this old count towards "slow" signatures,
    # so brand-new connections are never flagged.
    min_age_seconds: float = 10.0
    # Incomplete requests transferring slower than this (bytes/sec) look like
    # a client dribbling headers to hold the connection open.
    slow_bytes_per_second: float = 50.0
    # A single client holding more than this many concurrent connections is
    # the classic slowloris footprint.
    max_connections_per_ip: int = 20
    # Incomplete connections idle for longer than this are treated as stalled.
    max_idle_seconds: float = 5.0
    # Per-IP suspicious/malicious score cut-offs (see IPAssessment.score).
    suspicious_score: int = 1
    malicious_score: int = 3
    # Distributed slowloris: many IPs in one prefix, each below the per-IP cap.
    distributed_min_ips: int = 5
    subnet_v4_prefix: int = 24
    subnet_v6_prefix: int = 64

    def __post_init__(self) -> None:
        if self.malicious_score < self.suspicious_score:
            raise ValueError("malicious_score must be >= suspicious_score")
        if self.distributed_min_ips < 2:
            raise ValueError("distributed_min_ips must be >= 2")
        if not 0 <= self.subnet_v4_prefix <= 32:
            raise ValueError("subnet_v4_prefix must be between 0 and 32")
        if not 0 <= self.subnet_v6_prefix <= 128:
            raise ValueError("subnet_v6_prefix must be between 0 and 128")


@dataclass
class IPAssessment:
    """Aggregated slow-HTTP risk assessment for a single client IP."""

    client_ip: str
    total_connections: int
    slow_connections: int
    stalled_connections: int
    max_age_seconds: float
    min_bytes_per_second: float
    reasons: list[str] = field(default_factory=list)
    verdict: Verdict = Verdict.OK
    score: int = 0
    # Continuous, bounded signals alongside the legacy score. ``risk`` blends
    # concurrency, slow/stalled ratios and connection age; ``confidence`` grows
    # with sample size so a lone connection never looks certain.
    risk: float = 0.0
    confidence: float = 0.0


@dataclass
class SubnetFinding:
    """Coordinated slow-HTTP footprint spread over many IPs in one prefix."""

    subnet: str
    distinct_ips: int
    slow_connections: int
    threshold_ips: int
    client_ips: list[str]


@dataclass
class DetectionReport:
    """Full detection result for one connection snapshot."""

    total_connections: int
    total_ips: int
    suspicious_ips: list[str]
    malicious_ips: list[str]
    assessments: list[IPAssessment]
    subnet_findings: list[SubnetFinding] = field(default_factory=list)

    @property
    def attack_detected(self) -> bool:
        return bool(self.malicious_ips or self.subnet_findings)


def _assess_ip(
    client_ip: str,
    samples: list[ConnectionSample],
    config: DetectorConfig,
) -> IPAssessment:
    """Score a single IP's connections against the detector thresholds."""
    slow = 0
    stalled = 0
    for s in samples:
        old_enough = s.age_seconds >= config.min_age_seconds
        if old_enough and not s.request_complete:
            if s.bytes_per_second <= config.slow_bytes_per_second:
                slow += 1
            if s.idle_seconds >= config.max_idle_seconds:
                stalled += 1

    total = len(samples)
    max_age = max((s.age_seconds for s in samples), default=0.0)
    min_rate = min((s.bytes_per_second for s in samples), default=0.0)
    slow_ratio = slow / total if total else 0.0
    stalled_ratio = stalled / total if total else 0.0
    cap = max(config.max_connections_per_ip, 1)
    share = min(1.0, total / cap)
    age_share = min(1.0, max_age / max(config.min_age_seconds * 6, 1e-9))
    risk = min(
        100.0,
        100.0 * (0.30 * share + 0.40 * slow_ratio + 0.20 * stalled_ratio + 0.10 * age_share),
    )

    reasons: list[str] = []
    score = 0
    if total > config.max_connections_per_ip:
        score += 2
        reasons.append(f"{total} concurrent connections (> {config.max_connections_per_ip})")
    if slow:
        score += 2
        reasons.append(f"{slow} slow incomplete request(s)")
    if stalled:
        score += 1
        reasons.append(f"{stalled} stalled/idle incomplete connection(s)")

    if score >= config.malicious_score:
        verdict = Verdict.MALICIOUS
    elif score >= config.suspicious_score:
        verdict = Verdict.SUSPICIOUS
    else:
        verdict = Verdict.OK

    return IPAssessment(
        client_ip=client_ip,
        total_connections=total,
        slow_connections=slow,
        stalled_connections=stalled,
        max_age_seconds=max_age,
        min_bytes_per_second=min_rate,
        reasons=reasons,
        verdict=verdict,
        score=score,
        risk=risk,
        confidence=share,
    )


def _subnet_of(ip: str, config: DetectorConfig) -> str:
    """Normalise a client IP to its grouping prefix; malformed IPs stay whole."""
    try:
        address = ipaddress.ip_address(ip)
        prefix = config.subnet_v4_prefix if address.version == 4 else config.subnet_v6_prefix
        return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))
    except ValueError:
        prefix = 32 if ":" not in ip else 128
        try:
            return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
        except ValueError:
            return "unparseable"


def _detect_distributed(
    by_ip: dict[str, list[ConnectionSample]],
    config: DetectorConfig,
) -> list[SubnetFinding]:
    """Find many distinct IPs in one prefix dribbling incomplete requests."""
    by_subnet: dict[str, dict[str, int]] = {}
    for ip, samples in by_ip.items():
        slow = sum(
            1
            for s in samples
            if not s.request_complete
            and s.age_seconds >= config.min_age_seconds
            and s.bytes_per_second <= config.slow_bytes_per_second
        )
        if slow:
            by_subnet.setdefault(_subnet_of(ip, config), {})[ip] = slow

    findings: list[SubnetFinding] = []
    for subnet, ips in by_subnet.items():
        if len(ips) < config.distributed_min_ips:
            continue
        if sum(ips.values()) < config.max_connections_per_ip:
            continue
        findings.append(
            SubnetFinding(
                subnet=subnet,
                distinct_ips=len(ips),
                slow_connections=sum(ips.values()),
                threshold_ips=config.distributed_min_ips,
                client_ips=sorted(ips),
            )
        )
    findings.sort(key=lambda f: f.slow_connections, reverse=True)
    return findings


def detect(
    samples: list[ConnectionSample],
    config: DetectorConfig | None = None,
) -> DetectionReport:
    """Analyse a connection snapshot and classify each client IP."""
    config = config or DetectorConfig()

    by_ip: dict[str, list[ConnectionSample]] = {}
    for s in samples:
        by_ip.setdefault(s.client_ip, []).append(s)

    assessments = [_assess_ip(ip, ip_samples, config) for ip, ip_samples in by_ip.items()]
    subnet_findings = _detect_distributed(by_ip, config)
    by_assessment = {a.client_ip: a for a in assessments}
    for finding in subnet_findings:
        for ip in finding.client_ips:
            assessment = by_assessment[ip]
            assessment.reasons.append(
                f"distributed slowloris from {finding.subnet} ({finding.distinct_ips} IPs)"
            )
            assessment.verdict = Verdict.MALICIOUS

    assessments.sort(key=lambda a: (a.score, a.risk), reverse=True)

    suspicious = [a.client_ip for a in assessments if a.verdict is Verdict.SUSPICIOUS]
    malicious = [a.client_ip for a in assessments if a.verdict is Verdict.MALICIOUS]

    return DetectionReport(
        total_connections=len(samples),
        total_ips=len(by_ip),
        suspicious_ips=suspicious,
        malicious_ips=malicious,
        assessments=assessments,
        subnet_findings=subnet_findings,
    )


def load_samples(raw: str) -> list[ConnectionSample]:
    """Parse a JSON array of connection objects into ``ConnectionSample``s."""
    data = json.loads(raw)
    if not isinstance(data, list):
        raise ValueError("connection snapshot must be a JSON array of objects")

    allowed = {f for f in ConnectionSample.__annotations__}
    samples: list[ConnectionSample] = []
    for i, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(f"connection[{i}] must be an object")
        unknown = set(item) - allowed
        if unknown:
            raise ValueError(f"connection[{i}] has unknown field(s): {sorted(unknown)}")
        try:
            samples.append(
                ConnectionSample(
                    client_ip=str(item["client_ip"]),
                    age_seconds=float(item["age_seconds"]),
                    bytes_received=int(item["bytes_received"]),
                    request_complete=bool(item["request_complete"]),
                    idle_seconds=float(item["idle_seconds"]),
                    timestamp=float(item.get("timestamp", 0.0)),
                )
            )
        except KeyError as exc:
            raise ValueError(f"connection[{i}] missing field: {exc.args[0]}") from exc
    return samples


def report_to_dict(report: DetectionReport) -> dict[str, object]:
    """Serialise a ``DetectionReport`` to plain JSON-compatible data."""
    return {
        "total_connections": report.total_connections,
        "total_ips": report.total_ips,
        "attack_detected": report.attack_detected,
        "suspicious_ips": report.suspicious_ips,
        "malicious_ips": report.malicious_ips,
        "assessments": [{**asdict(a), "verdict": a.verdict.value} for a in report.assessments],
        "subnet_findings": [asdict(f) for f in report.subnet_findings],
    }


# --------------------------------------------------------------------------- #
# Timeline detector: EWMA baseline + one-sided CUSUM drift
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class TrendConfig:
    """Change-detection thresholds for a sequence of connection snapshots."""

    alpha: float = 0.3  # EWMA weight for the newest observation
    slack: float = 0.5  # tolerated drift per snapshot, suppresses noise
    threshold: float = 6.0  # accumulated drift that confirms an attack

    def __post_init__(self) -> None:
        if not 0 < self.alpha <= 1:
            raise ValueError("alpha must be in (0, 1]")
        if self.slack < 0:
            raise ValueError("slack cannot be negative")
        if self.threshold <= 0:
            raise ValueError("threshold must be positive")


@dataclass
class TrendFinding:
    """Sustained deviation of an IP's incomplete-connection count."""

    client_ip: str
    baseline: float
    latest: float
    cusum: float
    verdict: Verdict


@dataclass
class TrendReport:
    """Result of analysing a sequence of snapshots."""

    snapshots: int
    findings: list[TrendFinding]

    @property
    def attack_detected(self) -> bool:
        return any(f.verdict is Verdict.MALICIOUS for f in self.findings)


def detect_trend(
    snapshots: list[list[ConnectionSample]],
    config: TrendConfig | None = None,
) -> TrendReport:
    """Flag IPs whose incomplete-connection count drifts above their baseline.

    Unlike a single-snapshot verdict, this adapts to each client's normal
    concurrency: a legitimate client ramping from 5 to 15 connections is
    treated differently from one that suddenly holds 100.
    """
    config = config or TrendConfig()
    state: dict[str, tuple[float, float]] = {}  # ip -> (ewma baseline, cusum)
    latest: dict[str, float] = {}

    for snapshot in snapshots:
        counts: dict[str, float] = {}
        for sample in snapshot:
            if not sample.request_complete:
                counts[sample.client_ip] = counts.get(sample.client_ip, 0.0) + 1.0
        for ip in set(state) | set(counts):
            count = counts.get(ip, 0.0)
            latest[ip] = count
            if ip not in state:
                state[ip] = (count, 0.0)
                continue
            baseline, cusum = state[ip]
            drift = max(0.0, cusum + count - baseline - config.slack)
            state[ip] = (config.alpha * count + (1 - config.alpha) * baseline, drift)

    findings: list[TrendFinding] = []
    for ip, (baseline, cusum) in state.items():
        if cusum >= config.threshold:
            verdict = Verdict.MALICIOUS
        elif cusum >= config.threshold / 2:
            verdict = Verdict.SUSPICIOUS
        else:
            continue
        findings.append(
            TrendFinding(
                client_ip=ip,
                baseline=baseline,
                latest=latest[ip],
                cusum=cusum,
                verdict=verdict,
            )
        )
    findings.sort(key=lambda f: f.cusum, reverse=True)
    return TrendReport(snapshots=len(snapshots), findings=findings)


def trend_report_to_dict(report: TrendReport) -> dict[str, object]:
    """Serialise a ``TrendReport`` to plain JSON-compatible data."""
    return {
        "snapshots": report.snapshots,
        "attack_detected": report.attack_detected,
        "findings": [{**asdict(f), "verdict": f.verdict.value} for f in report.findings],
    }


# --------------------------------------------------------------------------- #
# Sequential probability ratio test (Wald): strongest sequential detector here
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class SprtConfig:
    """Error budgets and effect size for a Poisson sequential likelihood test.

    ``alpha`` bounds false alarms, ``beta`` bounds missed detections, and
    ``lift`` is the attack-to-normal rate ratio the test looks for.
    """

    alpha: float = 0.01
    beta: float = 0.05
    lift: float = 3.0
    smoothing: float = 0.3
    min_baseline: float = 1.0

    def __post_init__(self) -> None:
        if not 0 < self.alpha < 1:
            raise ValueError("alpha must be in (0, 1)")
        if not 0 < self.beta < 1:
            raise ValueError("beta must be in (0, 1)")
        if self.alpha + self.beta >= 1:
            raise ValueError("alpha + beta must be < 1")
        if self.lift <= 1:
            raise ValueError("lift must be > 1")
        if not 0 < self.smoothing <= 1:
            raise ValueError("smoothing must be in (0, 1]")
        if self.min_baseline <= 0:
            raise ValueError("min_baseline must be positive")

    @property
    def upper(self) -> float:
        return math.log((1 - self.beta) / self.alpha)

    @property
    def lower(self) -> float:
        return math.log(self.beta / (1 - self.alpha))


@dataclass
class SprtFinding:
    """A subject whose accumulated evidence crossed the upper bound."""

    scope: str  # "ip" or "sources" (distinct slow IPs across all subnets)
    subject: str  # client IP, or "*" for the global source-count channel
    baseline: float
    latest: float
    llr: float
    verdict: Verdict


@dataclass
class SprtReport:
    snapshots: int
    findings: list[SprtFinding]
    upper_threshold: float

    @property
    def attack_detected(self) -> bool:
        return bool(self.findings)


@dataclass
class _SprtState:
    baseline: float
    llr: float = 0.0
    flagged: bool = False


def _sprt_update(
    state: _SprtState,
    count: float,
    scope: str,
    subject: str,
    config: SprtConfig,
    findings: list[SprtFinding],
) -> None:
    """Accumulate one Poisson log-likelihood-ratio observation."""
    state.llr += count * math.log(config.lift) - (config.lift - 1) * state.baseline
    if state.llr >= config.upper and not state.flagged:
        state.flagged = True
        findings.append(
            SprtFinding(
                scope=scope,
                subject=subject,
                baseline=state.baseline,
                latest=count,
                llr=state.llr,
                verdict=Verdict.MALICIOUS,
            )
        )
    elif state.llr <= config.lower:
        state.llr = 0.0  # H0 accepted; start a fresh sequential test
    state.baseline = config.smoothing * count + (1 - config.smoothing) * state.baseline


def detect_sprt(
    snapshots: list[list[ConnectionSample]],
    config: SprtConfig | None = None,
) -> SprtReport:
    """Detect drift with a sequential probability ratio test.

    Two channels run in parallel: per-IP incomplete-connection counts, and the
    global count of distinct slow IPs. The second channel catches botnets whose
    sources are spread across many subnets — a case subnet aggregation misses.
    """
    config = config or SprtConfig()
    ip_state: dict[str, _SprtState] = {}
    sources: _SprtState | None = None
    findings: list[SprtFinding] = []

    for snapshot in snapshots:
        counts: dict[str, float] = {}
        for sample in snapshot:
            if not sample.request_complete:
                counts[sample.client_ip] = counts.get(sample.client_ip, 0.0) + 1.0

        if sources is None:
            sources = _SprtState(max(float(len(counts)), config.min_baseline))
        else:
            _sprt_update(sources, float(len(counts)), "sources", "*", config, findings)

        for ip in set(ip_state) | set(counts):
            count = counts.get(ip, 0.0)
            if ip not in ip_state:
                ip_state[ip] = _SprtState(max(count, config.min_baseline))
            else:
                _sprt_update(ip_state[ip], count, "ip", ip, config, findings)

    findings.sort(key=lambda f: f.llr, reverse=True)
    return SprtReport(len(snapshots), findings, config.upper)


def sprt_report_to_dict(report: SprtReport) -> dict[str, object]:
    """Serialise a ``SprtReport`` to plain JSON-compatible data."""
    return {
        "snapshots": report.snapshots,
        "attack_detected": report.attack_detected,
        "upper_threshold": report.upper_threshold,
        "findings": [{**asdict(f), "verdict": f.verdict.value} for f in report.findings],
    }


# --------------------------------------------------------------------------- #
# Advanced detectors: robust MAD z-scores, source entropy, and a 2-state HMM
# --------------------------------------------------------------------------- #

_ADVANCED_FEATURES = ("incomplete", "age", "slowness", "idle")


@dataclass(frozen=True)
class AdvancedConfig:
    """Tunables for the three deferred advanced detection layers."""

    z_threshold: float = 3.0
    mad_floor: float = 1.0
    bucket_seconds: float = 1.0
    min_new_sources: int = 5
    min_distinct_prefixes: int = 4
    entropy_threshold: float = 0.8
    stay: float = 0.9
    persist: float = 0.9
    max_tracked_ips: int = 10_000
    history_ttl_seconds: float = 1800.0
    alert_p_threshold: float = 0.05

    def __post_init__(self) -> None:
        if self.z_threshold <= 0:
            raise ValueError("z_threshold must be positive")
        if self.mad_floor <= 0:
            raise ValueError("mad_floor must be positive")
        if self.bucket_seconds <= 0:
            raise ValueError("bucket_seconds must be positive")
        if self.min_new_sources < 2:
            raise ValueError("min_new_sources must be >= 2")
        if self.min_distinct_prefixes < 2:
            raise ValueError("min_distinct_prefixes must be >= 2")
        if not 0 < self.entropy_threshold <= 1:
            raise ValueError("entropy_threshold must be in (0, 1]")
        if not 0 < self.stay < 1:
            raise ValueError("stay must be in (0, 1)")
        if not 0 < self.persist < 1:
            raise ValueError("persist must be in (0, 1)")
        if self.max_tracked_ips < 1:
            raise ValueError("max_tracked_ips must be >= 1")
        if self.history_ttl_seconds <= 0:
            raise ValueError("history_ttl_seconds must be positive")
        if not 0 < self.alert_p_threshold < 1:
            raise ValueError("alert_p_threshold must be in (0, 1)")


@dataclass
class AdvancedFinding:
    """One finding from a MAD, entropy, or HMM layer."""

    method: str  # "mad", "entropy", or "hmm"
    subject: str
    snapshot: int
    detail: dict[str, object]
    verdict: Verdict = Verdict.MALICIOUS
    p_value: float = 1.0


@dataclass
class AdvancedReport:
    snapshots: int
    findings: list[AdvancedFinding]
    hmm_observations: list[float]
    fused_p_value: float = 1.0
    severity: str = "ok"
    tracked_ips: int = 0
    alert_p_threshold: float = 0.05
    timestamp_guard_triggers: int = 0

    @property
    def attack_detected(self) -> bool:
        return self.fused_p_value < self.alert_p_threshold


def _ip_prefix(ip: str) -> str:
    """Stable grouping key for source-entropy measurement."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    prefix = 24 if address.version == 4 else 64
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


def _normalized_entropy(labels: list[str]) -> float:
    """Shannon entropy of label frequencies, normalised to 0..1."""
    counts: dict[str, int] = {}
    for label in labels:
        counts[label] = counts.get(label, 0) + 1
    if len(labels) < 2 or len(counts) < 2:
        return 0.0
    total = len(labels)
    entropy = -sum((n / total) * math.log(n / total) for n in counts.values())
    return entropy / math.log(len(counts))


def _feature_vector(snapshot: list[ConnectionSample], ip: str) -> tuple[float, ...]:
    subset = [s for s in snapshot if s.client_ip == ip]
    size = len(subset)
    return (
        float(sum(not s.request_complete for s in subset)),
        sum(s.age_seconds for s in subset) / size,
        sum(-s.bytes_per_second for s in subset) / size,
        sum(s.idle_seconds for s in subset) / size,
    )


def _mad_z(value: float, history: list[float], floor: float) -> float:
    """Robust z-score: median/MAD instead of mean/stddev."""
    median = statistics.median(history)
    mad = statistics.median([abs(item - median) for item in history])
    return 0.6745 * (value - median) / max(mad, floor)


def _calibrated_p(ratio: float) -> float:
    """Map evidence/threshold ratio to a p-value; ratio 1 gives ~0.05."""
    return math.exp(-3.0 * max(0.0, ratio))


def _fisher_combine(p_values: list[float]) -> float:
    """Fisher's method for independent p-values, without SciPy.

    Under the null, ``-2 * sum(log p)`` is chi-square with ``2k`` degrees of
    freedom. Its survival function has a closed form for even degrees.
    """
    if not p_values:
        return 1.0
    clipped = [min(1.0, max(p, 1e-12)) for p in p_values]
    statistic = -2.0 * sum(math.log(p) for p in clipped)
    half = statistic / 2.0
    total = 1.0
    for j in range(1, len(clipped)):
        total += half**j / math.factorial(j)
    return min(1.0, math.exp(-half) * total)


def _fuse_by_layer(findings: list[AdvancedFinding]) -> float:
    """Fisher over one p-value per layer, not one per finding.

    Degrees of freedom must be the number of independent layers (at most three).
    Using every finding makes a busier subject look more guilty without new
    evidence: twenty findings at p=0.04 would otherwise combine to ~3e-11.
    """
    layer_p: dict[str, float] = {}
    for finding in findings:
        layer_p[finding.method] = min(layer_p.get(finding.method, 1.0), finding.p_value)
    return _fisher_combine(list(layer_p.values()))


def _severity_from_p(p_value: float, alert_p_threshold: float = 0.05) -> str:
    """Grade fused evidence relative to the threshold actually used to alert."""
    if p_value < alert_p_threshold / 50:
        return "critical"
    if p_value < alert_p_threshold / 5:
        return "high"
    if p_value < alert_p_threshold:
        return "medium"
    return "ok"


def _viterbi_states(observations: list[float], config: AdvancedConfig) -> list[int]:
    """Most likely normal(0)/attack(1) state path for the observations."""
    if not observations:
        return []
    sigma = config.z_threshold / 2
    attack_mean = 1.5 * config.z_threshold

    def emission(value: float, mean: float) -> float:
        return -0.5 * ((value - mean) / sigma) ** 2

    delta = [
        math.log(0.99) + emission(observations[0], 0.0),
        math.log(0.01) + emission(observations[0], attack_mean),
    ]
    back: list[list[int]] = []
    for value in observations[1:]:
        stay_normal = delta[0] + math.log(config.stay)
        switch_to_attack = delta[0] + math.log(1 - config.stay)
        switch_to_normal = delta[1] + math.log(1 - config.persist)
        stay_attack = delta[1] + math.log(config.persist)
        normal = max(stay_normal, switch_to_normal)
        attack = max(switch_to_attack, stay_attack)
        back.append(
            [
                0 if stay_normal >= switch_to_normal else 1,
                0 if switch_to_attack >= stay_attack else 1,
            ]
        )
        delta = [normal + emission(value, 0.0), attack + emission(value, attack_mean)]

    states = [1 if delta[1] >= delta[0] else 0]
    for parents in reversed(back):
        states.append(parents[states[-1]])
    states.reverse()
    return states


def detect_advanced(
    snapshots: list[list[ConnectionSample]],
    config: AdvancedConfig | None = None,
) -> AdvancedReport:
    """Run all three deferred layers over a sequence of snapshots.

    MAD z-scores use each IP's own median/MAD history, so a single outlier
    snapshot cannot inflate the baseline. Source entropy flags a burst of new
    IPs spread across many prefixes in one time bucket. The HMM smooths the
    MAD evidence into contiguous regime states with fixed emission means.
    """
    config = config or AdvancedConfig()
    findings: list[AdvancedFinding] = []
    histories: dict[str, list[tuple[float, ...]]] = {}
    last_seen: dict[str, float] = {}
    observations: list[float] = []
    previous_now: float | None = None
    guard_triggers = 0

    for index, snapshot in enumerate(snapshots):
        timestamps = [s.timestamp for s in snapshot if s.timestamp > 0]
        has_timestamps = bool(timestamps)
        candidate = statistics.median(timestamps) if has_timestamps else float(index)
        if previous_now is not None:
            if candidate < previous_now:
                candidate = previous_now
                guard_triggers += 1
            elif candidate > previous_now + config.history_ttl_seconds:
                # Legitimate clock resync: re-anchor forward instead of freezing
                # time, otherwise TTL expiry stalls and entropy dies.
                candidate = max(timestamps)
                guard_triggers += 1
        now = candidate
        previous_now = now
        expired = [
            ip for ip, seen_at in last_seen.items() if now - seen_at > config.history_ttl_seconds
        ]
        for ip in expired:
            last_seen.pop(ip, None)
            histories.pop(ip, None)

        vectors = {ip: _feature_vector(snapshot, ip) for ip in {s.client_ip for s in snapshot}}
        max_z = 0.0
        if index >= 3:
            for ip, vector in vectors.items():
                history = histories.get(ip)
                if not history or len(history) < 3:
                    continue
                z_scores = {
                    name: _mad_z(vector[i], [h[i] for h in history], config.mad_floor)
                    for i, name in enumerate(_ADVANCED_FEATURES)
                }
                score = max(z_scores.values())
                max_z = max(max_z, score)
                breached = [name for name, z in z_scores.items() if z >= config.z_threshold]
                if len(breached) >= 2:
                    findings.append(
                        AdvancedFinding(
                            method="mad",
                            subject=ip,
                            snapshot=index,
                            detail={
                                "features": {name: round(z_scores[name], 2) for name in breached},
                                "max_z": round(score, 2),
                            },
                            p_value=_calibrated_p(score / config.z_threshold),
                        )
                    )
        for ip, vector in vectors.items():
            histories.setdefault(ip, []).append(vector)
        observations.append(max_z)

        buckets: dict[int, list[ConnectionSample]] = {}
        for sample in snapshot:
            stamp = sample.timestamp if sample.timestamp > 0 else now
            if stamp < now - config.history_ttl_seconds:
                # A stale outlier gets its old bucket, not the live one.
                stamp = now - config.history_ttl_seconds
            elif stamp > now + config.history_ttl_seconds:
                stamp = now
            key = int(stamp // config.bucket_seconds) if has_timestamps else index
            buckets.setdefault(key, []).append(sample)

        for bucket, samples in buckets.items():
            fresh = [s for s in samples if s.client_ip not in last_seen]
            unique_fresh = {s.client_ip: s for s in fresh}
            if index > 0 and len(unique_fresh) >= config.min_new_sources:
                prefixes = [_ip_prefix(s.client_ip) for s in unique_fresh.values()]
                distinct_prefixes = len(set(prefixes))
                entropy = _normalized_entropy(prefixes)
                if (
                    distinct_prefixes >= config.min_distinct_prefixes
                    and entropy >= config.entropy_threshold
                ):
                    ratio = (len(unique_fresh) / config.min_new_sources) * (
                        entropy / config.entropy_threshold
                    )
                    findings.append(
                        AdvancedFinding(
                            method="entropy",
                            subject=f"bucket:{bucket}",
                            snapshot=index,
                            detail={
                                "new_sources": len(unique_fresh),
                                "distinct_prefixes": distinct_prefixes,
                                "entropy": round(entropy, 3),
                            },
                            p_value=_calibrated_p(ratio),
                        )
                    )

        for ip in vectors:
            last_seen[ip] = now
        if len(last_seen) > config.max_tracked_ips:
            keep = set(
                sorted(last_seen, key=lambda ip: last_seen[ip], reverse=True)[
                    : config.max_tracked_ips
                ]
            )
            for ip in set(last_seen) - keep:
                last_seen.pop(ip, None)
                histories.pop(ip, None)

    states = _viterbi_states(observations, config)
    start = 0
    while start < len(states):
        if states[start] == 0:
            start += 1
            continue
        end = start
        while end + 1 < len(states) and states[end + 1] == 1:
            end += 1
        run = observations[start : end + 1]
        if max(run) >= config.z_threshold / 2:
            peak = max(run)
            # Duration is corroboration, not a seventh unit of evidence: capping
            # the multiplier keeps a long, weak regime from becoming critical.
            # ponytail: constant cap; expose --hmm-duration-cap if tuning is needed.
            ratio = (peak / config.z_threshold) * min(1.0, len(run) / 3.0)
            findings.append(
                AdvancedFinding(
                    method="hmm",
                    subject=f"snapshots:{start}-{end}",
                    snapshot=start,
                    detail={
                        "start": start,
                        "end": end,
                        "peak_z": round(peak, 2),
                        "mean_z": round(sum(run) / len(run), 2),
                    },
                    p_value=_calibrated_p(ratio),
                )
            )
        start = end + 1

    findings.sort(key=lambda f: (f.snapshot, f.method, f.subject))
    fused_p = _fuse_by_layer(findings)
    return AdvancedReport(
        len(snapshots),
        findings,
        observations,
        fused_p_value=fused_p,
        severity=_severity_from_p(fused_p, config.alert_p_threshold),
        tracked_ips=len(last_seen),
        alert_p_threshold=config.alert_p_threshold,
        timestamp_guard_triggers=guard_triggers,
    )


def advanced_report_to_dict(report: AdvancedReport) -> dict[str, object]:
    """Serialise an ``AdvancedReport`` to plain JSON-compatible data."""
    return {
        "snapshots": report.snapshots,
        "attack_detected": report.attack_detected,
        "hmm_observations": [round(value, 2) for value in report.hmm_observations],
        "fused_p_value": report.fused_p_value,
        "severity": report.severity,
        "tracked_ips": report.tracked_ips,
        "alert_p_threshold": report.alert_p_threshold,
        "timestamp_guard_triggers": report.timestamp_guard_triggers,
        "findings": [{**asdict(f), "verdict": f.verdict.value} for f in report.findings],
    }


def _pr_auc(labels: list[int], scores: list[float]) -> float:
    """Step-function AP with tied scores evaluated as one group.

    Averaging tied ranks makes the number independent of fixture order; the old
    implementation let two equal scores score 0.5 or 1.0 depending on input.
    """
    positives = sum(labels)
    if positives == 0:
        return 0.0
    order = sorted(range(len(labels)), key=lambda i: scores[i], reverse=True)
    tp = fp = 0
    previous_recall = 0.0
    area = 0.0
    start = 0
    while start < len(order):
        end = start + 1
        while end < len(order) and scores[order[end]] == scores[order[start]]:
            end += 1
        group = order[start:end]
        tp += sum(labels[i] for i in group)
        fp += len(group) - sum(labels[i] for i in group)
        recall = tp / positives
        precision = tp / (tp + fp)
        area += (recall - previous_recall) * precision
        previous_recall = recall
        start = end
    return area


def _fp_upper_bound_per_day(false_positives: int, hours: int) -> float:
    """Wilson 95% upper bound on FP/day; degenerates to rule-of-three at zero."""
    if hours <= 0:
        return float("inf")
    n = float(hours)
    z = 1.96
    p = false_positives / n
    denominator = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denominator
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
    return min(1.0, centre + margin) * 24


def benchmark_advanced(
    labelled_snapshots: Sequence[
        tuple[list[list[ConnectionSample]], bool] | tuple[list[list[ConnectionSample]], bool, bool]
    ],
    config: AdvancedConfig | None = None,
    alert_p_threshold: float | None = None,
    target_fp_per_day: float = 1.0,
    min_negatives: int = 48,
    min_negative_connections: int = 10_000,
    flash_crowd_multiplier: float = 10.0,
) -> dict[str, object]:
    """Score labelled fixtures and calibrate the alert threshold.

    Positive label: attack active AND a legitimate probe fails or exceeds 5s
    for at least 10s. Negative label: flash crowd at roughly 10x normal volume
    with no attack, probe healthy. The detector is a passive observer of
    connection metadata; it never observes ``down`` directly. Each negative
    fixture represents one hour at 10k connections.

    A fixture is ``(snapshots, is_attack, probe_failed)``; the third element is
    required. Empty fixtures, contradictory probe evidence, negatives below
    ``min_negative_connections`` and negatives below
    ``flash_crowd_multiplier`` times the largest positive volume are rejected.

    With ``alert_p_threshold=None`` the threshold is fitted on half the
    negative fixtures (empirical null) and FP is counted only on the untouched
    half, so ``min_negatives`` must be large enough to leave a useful holdout.
    This calibrates the decision cut, not the Fisher independence assumption.
    ``meets_target`` uses the point FP rate; ``fp_upper_bound_per_day`` reports
    the Wilson bound, which is the honest number for a zero-FP claim.
    """
    if target_fp_per_day < 0:
        raise ValueError("target_fp_per_day must be non-negative")
    if min_negatives < 2:
        raise ValueError("min_negatives must be >= 2")
    if min_negative_connections < 1:
        raise ValueError("min_negative_connections must be >= 1")
    if flash_crowd_multiplier < 1:
        raise ValueError("flash_crowd_multiplier must be >= 1")

    fixtures: list[tuple[list[list[ConnectionSample]], bool, bool, int]] = []
    for fixture in labelled_snapshots:
        if len(fixture) == 3:
            snapshots, is_attack, probe_failed = fixture
        else:
            snapshots, is_attack = fixture
            probe_failed = None
        if not snapshots or not any(snapshots):
            raise ValueError("fixture has no connections")
        if probe_failed is None:
            raise ValueError("fixture must include probe_failed evidence")
        if bool(probe_failed) != bool(is_attack):
            raise ValueError("probe evidence contradicts label")
        connections = sum(len(snapshot) for snapshot in snapshots)
        fixtures.append((snapshots, bool(is_attack), bool(probe_failed), connections))

    positive_volume = max((c for _, attacked, _, c in fixtures if attacked), default=0)
    for _, attacked, _, connections in fixtures:
        if not attacked:
            if connections < min_negative_connections:
                raise ValueError("negative fixture below min_negative_connections")
            if positive_volume and connections < flash_crowd_multiplier * positive_volume:
                raise ValueError("negative fixture below flash-crowd volume")

    labels: list[int] = []
    p_values: list[float] = []
    scores: list[float] = []
    for snapshots, is_attack, _, _ in fixtures:
        report = detect_advanced(snapshots, config)
        labels.append(int(is_attack))
        p_values.append(report.fused_p_value)
        scores.append(-math.log10(max(report.fused_p_value, 1e-300)))

    pr_auc = _pr_auc(labels, scores)
    negatives = labels.count(0)
    positives = labels.count(1)
    negative_p = [p for label, p in zip(labels, p_values, strict=True) if not label]
    negative_scores = [s for label, s in zip(labels, scores, strict=True) if not label]
    # Fit on half the negatives, measure FP on the untouched half. A fixed
    # threshold is not fitted, so all negatives are held out.
    calibration_count = negatives // 2 if alert_p_threshold is None else 0
    calibrated = calibration_count > 0
    if alert_p_threshold is not None:
        threshold = alert_p_threshold
    elif calibration_count:
        allowed = int(target_fp_per_day / 24 * calibration_count)
        fit_scores = negative_scores[:calibration_count]
        if allowed >= len(fit_scores):
            threshold = 1.0
        elif allowed == 0:
            threshold = 10 ** -(max(fit_scores) + 1e-12)
        else:
            ordered = sorted(fit_scores, reverse=True)
            threshold = 10 ** -(ordered[allowed] + 1e-12)
        threshold = min(1.0, max(1e-12, threshold))
    else:
        threshold = (config or AdvancedConfig()).alert_p_threshold

    holdout_p = negative_p[calibration_count:]
    holdout_negatives = len(holdout_p)
    false_positives = sum(1 for p in holdout_p if p < threshold)
    fp_per_day = false_positives / holdout_negatives * 24 if holdout_negatives else 0.0
    upper_bound = _fp_upper_bound_per_day(false_positives, holdout_negatives)
    sufficient = positives >= 1 and negatives >= min_negatives and holdout_negatives > 0
    return {
        "samples": len(labels),
        "positives": positives,
        "negatives": negatives,
        "pr_auc": round(pr_auc, 6),
        "alert_p_threshold": threshold,
        "threshold_calibrated": calibrated,
        "holdout_negatives": holdout_negatives,
        "sufficient_negatives": negatives >= min_negatives,
        "false_positives": false_positives,
        "fp_per_day": round(fp_per_day, 6),
        "fp_upper_bound_per_day": round(upper_bound, 6),
        "meets_target": sufficient and pr_auc >= 0.95 and fp_per_day <= target_fp_per_day,
        "upper_bound_meets_target": sufficient and upper_bound <= target_fp_per_day,
    }


# --------------------------------------------------------------------------- #
# Mitigation configuration generators
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class MitigationParams:
    """Tunables shared by the hardening-config generators."""

    header_timeout: int = 10
    body_timeout: int = 30
    max_connections_per_ip: int = 20
    request_rate_per_minute: int = 120

    def __post_init__(self) -> None:
        for name in (
            "header_timeout",
            "body_timeout",
            "max_connections_per_ip",
            "request_rate_per_minute",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")


def _nginx_config(p: MitigationParams) -> str:
    rate_per_second = max(1, round(p.request_rate_per_minute / 60))
    return f"""# nginx slow-HTTP hardening (place inside http {{ }})
# Time a client may take to send the full request header / body.
client_header_timeout {p.header_timeout}s;
client_body_timeout {p.body_timeout}s;
send_timeout {p.body_timeout}s;
keepalive_timeout 15s;

# Cap concurrent connections and request rate per client IP.
limit_conn_zone $binary_remote_addr zone=sl_conn:10m;
limit_req_zone $binary_remote_addr zone=sl_req:10m rate={rate_per_second}r/s;

server {{
    limit_conn sl_conn {p.max_connections_per_ip};
    limit_req zone=sl_req burst={rate_per_second * 2} nodelay;
    limit_req_status 429;
    limit_conn_status 429;
}}
"""


def _apache_config(p: MitigationParams) -> str:
    return f"""# Apache slow-HTTP hardening
# Requires mod_reqtimeout (bundled) and, for per-IP caps, mod_qos.
<IfModule mod_reqtimeout.c>
    RequestReadTimeout header={p.header_timeout}-{p.header_timeout * 2},minrate=500
    RequestReadTimeout body={p.body_timeout},minrate=500
</IfModule>

Timeout {p.body_timeout}
KeepAliveTimeout 15

<IfModule mod_qos.c>
    QS_SrvMaxConnPerIP {p.max_connections_per_ip}
    QS_SrvMaxConnClose 70%
</IfModule>
"""


def _haproxy_config(p: MitigationParams) -> str:
    return f"""# HAProxy slow-HTTP hardening (frontend / defaults)
defaults
    timeout http-request {p.header_timeout}s
    timeout client {p.body_timeout}s
    timeout http-keep-alive 15s

frontend fe_main
    # Track per-IP connection and request rates in a stick-table.
    stick-table type ip size 100k expire 1m store conn_cur,http_req_rate(1m)
    http-request track-sc0 src
    tcp-request connection reject if {{ sc0_conn_cur gt {p.max_connections_per_ip} }}
    http-request deny deny_status 429 \\
        if {{ sc0_http_req_rate gt {p.request_rate_per_minute} }}
"""


_GENERATORS = {
    "nginx": _nginx_config,
    "apache": _apache_config,
    "haproxy": _haproxy_config,
}

SUPPORTED_SERVERS = tuple(_GENERATORS)


def generate_mitigation(server: str, params: MitigationParams | None = None) -> str:
    """Return hardening configuration text for the given server."""
    try:
        generator = _GENERATORS[server]
    except KeyError:
        raise ValueError(
            f"unsupported server {server!r}; choose from {list(SUPPORTED_SERVERS)}"
        ) from None
    return generator(params or MitigationParams())


# --------------------------------------------------------------------------- #
# Volumetric & amplification flood detection
# --------------------------------------------------------------------------- #

# UDP source ports commonly abused for reflection / amplification attacks.
AMPLIFIER_SERVICES: dict[int, str] = {
    19: "chargen",
    53: "dns",
    123: "ntp",
    161: "snmp",
    389: "cldap",
    1900: "ssdp",
    11211: "memcached",
}

_PROTOCOLS = ("tcp", "udp", "icmp")


class AttackType(str, Enum):
    """Classification of a volumetric flow finding."""

    SYN_FLOOD = "syn_flood"
    UDP_FLOOD = "udp_flood"
    ICMP_FLOOD = "icmp_flood"
    AMPLIFICATION = "amplification"
    DISTRIBUTED = "distributed_flood"


@dataclass(frozen=True)
class NetworkFlow:
    """Aggregated traffic from one source towards the protected target.

    Meant to be produced by netflow/sflow/conntrack/``tcpdump`` accounting on
    the network you protect. ``syn_only`` marks TCP flows that only ever sent
    SYNs (no completed handshake) - the SYN-flood signature.
    """

    protocol: str
    src_ip: str
    src_port: int
    dst_port: int
    packets: int
    bytes: int
    syn_only: bool = False
    window_seconds: float = 1.0

    def __post_init__(self) -> None:
        if self.protocol not in _PROTOCOLS:
            raise ValueError(f"protocol must be one of {list(_PROTOCOLS)}")
        if not self.src_ip:
            raise ValueError("src_ip cannot be empty")
        if self.packets < 0 or self.bytes < 0:
            raise ValueError("packets and bytes cannot be negative")
        if self.window_seconds <= 0:
            raise ValueError("window_seconds must be positive")

    @property
    def packets_per_second(self) -> float:
        return self.packets / self.window_seconds

    @property
    def bits_per_second(self) -> float:
        return self.bytes * 8 / self.window_seconds

    @property
    def avg_packet_bytes(self) -> float:
        if self.packets == 0:
            return 0.0
        return self.bytes / self.packets


@dataclass(frozen=True)
class FloodDetectorConfig:
    """Thresholds for the volumetric / amplification detector."""

    syn_pps: float = 500.0
    udp_pps: float = 1000.0
    icmp_pps: float = 500.0
    # A UDP flow from an amplifier source port with responses at least this
    # large (and above amplification_min_pps) is treated as reflected traffic.
    amplification_min_avg_bytes: float = 400.0
    amplification_min_pps: float = 50.0
    # Distributed floods: total rate across many sources, each below the
    # single-flow threshold above.
    distributed_total_pps: float = 2000.0
    distributed_min_sources: int = 4

    def __post_init__(self) -> None:
        for name in (
            "syn_pps",
            "udp_pps",
            "icmp_pps",
            "amplification_min_pps",
            "distributed_total_pps",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")
        if self.distributed_min_sources < 2:
            raise ValueError("distributed_min_sources must be >= 2")


@dataclass
class FloodFinding:
    """A single flow classified as part of a volumetric attack."""

    attack_type: AttackType
    protocol: str
    src_ip: str
    src_port: int
    dst_port: int
    packets_per_second: float
    bits_per_second: float
    avg_packet_bytes: float
    severity: str
    detail: str
    service: str | None = None


@dataclass
class FloodReport:
    """Result of analysing a network-flow snapshot."""

    total_flows: int
    findings: list[FloodFinding]

    @property
    def attack_detected(self) -> bool:
        return bool(self.findings)


def _severity(ratio: float) -> str:
    if ratio >= 4:
        return "critical"
    if ratio >= 2:
        return "high"
    return "medium"


def _classify_flow(flow: NetworkFlow, config: FloodDetectorConfig) -> FloodFinding | None:
    """Classify a single flow, or return None when it looks benign."""
    pps = flow.packets_per_second

    if (
        flow.protocol == "udp"
        and flow.src_port in AMPLIFIER_SERVICES
        and flow.avg_packet_bytes >= config.amplification_min_avg_bytes
        and pps >= config.amplification_min_pps
    ):
        service = AMPLIFIER_SERVICES[flow.src_port]
        return FloodFinding(
            attack_type=AttackType.AMPLIFICATION,
            protocol=flow.protocol,
            src_ip=flow.src_ip,
            src_port=flow.src_port,
            dst_port=flow.dst_port,
            packets_per_second=pps,
            bits_per_second=flow.bits_per_second,
            avg_packet_bytes=flow.avg_packet_bytes,
            severity=_severity(flow.avg_packet_bytes / config.amplification_min_avg_bytes),
            detail=(
                f"{service} reflection: {flow.avg_packet_bytes:.0f} B/pkt responses "
                f"from UDP/{flow.src_port}"
            ),
            service=service,
        )

    if flow.protocol == "tcp" and flow.syn_only and pps >= config.syn_pps:
        return FloodFinding(
            attack_type=AttackType.SYN_FLOOD,
            protocol=flow.protocol,
            src_ip=flow.src_ip,
            src_port=flow.src_port,
            dst_port=flow.dst_port,
            packets_per_second=pps,
            bits_per_second=flow.bits_per_second,
            avg_packet_bytes=flow.avg_packet_bytes,
            severity=_severity(pps / config.syn_pps),
            detail=f"{pps:.0f} SYN/s with no completed handshake to port {flow.dst_port}",
        )

    if flow.protocol == "udp" and pps >= config.udp_pps:
        return FloodFinding(
            attack_type=AttackType.UDP_FLOOD,
            protocol=flow.protocol,
            src_ip=flow.src_ip,
            src_port=flow.src_port,
            dst_port=flow.dst_port,
            packets_per_second=pps,
            bits_per_second=flow.bits_per_second,
            avg_packet_bytes=flow.avg_packet_bytes,
            severity=_severity(pps / config.udp_pps),
            detail=f"{pps:.0f} UDP pkt/s to port {flow.dst_port}",
        )

    if flow.protocol == "icmp" and pps >= config.icmp_pps:
        return FloodFinding(
            attack_type=AttackType.ICMP_FLOOD,
            protocol=flow.protocol,
            src_ip=flow.src_ip,
            src_port=flow.src_port,
            dst_port=flow.dst_port,
            packets_per_second=pps,
            bits_per_second=flow.bits_per_second,
            avg_packet_bytes=flow.avg_packet_bytes,
            severity=_severity(pps / config.icmp_pps),
            detail=f"{pps:.0f} ICMP pkt/s",
        )

    return None


def _detect_distributed_floods(
    flows: list[NetworkFlow],
    config: FloodDetectorConfig,
    classified: list[FloodFinding],
) -> list[FloodFinding]:
    """Catch floods split across many sources so each flow stays under a cap."""
    flagged_ips = {f.src_ip for f in classified}
    buckets: dict[tuple[str, bool], list[NetworkFlow]] = {}
    for flow in flows:
        if flow.src_ip in flagged_ips or flow.protocol not in {"tcp", "udp", "icmp"}:
            continue
        key = (flow.protocol, flow.syn_only if flow.protocol == "tcp" else False)
        buckets.setdefault(key, []).append(flow)

    findings: list[FloodFinding] = []
    for (protocol, syn_only), group in buckets.items():
        sources = {flow.src_ip for flow in group}
        total_pps = sum(flow.packets_per_second for flow in group)
        if len(sources) < config.distributed_min_sources:
            continue
        if total_pps < config.distributed_total_pps:
            continue
        total_packets = sum(flow.packets for flow in group)
        findings.append(
            FloodFinding(
                attack_type=AttackType.DISTRIBUTED,
                protocol=protocol,
                src_ip=f"{len(sources)} sources",
                src_port=0,
                dst_port=0,
                packets_per_second=total_pps,
                bits_per_second=sum(flow.bits_per_second for flow in group),
                avg_packet_bytes=(
                    sum(flow.bytes for flow in group) / total_packets if total_packets else 0.0
                ),
                severity=_severity(total_pps / config.distributed_total_pps),
                detail=(
                    f"distributed {protocol} flood: {total_pps:.0f} pkt/s from "
                    f"{len(sources)} sources" + (" (SYN only)" if syn_only else "")
                ),
            )
        )
    findings.sort(key=lambda f: f.bits_per_second, reverse=True)
    return findings


def detect_floods(
    flows: list[NetworkFlow],
    config: FloodDetectorConfig | None = None,
) -> FloodReport:
    """Classify a network-flow snapshot for volumetric / amplification attacks."""
    config = config or FloodDetectorConfig()
    findings = [f for f in (_classify_flow(flow, config) for flow in flows) if f is not None]
    findings.extend(_detect_distributed_floods(flows, config, findings))
    findings.sort(key=lambda f: f.bits_per_second, reverse=True)
    return FloodReport(total_flows=len(flows), findings=findings)


def load_flows(raw: str) -> list[NetworkFlow]:
    """Parse a JSON array of flow objects into ``NetworkFlow``s."""
    data = json.loads(raw)
    if not isinstance(data, list):
        raise ValueError("flow snapshot must be a JSON array of objects")

    allowed = set(NetworkFlow.__annotations__)
    required = {"protocol", "src_ip", "src_port", "dst_port", "packets", "bytes"}
    flows: list[NetworkFlow] = []
    for i, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(f"flow[{i}] must be an object")
        unknown = set(item) - allowed
        if unknown:
            raise ValueError(f"flow[{i}] has unknown field(s): {sorted(unknown)}")
        missing = required - set(item)
        if missing:
            raise ValueError(f"flow[{i}] missing field(s): {sorted(missing)}")
        flows.append(
            NetworkFlow(
                protocol=str(item["protocol"]).lower(),
                src_ip=str(item["src_ip"]),
                src_port=int(item["src_port"]),
                dst_port=int(item["dst_port"]),
                packets=int(item["packets"]),
                bytes=int(item["bytes"]),
                syn_only=bool(item.get("syn_only", False)),
                window_seconds=float(item.get("window_seconds", 1.0)),
            )
        )
    return flows


def flood_report_to_dict(report: FloodReport) -> dict[str, object]:
    """Serialise a ``FloodReport`` to plain JSON-compatible data."""
    return {
        "total_flows": report.total_flows,
        "attack_detected": report.attack_detected,
        "findings": [{**asdict(f), "attack_type": f.attack_type.value} for f in report.findings],
    }


# --------------------------------------------------------------------------- #
# Network-layer mitigation (kernel / firewall)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class NetworkMitigationParams:
    """Rate limits (per second) for the network-layer hardening generators."""

    syn_rate_per_second: int = 25
    udp_rate_per_second: int = 100
    icmp_rate_per_second: int = 10

    def __post_init__(self) -> None:
        for name in ("syn_rate_per_second", "udp_rate_per_second", "icmp_rate_per_second"):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")


def _sysctl_config(p: NetworkMitigationParams) -> str:
    return """# Linux kernel hardening against SYN/flood attacks (/etc/sysctl.d/99-ddos.conf)
# Enable SYN cookies so the listen queue can't be exhausted by half-open SYNs.
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_synack_retries = 2
net.core.somaxconn = 4096
# Ignore ICMP broadcast/echo abuse and drop spoofed/martian packets.
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
# Apply with: sysctl --system
"""


def _iptables_config(p: NetworkMitigationParams) -> str:
    return f"""# iptables rate-limiting against SYN/UDP/ICMP floods.
# Drop invalid packets outright.
iptables -A INPUT -m conntrack --ctstate INVALID -j DROP

# SYN flood: rate-limit new TCP connections, drop the excess.
iptables -A INPUT -p tcp --syn -m limit \\
    --limit {p.syn_rate_per_second}/second --limit-burst {p.syn_rate_per_second * 2} -j ACCEPT
iptables -A INPUT -p tcp --syn -j DROP

# UDP flood: rate-limit new UDP flows.
iptables -A INPUT -p udp -m limit \\
    --limit {p.udp_rate_per_second}/second --limit-burst {p.udp_rate_per_second * 2} -j ACCEPT
iptables -A INPUT -p udp -j DROP

# ICMP (ping) flood: rate-limit echo-requests.
iptables -A INPUT -p icmp --icmp-type echo-request -m limit \\
    --limit {p.icmp_rate_per_second}/second -j ACCEPT
iptables -A INPUT -p icmp --icmp-type echo-request -j DROP

# Reflection: never expose amplifiers (ntp/dns/memcached/ssdp/snmp) to the internet;
# block their UDP source ports inbound if you don't run those services.
iptables -A INPUT -p udp -m multiport --sports 19,123,1900,11211 -j DROP
"""


def _nftables_config(p: NetworkMitigationParams) -> str:
    return f"""# nftables hardening against SYN/UDP/ICMP floods (modern netfilter replacement).
# Apply with: nft -f this-file
table inet slowloris_filter {{
    set amp_ports {{
        type inet_service
        elements = {{ 19, 123, 1900, 11211 }}
    }}
    chain input {{
        type filter hook input priority filter; policy accept;
        ct state invalid drop
        # Block known amplifier source ports before generic UDP handling.
        udp sport @amp_ports drop
        tcp flags syn limit rate {p.syn_rate_per_second}/second \\
            burst {p.syn_rate_per_second * 2} packets accept
        tcp flags syn drop
        udp limit rate {p.udp_rate_per_second}/second \\
            burst {p.udp_rate_per_second * 2} packets accept
        udp drop
        icmp type echo-request limit rate {p.icmp_rate_per_second}/second \\
            burst {p.icmp_rate_per_second * 2} packets accept
        icmp type echo-request drop
    }}
}}
"""


_NET_GENERATORS = {
    "linux-sysctl": _sysctl_config,
    "iptables": _iptables_config,
    "nftables": _nftables_config,
}

SUPPORTED_NET_TARGETS = tuple(_NET_GENERATORS)


def generate_network_mitigation(
    target: str,
    params: NetworkMitigationParams | None = None,
) -> str:
    """Return network-layer hardening configuration for the given target."""
    try:
        generator = _NET_GENERATORS[target]
    except KeyError:
        raise ValueError(
            f"unsupported target {target!r}; choose from {list(SUPPORTED_NET_TARGETS)}"
        ) from None
    return generator(params or NetworkMitigationParams())


# --------------------------------------------------------------------------- #
# Observability outputs (Prometheus + HTML) for the detectors
# --------------------------------------------------------------------------- #

_FLOOD_SEVERITY_RANK = {"medium": 1, "high": 2, "critical": 3}


def _prom_escape(value: str) -> str:
    """Escape a Prometheus label value (backslash, quote, newline)."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _slow_http_risk_level(report: DetectionReport) -> str:
    if report.malicious_ips:
        return "critical"
    if report.suspicious_ips:
        return "elevated"
    return "ok"


def _flood_risk_level(report: FloodReport) -> str:
    if not report.findings:
        return "ok"
    worst = max(_FLOOD_SEVERITY_RANK.get(f.severity, 0) for f in report.findings)
    return {3: "critical", 2: "high"}.get(worst, "elevated")


def render_detection_prometheus(report: DetectionReport) -> str:
    """Render a slow-HTTP ``DetectionReport`` as Prometheus text-exposition metrics."""
    lines = [
        "# HELP slowloris_defense_connections_total Connections in the analysed snapshot",
        "# TYPE slowloris_defense_connections_total gauge",
        f"slowloris_defense_connections_total {report.total_connections}",
        "# HELP slowloris_defense_ips_total Distinct client IPs analysed",
        "# TYPE slowloris_defense_ips_total gauge",
        f"slowloris_defense_ips_total {report.total_ips}",
        "# HELP slowloris_defense_attack_detected 1 if malicious IPs were found",
        "# TYPE slowloris_defense_attack_detected gauge",
        f"slowloris_defense_attack_detected {int(report.attack_detected)}",
        "# HELP slowloris_defense_flagged_ips Flagged client IPs by verdict",
        "# TYPE slowloris_defense_flagged_ips gauge",
        f'slowloris_defense_flagged_ips{{verdict="suspicious"}} {len(report.suspicious_ips)}',
        f'slowloris_defense_flagged_ips{{verdict="malicious"}} {len(report.malicious_ips)}',
        "# HELP slowloris_defense_ip_score Risk score per client IP",
        "# TYPE slowloris_defense_ip_score gauge",
        "# HELP slowloris_defense_ip_risk Continuous risk (0-100) per client IP",
        "# TYPE slowloris_defense_ip_risk gauge",
        "# HELP slowloris_defense_distributed_subnets Subnets with a distributed footprint",
        "# TYPE slowloris_defense_distributed_subnets gauge",
        f"slowloris_defense_distributed_subnets {len(report.subnet_findings)}",
    ]
    for a in report.assessments:
        ip = _prom_escape(a.client_ip)
        lines.append(
            f'slowloris_defense_ip_score{{ip="{ip}",verdict="{a.verdict.value}"}} {a.score}'
        )
        lines.append(
            f'slowloris_defense_ip_risk{{ip="{ip}",verdict="{a.verdict.value}"}} {a.risk:.2f}'
        )
    return "\n".join(lines) + "\n"


def render_trend_prometheus(report: TrendReport) -> str:
    """Render a ``TrendReport`` as Prometheus text-exposition metrics."""
    lines = [
        "# HELP slowloris_defense_trend_snapshots Number of analysed snapshots",
        "# TYPE slowloris_defense_trend_snapshots gauge",
        f"slowloris_defense_trend_snapshots {report.snapshots}",
        "# HELP slowloris_defense_trend_attack_detected 1 if sustained drift was found",
        "# TYPE slowloris_defense_trend_attack_detected gauge",
        f"slowloris_defense_trend_attack_detected {int(report.attack_detected)}",
        "# HELP slowloris_defense_trend_findings IPs above the drift threshold",
        "# TYPE slowloris_defense_trend_findings gauge",
        f"slowloris_defense_trend_findings {len(report.findings)}",
        "# HELP slowloris_defense_trend_cusum Accumulated drift per client IP",
        "# TYPE slowloris_defense_trend_cusum gauge",
    ]
    for f in report.findings:
        ip = _prom_escape(f.client_ip)
        lines.append(
            f'slowloris_defense_trend_cusum{{ip="{ip}",verdict="{f.verdict.value}"}} {f.cusum:.2f}'
        )
    return "\n".join(lines) + "\n"


def render_sprt_prometheus(report: SprtReport) -> str:
    """Render a ``SprtReport`` as Prometheus text-exposition metrics."""
    lines = [
        "# HELP slowloris_defense_sprt_snapshots Number of analysed snapshots",
        "# TYPE slowloris_defense_sprt_snapshots gauge",
        f"slowloris_defense_sprt_snapshots {report.snapshots}",
        "# HELP slowloris_defense_sprt_attack_detected 1 if evidence crossed the bound",
        "# TYPE slowloris_defense_sprt_attack_detected gauge",
        f"slowloris_defense_sprt_attack_detected {int(report.attack_detected)}",
        "# HELP slowloris_defense_sprt_findings Subjects that crossed the bound",
        "# TYPE slowloris_defense_sprt_findings gauge",
        f"slowloris_defense_sprt_findings {len(report.findings)}",
        "# HELP slowloris_defense_sprt_upper_threshold Decision bound in log-likelihood units",
        "# TYPE slowloris_defense_sprt_upper_threshold gauge",
        f"slowloris_defense_sprt_upper_threshold {report.upper_threshold:.2f}",
        "# HELP slowloris_defense_sprt_log_likelihood Accumulated evidence per subject",
        "# TYPE slowloris_defense_sprt_log_likelihood gauge",
    ]
    for f in report.findings:
        scope = _prom_escape(f.scope)
        subject = _prom_escape(f.subject)
        lines.append(
            f'slowloris_defense_sprt_log_likelihood{{scope="{scope}",'
            f'subject="{subject}",verdict="{f.verdict.value}"}} {f.llr:.2f}'
        )
    return "\n".join(lines) + "\n"


def render_advanced_prometheus(report: AdvancedReport) -> str:
    """Render an ``AdvancedReport`` as Prometheus text-exposition metrics."""
    severity_rank = {"ok": 0, "medium": 1, "high": 2, "critical": 3}.get(report.severity, 0)
    lines = [
        "# HELP slowloris_defense_advanced_snapshots Number of analysed snapshots",
        "# TYPE slowloris_defense_advanced_snapshots gauge",
        f"slowloris_defense_advanced_snapshots {report.snapshots}",
        "# HELP slowloris_defense_advanced_attack_detected 1 if any advanced layer fired",
        "# TYPE slowloris_defense_advanced_attack_detected gauge",
        f"slowloris_defense_advanced_attack_detected {int(report.attack_detected)}",
        "# HELP slowloris_defense_advanced_findings Findings from all advanced layers",
        "# TYPE slowloris_defense_advanced_findings gauge",
        f"slowloris_defense_advanced_findings {len(report.findings)}",
        "# HELP slowloris_defense_advanced_score Evidence score per finding",
        "# TYPE slowloris_defense_advanced_score gauge",
        "# HELP slowloris_defense_advanced_fused_p Fisher-combined p-value across layers",
        "# TYPE slowloris_defense_advanced_fused_p gauge",
        f"slowloris_defense_advanced_fused_p {report.fused_p_value:.6g}",
        "# HELP slowloris_defense_advanced_severity Ordinal fused severity (0-3)",
        "# TYPE slowloris_defense_advanced_severity gauge",
        f'slowloris_defense_advanced_severity{{severity="{_prom_escape(report.severity)}"}} '
        f"{severity_rank}",
        "# HELP slowloris_defense_advanced_alert_p_threshold Decision p-value cutoff",
        "# TYPE slowloris_defense_advanced_alert_p_threshold gauge",
        f"slowloris_defense_advanced_alert_p_threshold {report.alert_p_threshold:.6g}",
        "# HELP slowloris_defense_advanced_timestamp_guard Rejected timestamp windows",
        "# TYPE slowloris_defense_advanced_timestamp_guard counter",
        f"slowloris_defense_advanced_timestamp_guard {report.timestamp_guard_triggers}",
    ]
    for f in report.findings:
        detail = f.detail
        raw_score = detail.get("max_z", detail.get("entropy", detail.get("peak_z", 0.0)))
        score = float(raw_score) if isinstance(raw_score, (int, float)) else 0.0
        method = _prom_escape(f.method)
        subject = _prom_escape(f.subject)
        lines.append(
            f'slowloris_defense_advanced_score{{method="{method}",'
            f'subject="{subject}",verdict="{f.verdict.value}"}} {score:.2f}'
        )
    return "\n".join(lines) + "\n"


def render_flood_prometheus(report: FloodReport) -> str:
    """Render a ``FloodReport`` as Prometheus text-exposition metrics."""
    by_type: dict[str, int] = {}
    for f in report.findings:
        by_type[f.attack_type.value] = by_type.get(f.attack_type.value, 0) + 1
    max_bps = max((f.bits_per_second for f in report.findings), default=0.0)

    lines = [
        "# HELP slowloris_defense_flows_total Flows in the analysed snapshot",
        "# TYPE slowloris_defense_flows_total gauge",
        f"slowloris_defense_flows_total {report.total_flows}",
        "# HELP slowloris_defense_attack_detected 1 if any flood finding was raised",
        "# TYPE slowloris_defense_attack_detected gauge",
        f"slowloris_defense_attack_detected {int(report.attack_detected)}",
        "# HELP slowloris_defense_flood_findings_total Number of offending flows",
        "# TYPE slowloris_defense_flood_findings_total gauge",
        f"slowloris_defense_flood_findings_total {len(report.findings)}",
        "# HELP slowloris_defense_flood_by_type Offending flows by attack type",
        "# TYPE slowloris_defense_flood_by_type gauge",
    ]
    for attack_type, count in sorted(by_type.items()):
        lines.append(f'slowloris_defense_flood_by_type{{type="{attack_type}"}} {count}')
    lines.append("# HELP slowloris_defense_flood_max_bps Peak bits/sec across offending flows")
    lines.append("# TYPE slowloris_defense_flood_max_bps gauge")
    lines.append(f"slowloris_defense_flood_max_bps {max_bps:.0f}")
    return "\n".join(lines) + "\n"


_HTML_STYLE = (
    "body{font-family:system-ui,sans-serif;margin:2rem;color:#111}"
    "table{border-collapse:collapse;margin-top:1rem}"
    "th,td{border:1px solid #ccc;padding:4px 10px;text-align:left}"
    ".critical{color:#b00020;font-weight:bold}.high{color:#c05600;font-weight:bold}"
    ".elevated{color:#c05600}.medium{color:#c05600}.ok{color:#0a7d33}"
)


def _html_page(title: str, body: str) -> str:
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>{escape(title)}</title><style>{_HTML_STYLE}</style></head><body>"
        f"<h1>{escape(title)}</h1>{body}</body></html>"
    )


def render_detection_html(report: DetectionReport) -> str:
    """Render a self-contained HTML report for a slow-HTTP ``DetectionReport``."""
    risk = _slow_http_risk_level(report)
    rows = []
    for a in report.assessments:
        reasons = escape("; ".join(a.reasons)) if a.reasons else "-"
        rows.append(
            f"<tr><td>{escape(a.client_ip)}</td>"
            f'<td class="{a.verdict.value}">{a.verdict.value}</td>'
            f"<td>{a.score}</td><td>{a.risk:.0f}</td><td>{a.total_connections}</td>"
            f"<td>{a.slow_connections}</td><td>{a.stalled_connections}</td>"
            f"<td>{reasons}</td></tr>"
        )
    subnet_rows = "".join(
        f"<li><b>{escape(f.subnet)}</b>: {f.distinct_ips} IPs, {f.slow_connections} slow "
        f"incomplete connections</li>"
        for f in report.subnet_findings
    )
    subnet_html = f"<h2>Distributed footprints</h2><ul>{subnet_rows}</ul>" if subnet_rows else ""
    body = (
        f'<p>Overall risk: <span class="{risk}">{risk}</span></p>'
        f"<ul><li><b>Connections</b>: {report.total_connections}</li>"
        f"<li><b>Distinct IPs</b>: {report.total_ips}</li>"
        f"<li><b>Suspicious</b>: {len(report.suspicious_ips)}</li>"
        f"<li><b>Malicious</b>: {len(report.malicious_ips)}</li></ul>"
        f"{subnet_html}"
        "<table><tr><th>Client IP</th><th>Verdict</th><th>Score</th><th>Risk</th>"
        "<th>Conns</th><th>Slow</th><th>Stalled</th><th>Reasons</th></tr>"
        f"{''.join(rows)}</table>"
    )
    return _html_page("Slow-HTTP detection report", body)


def render_trend_html(report: TrendReport) -> str:
    """Render a self-contained HTML report for a ``TrendReport``."""
    risk = "critical" if report.attack_detected else ("elevated" if report.findings else "ok")
    rows = "".join(
        f"<tr><td>{escape(f.client_ip)}</td>"
        f'<td class="{f.verdict.value}">{f.verdict.value}</td>'
        f"<td>{f.baseline:.1f}</td><td>{f.latest:.0f}</td><td>{f.cusum:.2f}</td></tr>"
        for f in report.findings
    )
    body = (
        f'<p>Overall risk: <span class="{risk}">{risk}</span></p>'
        f"<ul><li><b>Snapshots</b>: {report.snapshots}</li>"
        f"<li><b>Findings</b>: {len(report.findings)}</li></ul>"
        "<table><tr><th>Client IP</th><th>Verdict</th><th>Baseline</th>"
        "<th>Latest</th><th>CUSUM</th></tr>"
        f"{rows}</table>"
    )
    return _html_page("Slow-HTTP trend detection report", body)


def render_sprt_html(report: SprtReport) -> str:
    """Render a self-contained HTML report for a ``SprtReport``."""
    risk = "critical" if report.attack_detected else "ok"
    rows = "".join(
        f"<tr><td>{escape(f.scope)}</td><td>{escape(f.subject)}</td>"
        f'<td class="{f.verdict.value}">{f.verdict.value}</td>'
        f"<td>{f.baseline:.1f}</td><td>{f.latest:.0f}</td><td>{f.llr:.2f}</td></tr>"
        for f in report.findings
    )
    body = (
        f'<p>Overall risk: <span class="{risk}">{risk}</span></p>'
        f"<ul><li><b>Snapshots</b>: {report.snapshots}</li>"
        f"<li><b>Upper bound</b>: {report.upper_threshold:.2f}</li>"
        f"<li><b>Findings</b>: {len(report.findings)}</li></ul>"
        "<table><tr><th>Scope</th><th>Subject</th><th>Verdict</th>"
        "<th>Baseline</th><th>Latest</th><th>LLR</th></tr>"
        f"{rows}</table>"
    )
    return _html_page("Sequential likelihood detection report", body)


def render_advanced_html(report: AdvancedReport) -> str:
    """Render a self-contained HTML report for an ``AdvancedReport``."""
    risk = report.severity if report.attack_detected else "ok"
    rows = "".join(
        f"<tr><td>{escape(f.method)}</td><td>{escape(f.subject)}</td>"
        f"<td>{f.snapshot}</td><td>{escape(json.dumps(f.detail, sort_keys=True))}</td>"
        f'<td class="{f.verdict.value}">{f.verdict.value}</td></tr>'
        for f in report.findings
    )
    body = (
        f'<p>Overall risk: <span class="{risk}">{risk}</span></p>'
        f"<ul><li><b>Snapshots</b>: {report.snapshots}</li>"
        f"<li><b>Findings</b>: {len(report.findings)}</li>"
        f"<li><b>Fused p</b>: {report.fused_p_value:.6g}</li>"
        f"<li><b>Alert threshold</b>: {report.alert_p_threshold:.6g}</li>"
        f"<li><b>Tracked IPs</b>: {report.tracked_ips}</li>"
        f"<li><b>Timestamp guard</b>: {report.timestamp_guard_triggers}</li>"
        f"<li><b>HMM observations</b>: "
        f"{', '.join(f'{value:.2f}' for value in report.hmm_observations)}</li></ul>"
        "<table><tr><th>Method</th><th>Subject</th><th>Snapshot</th>"
        "<th>Detail</th><th>Verdict</th></tr>"
        f"{rows}</table>"
    )
    return _html_page("Advanced detection report", body)


def render_flood_html(report: FloodReport) -> str:
    """Render a self-contained HTML report for a ``FloodReport``."""
    risk = _flood_risk_level(report)
    rows = []
    for f in report.findings:
        service = escape(f.service) if f.service else "-"
        rows.append(
            f'<tr><td class="{f.severity}">{f.attack_type.value}</td>'
            f"<td>{f.severity}</td><td>{escape(f.src_ip)}</td>"
            f"<td>{escape(f.protocol)}/{f.src_port}</td><td>{f.dst_port}</td>"
            f"<td>{f.packets_per_second:.0f}</td><td>{f.bits_per_second:.0f}</td>"
            f"<td>{service}</td><td>{escape(f.detail)}</td></tr>"
        )
    body = (
        f'<p>Overall risk: <span class="{risk}">{risk}</span></p>'
        f"<ul><li><b>Flows</b>: {report.total_flows}</li>"
        f"<li><b>Findings</b>: {len(report.findings)}</li></ul>"
        "<table><tr><th>Attack</th><th>Severity</th><th>Source IP</th>"
        "<th>Proto/SrcPort</th><th>DstPort</th><th>pkt/s</th><th>bit/s</th>"
        "<th>Service</th><th>Detail</th></tr>"
        f"{''.join(rows)}</table>"
    )
    return _html_page("Volumetric / amplification detection report", body)


# --------------------------------------------------------------------------- #
# Configuration audit (find hardening gaps in an existing server config)
# --------------------------------------------------------------------------- #

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


_DURATION_UNITS = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}


def _parse_duration(token: str, unit_default: str) -> float | None:
    """Parse a directive time token (e.g. ``10s``, ``500ms``, ``30``) to seconds."""
    match = re.fullmatch(r"(\d+)(ms|s|m|h|d)?", token.strip())
    if not match:
        return None
    return int(match.group(1)) * _DURATION_UNITS[match.group(2) or unit_default]


def _strip_config_comments(text: str) -> str:
    """Drop `#` comments so a documented-out directive never counts as active."""
    lines: list[str] = []
    for line in text.splitlines():
        quote: str | None = None
        kept: list[str] = []
        for char in line:
            if quote:
                kept.append(char)
                if char == quote:
                    quote = None
            elif char in "\"'":
                quote = char
                kept.append(char)
            elif char == "#":
                break
            else:
                kept.append(char)
        lines.append("".join(kept))
    return "\n".join(lines)


@dataclass(frozen=True)
class HardeningCheck:
    """A single directive we expect to see in a hardened server config.

    ``pattern`` decides presence. When ``value_pattern`` is set its first capture
    group is parsed and compared against ``max_value``: a present directive whose
    value exceeds the bound is reported as ``weak`` rather than ``ok``.
    """

    id: str
    pattern: str
    severity: str
    description: str
    remediation: str
    value_pattern: str | None = None
    value_kind: str | None = None  # "duration" | "count"
    max_value: float | None = None
    duration_unit_default: str = "s"
    weak_remediation: str | None = None


@dataclass
class AuditFinding:
    """Result of one hardening check against a config.

    ``status`` is ``ok`` (present and adequate), ``missing`` (directive absent),
    or ``weak`` (present but the value is too permissive). ``passed`` is a
    convenience alias for ``status == "ok"``.
    """

    id: str
    severity: str
    description: str
    remediation: str
    passed: bool
    status: str
    observed: str | None = None


@dataclass
class AuditReport:
    """Outcome of auditing a server config for slow-HTTP hardening."""

    server: str
    total_checks: int
    passed: int
    findings: list[AuditFinding]

    @property
    def gaps(self) -> list[AuditFinding]:
        return [f for f in self.findings if not f.passed]

    @property
    def missing(self) -> list[AuditFinding]:
        return [f for f in self.findings if f.status == "missing"]

    @property
    def weak(self) -> list[AuditFinding]:
        return [f for f in self.findings if f.status == "weak"]


_NGINX_CHECKS = (
    HardeningCheck(
        "client_header_timeout",
        r"client_header_timeout\s+\d",
        "high",
        "Header read timeout limits how long a client may dribble request headers.",
        "Add `client_header_timeout 10s;` to the http block.",
        value_pattern=r"client_header_timeout\s+(\d+(?:ms|s|m|h)?)",
        value_kind="duration",
        max_value=30.0,
        weak_remediation="Lower `client_header_timeout` to <=30s (e.g. 10s).",
    ),
    HardeningCheck(
        "client_body_timeout",
        r"client_body_timeout\s+\d",
        "high",
        "Body read timeout bounds slow request-body attacks.",
        "Add `client_body_timeout 30s;`.",
        value_pattern=r"client_body_timeout\s+(\d+(?:ms|s|m|h)?)",
        value_kind="duration",
        max_value=60.0,
        weak_remediation="Lower `client_body_timeout` to <=60s (e.g. 30s).",
    ),
    HardeningCheck(
        "limit_conn",
        r"limit_conn\s+\S+\s+\d",
        "high",
        "Per-IP connection cap blunts slowloris connection hoarding.",
        "Define `limit_conn_zone` and add `limit_conn <zone> 20;`.",
        value_pattern=r"limit_conn\s+\S+\s+(\d+)",
        value_kind="count",
        max_value=100.0,
        weak_remediation="Lower the `limit_conn` per-IP cap to <=100 (e.g. 20).",
    ),
    HardeningCheck(
        "limit_req",
        r"limit_req\s+zone=",
        "medium",
        "Per-IP request-rate limit throttles HTTP floods.",
        "Define `limit_req_zone` and add `limit_req zone=<zone> burst=... nodelay;`.",
    ),
    HardeningCheck(
        "send_timeout",
        r"send_timeout\s+\d",
        "medium",
        "Send timeout drops clients that read responses too slowly.",
        "Add `send_timeout 30s;`.",
        value_pattern=r"send_timeout\s+(\d+(?:ms|s|m|h)?)",
        value_kind="duration",
        max_value=60.0,
        weak_remediation="Lower `send_timeout` to <=60s (e.g. 30s).",
    ),
    HardeningCheck(
        "keepalive_timeout",
        r"keepalive_timeout\s+\d",
        "low",
        "A short keep-alive timeout frees idle connections sooner.",
        "Add `keepalive_timeout 15s;`.",
        value_pattern=r"keepalive_timeout\s+(\d+(?:ms|s|m|h)?)",
        value_kind="duration",
        max_value=65.0,
        weak_remediation="Lower `keepalive_timeout` to <=65s (e.g. 15s).",
    ),
)

_APACHE_CHECKS = (
    HardeningCheck(
        "reqtimeout",
        r"RequestReadTimeout",
        "high",
        "mod_reqtimeout bounds how long headers/body may take to arrive.",
        "Enable mod_reqtimeout and set `RequestReadTimeout header=10-20,minrate=500`.",
    ),
    HardeningCheck(
        "conn_per_ip",
        r"QS_SrvMaxConnPerIP|MaxConnPerIP",
        "high",
        "Per-IP connection cap (mod_qos / mod_limitipconn) blunts connection hoarding.",
        "Enable mod_qos and set `QS_SrvMaxConnPerIP 20`.",
        value_pattern=r"(?:QS_SrvMaxConnPerIP|MaxConnPerIP)\s+(\d+)",
        value_kind="count",
        max_value=100.0,
        weak_remediation="Lower the per-IP connection cap to <=100 (e.g. 20).",
    ),
    HardeningCheck(
        "timeout",
        r"^\s*Timeout\s+\d",
        "medium",
        "The global Timeout bounds slow request/response phases.",
        "Set `Timeout 30`.",
        value_pattern=r"^\s*Timeout\s+(\d+)",
        value_kind="duration",
        max_value=60.0,
        weak_remediation="Lower `Timeout` to <=60 seconds (e.g. 30).",
    ),
    HardeningCheck(
        "keepalive_timeout",
        r"KeepAliveTimeout\s+\d",
        "low",
        "A short KeepAliveTimeout frees idle connections sooner.",
        "Set `KeepAliveTimeout 15`.",
        value_pattern=r"KeepAliveTimeout\s+(\d+)",
        value_kind="duration",
        max_value=65.0,
        weak_remediation="Lower `KeepAliveTimeout` to <=65 seconds (e.g. 15).",
    ),
)

_HAPROXY_CHECKS = (
    HardeningCheck(
        "timeout_http_request",
        r"timeout\s+http-request",
        "high",
        "`timeout http-request` caps how long the full request may take to arrive.",
        "Add `timeout http-request 10s` to defaults/frontend.",
        value_pattern=r"timeout\s+http-request\s+(\d+(?:ms|s|m|h)?)",
        value_kind="duration",
        max_value=30.0,
        duration_unit_default="ms",
        weak_remediation="Lower `timeout http-request` to <=30s (e.g. 10s).",
    ),
    HardeningCheck(
        "conn_limit",
        r"sc0_conn_cur|maxconn\s+\d",
        "high",
        "A per-IP stick-table connection limit (or maxconn) caps concurrency.",
        "Track src in a stick-table and reject when `sc0_conn_cur` exceeds a cap.",
    ),
    HardeningCheck(
        "timeout_client",
        r"timeout\s+client",
        "medium",
        "`timeout client` drops idle/slow client connections.",
        "Add `timeout client 30s`.",
        value_pattern=r"timeout\s+client\s+(\d+(?:ms|s|m|h)?)",
        value_kind="duration",
        max_value=60.0,
        duration_unit_default="ms",
        weak_remediation="Lower `timeout client` to <=60s (e.g. 30s).",
    ),
    HardeningCheck(
        "timeout_keep_alive",
        r"timeout\s+http-keep-alive",
        "low",
        "A short keep-alive timeout frees idle connections sooner.",
        "Add `timeout http-keep-alive 15s`.",
        value_pattern=r"timeout\s+http-keep-alive\s+(\d+(?:ms|s|m|h)?)",
        value_kind="duration",
        max_value=65.0,
        duration_unit_default="ms",
        weak_remediation="Lower `timeout http-keep-alive` to <=65s (e.g. 15s).",
    ),
)

_AUDIT_CHECKS = {
    "nginx": _NGINX_CHECKS,
    "apache": _APACHE_CHECKS,
    "haproxy": _HAPROXY_CHECKS,
}


_AUDIT_FLAGS = re.IGNORECASE | re.MULTILINE


def _evaluate_check(check: HardeningCheck, config_text: str) -> AuditFinding:
    status = "ok"
    observed: str | None = None
    remediation = check.remediation

    if re.search(check.pattern, config_text, _AUDIT_FLAGS) is None:
        status = "missing"
    elif check.value_pattern is not None and check.max_value is not None:
        match = re.search(check.value_pattern, config_text, _AUDIT_FLAGS)
        if match is not None:
            token = match.group(1)
            if check.value_kind == "duration":
                value = _parse_duration(token, check.duration_unit_default)
            else:
                value = float(token)
            if value is not None and value > check.max_value:
                status = "weak"
                observed = token
                remediation = check.weak_remediation or check.remediation

    return AuditFinding(
        id=check.id,
        severity=check.severity,
        description=check.description,
        remediation=remediation,
        passed=status == "ok",
        status=status,
        observed=observed,
    )


def audit_config(server: str, config_text: str) -> AuditReport:
    """Check an existing server config for slow-HTTP hardening gaps."""
    try:
        checks = _AUDIT_CHECKS[server]
    except KeyError:
        raise ValueError(
            f"unsupported server {server!r}; choose from {list(_AUDIT_CHECKS)}"
        ) from None

    active_text = _strip_config_comments(config_text)
    findings = [_evaluate_check(c, active_text) for c in checks]
    passed = sum(1 for f in findings if f.passed)
    return AuditReport(
        server=server,
        total_checks=len(findings),
        passed=passed,
        findings=findings,
    )


def audit_report_to_dict(report: AuditReport) -> dict[str, object]:
    """Serialise an ``AuditReport`` to plain JSON-compatible data."""
    return {
        "server": report.server,
        "total_checks": report.total_checks,
        "passed": report.passed,
        "gaps": len(report.gaps),
        "missing": len(report.missing),
        "weak": len(report.weak),
        "findings": [asdict(f) for f in report.findings],
    }


def audit_has_gap_at_or_above(report: AuditReport, min_severity: str) -> bool:
    """True if any failing check is at least ``min_severity`` severe."""
    threshold = _SEVERITY_RANK[min_severity]
    return any(_SEVERITY_RANK.get(f.severity, 0) >= threshold for f in report.gaps)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


@click.group(help="Detect and mitigate slow-HTTP (slowloris) attacks.")
@click.version_option(version=__version__)
def cli() -> None:
    pass


@cli.command("detect")
@click.option(
    "--input",
    "input_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="JSON connection snapshot to analyse (default: read from stdin)",
)
@click.option(
    "--report",
    "report_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write the JSON detection report to this path (default: stdout)",
)
@click.option("--min-age", type=float, default=DetectorConfig.min_age_seconds, show_default=True)
@click.option(
    "--slow-bps",
    type=float,
    default=DetectorConfig.slow_bytes_per_second,
    show_default=True,
    help="Bytes/sec at or below which an incomplete request is 'slow'",
)
@click.option(
    "--max-conns",
    type=int,
    default=DetectorConfig.max_connections_per_ip,
    show_default=True,
    help="Concurrent connections per IP above which it is suspicious",
)
@click.option(
    "--max-idle",
    type=float,
    default=DetectorConfig.max_idle_seconds,
    show_default=True,
)
@click.option(
    "--distributed-min-ips",
    type=int,
    default=DetectorConfig.distributed_min_ips,
    show_default=True,
    help="Distinct IPs in one subnet needed for a distributed verdict",
)
@click.option(
    "--subnet-v4-prefix",
    type=int,
    default=DetectorConfig.subnet_v4_prefix,
    show_default=True,
)
@click.option(
    "--subnet-v6-prefix",
    type=int,
    default=DetectorConfig.subnet_v6_prefix,
    show_default=True,
)
@click.option(
    "--report-html",
    "html_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write a self-contained HTML detection report to this path",
)
@click.option(
    "--report-prometheus",
    "prometheus_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write Prometheus text-exposition metrics to this path",
)
def detect_cmd(
    input_path: str | None,
    report_path: str | None,
    min_age: float,
    slow_bps: float,
    max_conns: int,
    max_idle: float,
    distributed_min_ips: int,
    subnet_v4_prefix: int,
    subnet_v6_prefix: int,
    html_path: str | None,
    prometheus_path: str | None,
) -> None:
    """Analyse a connection snapshot; exit non-zero if an attack is detected."""
    raw = Path(input_path).read_text() if input_path else sys.stdin.read()
    samples = load_samples(raw)
    config = DetectorConfig(
        min_age_seconds=min_age,
        slow_bytes_per_second=slow_bps,
        max_connections_per_ip=max_conns,
        max_idle_seconds=max_idle,
        distributed_min_ips=distributed_min_ips,
        subnet_v4_prefix=subnet_v4_prefix,
        subnet_v6_prefix=subnet_v6_prefix,
    )
    report = detect(samples, config)
    payload = json.dumps(report_to_dict(report), indent=2)

    if html_path:
        Path(html_path).write_text(render_detection_html(report))
    if prometheus_path:
        Path(prometheus_path).write_text(render_detection_prometheus(report))

    if report_path:
        Path(report_path).write_text(payload + "\n")
        log.info(
            "detection complete",
            malicious=len(report.malicious_ips),
            suspicious=len(report.suspicious_ips),
            report=report_path,
        )
    elif not (html_path or prometheus_path):
        click.echo(payload)

    if report.attack_detected:
        raise SystemExit(1)


@cli.command("detect-trend")
@click.option(
    "--input",
    "input_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="JSON array of connection snapshots (default: read from stdin)",
)
@click.option(
    "--report",
    "report_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write the JSON trend report to this path (default: stdout)",
)
@click.option("--alpha", type=float, default=TrendConfig.alpha, show_default=True)
@click.option("--slack", type=float, default=TrendConfig.slack, show_default=True)
@click.option("--threshold", type=float, default=TrendConfig.threshold, show_default=True)
@click.option(
    "--report-html",
    "html_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write a self-contained HTML trend report to this path",
)
@click.option(
    "--report-prometheus",
    "prometheus_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write Prometheus text-exposition metrics to this path",
)
def detect_trend_cmd(
    input_path: str | None,
    report_path: str | None,
    alpha: float,
    slack: float,
    threshold: float,
    html_path: str | None,
    prometheus_path: str | None,
) -> None:
    """Detect sustained slow-HTTP growth across snapshots; exit 1 on attack."""
    raw = Path(input_path).read_text() if input_path else sys.stdin.read()
    data = json.loads(raw)
    if not isinstance(data, list):
        raise click.ClickException("trend input must be a JSON array of snapshots")
    snapshots = [load_samples(json.dumps(snapshot)) for snapshot in data]
    report = detect_trend(snapshots, TrendConfig(alpha=alpha, slack=slack, threshold=threshold))
    payload = json.dumps(trend_report_to_dict(report), indent=2)
    if html_path:
        Path(html_path).write_text(render_trend_html(report))
    if prometheus_path:
        Path(prometheus_path).write_text(render_trend_prometheus(report))
    if report_path:
        Path(report_path).write_text(payload + "\n")
    elif not (html_path or prometheus_path):
        click.echo(payload)
    if report.attack_detected:
        raise SystemExit(1)


@cli.command("detect-sprt")
@click.option(
    "--input",
    "input_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="JSON array of connection snapshots (default: read from stdin)",
)
@click.option(
    "--report",
    "report_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write the JSON SPRT report to this path (default: stdout)",
)
@click.option(
    "--alpha",
    type=float,
    default=SprtConfig.alpha,
    show_default=True,
    help="Maximum false-alarm probability",
)
@click.option(
    "--beta",
    type=float,
    default=SprtConfig.beta,
    show_default=True,
    help="Maximum missed-detection probability",
)
@click.option(
    "--lift",
    type=float,
    default=SprtConfig.lift,
    show_default=True,
    help="Attack-to-normal rate ratio under H1",
)
@click.option(
    "--smoothing",
    type=float,
    default=SprtConfig.smoothing,
    show_default=True,
    help="EWMA weight when updating a subject's normal rate",
)
@click.option(
    "--min-baseline",
    type=float,
    default=SprtConfig.min_baseline,
    show_default=True,
    help="Floor for an initially idle subject's normal rate",
)
@click.option(
    "--report-html",
    "html_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write a self-contained HTML SPRT report to this path",
)
@click.option(
    "--report-prometheus",
    "prometheus_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write Prometheus text-exposition metrics to this path",
)
def detect_sprt_cmd(
    input_path: str | None,
    report_path: str | None,
    alpha: float,
    beta: float,
    lift: float,
    smoothing: float,
    min_baseline: float,
    html_path: str | None,
    prometheus_path: str | None,
) -> None:
    """Sequential likelihood detector for per-IP and cross-subnet botnets; exit 1 on attack."""
    raw = Path(input_path).read_text() if input_path else sys.stdin.read()
    data = json.loads(raw)
    if not isinstance(data, list):
        raise click.ClickException("sprt input must be a JSON array of snapshots")
    snapshots = [load_samples(json.dumps(snapshot)) for snapshot in data]
    config = SprtConfig(
        alpha=alpha,
        beta=beta,
        lift=lift,
        smoothing=smoothing,
        min_baseline=min_baseline,
    )
    report = detect_sprt(snapshots, config)
    payload = json.dumps(sprt_report_to_dict(report), indent=2)
    if html_path:
        Path(html_path).write_text(render_sprt_html(report))
    if prometheus_path:
        Path(prometheus_path).write_text(render_sprt_prometheus(report))
    if report_path:
        Path(report_path).write_text(payload + "\n")
    elif not (html_path or prometheus_path):
        click.echo(payload)
    if report.attack_detected:
        raise SystemExit(1)


@cli.command("detect-advanced")
@click.option(
    "--input",
    "input_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="JSON array of connection snapshots (default: read from stdin)",
)
@click.option(
    "--report",
    "report_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write the JSON advanced report to this path (default: stdout)",
)
@click.option(
    "--z-threshold",
    type=float,
    default=AdvancedConfig.z_threshold,
    show_default=True,
    help="Robust z-score at which a feature counts as breached",
)
@click.option(
    "--mad-floor",
    type=float,
    default=AdvancedConfig.mad_floor,
    show_default=True,
    help="Floor replacing a zero MAD in the robust z-score",
)
@click.option(
    "--bucket-seconds",
    type=float,
    default=AdvancedConfig.bucket_seconds,
    show_default=True,
    help="Width of a timestamp bucket for the entropy layer",
)
@click.option(
    "--min-new-sources",
    type=int,
    default=AdvancedConfig.min_new_sources,
    show_default=True,
    help="Distinct new IPs required for an entropy finding",
)
@click.option(
    "--min-distinct-prefixes",
    type=int,
    default=AdvancedConfig.min_distinct_prefixes,
    show_default=True,
    help="Distinct source prefixes required for an entropy finding",
)
@click.option(
    "--entropy-threshold",
    type=float,
    default=AdvancedConfig.entropy_threshold,
    show_default=True,
    help="Minimum normalised prefix entropy for a burst",
)
@click.option(
    "--stay",
    type=float,
    default=AdvancedConfig.stay,
    show_default=True,
    help="HMM probability of staying in the normal state",
)
@click.option(
    "--persist",
    type=float,
    default=AdvancedConfig.persist,
    show_default=True,
    help="HMM probability of staying in the attack state",
)
@click.option(
    "--max-tracked-ips",
    type=int,
    default=AdvancedConfig.max_tracked_ips,
    show_default=True,
    help="Hard cap on tracked source IPs",
)
@click.option(
    "--history-ttl-seconds",
    type=float,
    default=AdvancedConfig.history_ttl_seconds,
    show_default=True,
    help="Discard IP history older than this many seconds",
)
@click.option(
    "--alert-p-threshold",
    type=float,
    default=AdvancedConfig.alert_p_threshold,
    show_default=True,
    help="Alert when Fisher-combined p-value is below this threshold",
)
@click.option(
    "--calibrated-threshold",
    "calibrated_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Read alert_p_threshold from a benchmark_advanced JSON report",
)
@click.option(
    "--report-html",
    "html_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write a self-contained HTML advanced report to this path",
)
@click.option(
    "--report-prometheus",
    "prometheus_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write Prometheus text-exposition metrics to this path",
)
def detect_advanced_cmd(
    input_path: str | None,
    report_path: str | None,
    z_threshold: float,
    mad_floor: float,
    bucket_seconds: float,
    min_new_sources: int,
    min_distinct_prefixes: int,
    entropy_threshold: float,
    stay: float,
    persist: float,
    max_tracked_ips: int,
    history_ttl_seconds: float,
    alert_p_threshold: float,
    calibrated_path: str | None,
    html_path: str | None,
    prometheus_path: str | None,
) -> None:
    """Robust MAD, source-entropy, and HMM detection; exit 1 when fused p is low."""
    raw = Path(input_path).read_text() if input_path else sys.stdin.read()
    data = json.loads(raw)
    if not isinstance(data, list):
        raise click.ClickException("advanced input must be a JSON array of snapshots")
    snapshots = [load_samples(json.dumps(snapshot)) for snapshot in data]
    config = AdvancedConfig(
        z_threshold=z_threshold,
        mad_floor=mad_floor,
        bucket_seconds=bucket_seconds,
        min_new_sources=min_new_sources,
        min_distinct_prefixes=min_distinct_prefixes,
        entropy_threshold=entropy_threshold,
        stay=stay,
        persist=persist,
        max_tracked_ips=max_tracked_ips,
        history_ttl_seconds=history_ttl_seconds,
        alert_p_threshold=alert_p_threshold,
    )
    if calibrated_path:
        calibration = json.loads(Path(calibrated_path).read_text())
        threshold = calibration.get("alert_p_threshold")
        if not isinstance(threshold, (int, float)) or not 0 < threshold < 1:
            raise click.ClickException("calibrated threshold must be in (0, 1)")
        config = replace(config, alert_p_threshold=float(threshold))
    report = detect_advanced(snapshots, config)
    payload = json.dumps(advanced_report_to_dict(report), indent=2)
    if html_path:
        Path(html_path).write_text(render_advanced_html(report))
    if prometheus_path:
        Path(prometheus_path).write_text(render_advanced_prometheus(report))
    if report_path:
        Path(report_path).write_text(payload + "\n")
    elif not (html_path or prometheus_path):
        click.echo(payload)
    if report.attack_detected:
        raise SystemExit(1)


@cli.command("harden")
@click.argument("server", type=click.Choice(SUPPORTED_SERVERS))
@click.option(
    "--header-timeout", type=int, default=MitigationParams.header_timeout, show_default=True
)
@click.option("--body-timeout", type=int, default=MitigationParams.body_timeout, show_default=True)
@click.option(
    "--max-conns",
    type=int,
    default=MitigationParams.max_connections_per_ip,
    show_default=True,
)
@click.option(
    "--rate-per-minute",
    type=int,
    default=MitigationParams.request_rate_per_minute,
    show_default=True,
)
@click.option(
    "--output",
    "output_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write the config to this path (default: stdout)",
)
def harden_cmd(
    server: str,
    header_timeout: int,
    body_timeout: int,
    max_conns: int,
    rate_per_minute: int,
    output_path: str | None,
) -> None:
    """Print hardening configuration for SERVER (nginx, apache, haproxy)."""
    params = MitigationParams(
        header_timeout=header_timeout,
        body_timeout=body_timeout,
        max_connections_per_ip=max_conns,
        request_rate_per_minute=rate_per_minute,
    )
    config = generate_mitigation(server, params)
    if output_path:
        Path(output_path).write_text(config)
        log.info("wrote mitigation config", server=server, output=output_path)
    else:
        click.echo(config)


@cli.command("detect-flood")
@click.option(
    "--input",
    "input_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="JSON network-flow snapshot to analyse (default: read from stdin)",
)
@click.option(
    "--report",
    "report_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write the JSON flood report to this path (default: stdout)",
)
@click.option("--syn-pps", type=float, default=FloodDetectorConfig.syn_pps, show_default=True)
@click.option("--udp-pps", type=float, default=FloodDetectorConfig.udp_pps, show_default=True)
@click.option("--icmp-pps", type=float, default=FloodDetectorConfig.icmp_pps, show_default=True)
@click.option(
    "--amp-bytes",
    type=float,
    default=FloodDetectorConfig.amplification_min_avg_bytes,
    show_default=True,
    help="Min avg response size (bytes/pkt) for an amplifier flow to count",
)
@click.option(
    "--amp-pps",
    type=float,
    default=FloodDetectorConfig.amplification_min_pps,
    show_default=True,
)
@click.option(
    "--distributed-total-pps",
    type=float,
    default=FloodDetectorConfig.distributed_total_pps,
    show_default=True,
    help="Combined packet rate at which many small sources count as a flood",
)
@click.option(
    "--distributed-min-sources",
    type=int,
    default=FloodDetectorConfig.distributed_min_sources,
    show_default=True,
)
@click.option(
    "--report-html",
    "html_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write a self-contained HTML flood report to this path",
)
@click.option(
    "--report-prometheus",
    "prometheus_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write Prometheus text-exposition metrics to this path",
)
def detect_flood_cmd(
    input_path: str | None,
    report_path: str | None,
    syn_pps: float,
    udp_pps: float,
    icmp_pps: float,
    amp_bytes: float,
    amp_pps: float,
    distributed_total_pps: float,
    distributed_min_sources: int,
    html_path: str | None,
    prometheus_path: str | None,
) -> None:
    """Analyse a flow snapshot for volumetric/amplification attacks; exit 1 if found."""
    raw = Path(input_path).read_text() if input_path else sys.stdin.read()
    flows = load_flows(raw)
    config = FloodDetectorConfig(
        syn_pps=syn_pps,
        udp_pps=udp_pps,
        icmp_pps=icmp_pps,
        amplification_min_avg_bytes=amp_bytes,
        amplification_min_pps=amp_pps,
        distributed_total_pps=distributed_total_pps,
        distributed_min_sources=distributed_min_sources,
    )
    report = detect_floods(flows, config)
    payload = json.dumps(flood_report_to_dict(report), indent=2)

    if html_path:
        Path(html_path).write_text(render_flood_html(report))
    if prometheus_path:
        Path(prometheus_path).write_text(render_flood_prometheus(report))

    if report_path:
        Path(report_path).write_text(payload + "\n")
        log.info("flood analysis complete", findings=len(report.findings), report=report_path)
    elif not (html_path or prometheus_path):
        click.echo(payload)

    if report.attack_detected:
        raise SystemExit(1)


@cli.command("harden-net")
@click.argument("target", type=click.Choice(SUPPORTED_NET_TARGETS))
@click.option(
    "--syn-rate",
    type=int,
    default=NetworkMitigationParams.syn_rate_per_second,
    show_default=True,
    help="Accepted new SYNs per second (iptables/nftables)",
)
@click.option(
    "--udp-rate",
    type=int,
    default=NetworkMitigationParams.udp_rate_per_second,
    show_default=True,
)
@click.option(
    "--icmp-rate",
    type=int,
    default=NetworkMitigationParams.icmp_rate_per_second,
    show_default=True,
)
@click.option(
    "--output",
    "output_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write the config to this path (default: stdout)",
)
def harden_net_cmd(
    target: str,
    syn_rate: int,
    udp_rate: int,
    icmp_rate: int,
    output_path: str | None,
) -> None:
    """Print network-layer hardening for TARGET (linux-sysctl, iptables)."""
    params = NetworkMitigationParams(
        syn_rate_per_second=syn_rate,
        udp_rate_per_second=udp_rate,
        icmp_rate_per_second=icmp_rate,
    )
    config = generate_network_mitigation(target, params)
    if output_path:
        Path(output_path).write_text(config)
        log.info("wrote network mitigation config", target=target, output=output_path)
    else:
        click.echo(config)


@cli.command("audit")
@click.argument("server", type=click.Choice(SUPPORTED_SERVERS))
@click.argument("config_file", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--report",
    "report_path",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write the JSON audit report to this path (default: stdout)",
)
@click.option(
    "--fail-severity",
    type=click.Choice(["low", "medium", "high"]),
    default="high",
    show_default=True,
    help="Exit non-zero if any gap is at least this severe",
)
def audit_cmd(
    server: str,
    config_file: str,
    report_path: str | None,
    fail_severity: str,
) -> None:
    """Audit an existing SERVER CONFIG_FILE for slow-HTTP hardening gaps."""
    report = audit_config(server, Path(config_file).read_text())
    payload = json.dumps(audit_report_to_dict(report), indent=2)

    if report_path:
        Path(report_path).write_text(payload + "\n")
        log.info(
            "audit complete",
            server=server,
            passed=report.passed,
            gaps=len(report.gaps),
            report=report_path,
        )
    else:
        click.echo(payload)

    if audit_has_gap_at_or_above(report, fail_severity):
        raise SystemExit(1)


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
