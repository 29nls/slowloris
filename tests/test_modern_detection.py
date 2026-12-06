"""Tests for upgraded statistical / distributed detection methods."""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

import defense
from defense import (
    AdvancedConfig,
    AdvancedFinding,
    AdvancedReport,
    AttackType,
    ConnectionSample,
    DetectorConfig,
    FloodDetectorConfig,
    NetworkFlow,
    SprtConfig,
    TrendConfig,
    Verdict,
    advanced_report_to_dict,
    audit_config,
    benchmark_advanced,
    cli,
    detect,
    detect_advanced,
    detect_floods,
    detect_sprt,
    detect_trend,
    generate_mitigation,
    generate_network_mitigation,
    render_advanced_html,
    render_advanced_prometheus,
    render_sprt_html,
    render_sprt_prometheus,
    render_trend_html,
    render_trend_prometheus,
    report_to_dict,
    sprt_report_to_dict,
    trend_report_to_dict,
)


def _conn(ip: str, **kw: object) -> ConnectionSample:
    defaults: dict[str, object] = dict(
        client_ip=ip,
        age_seconds=30.0,
        bytes_received=40,
        request_complete=False,
        idle_seconds=0.0,  # slow but not visibly stalled: per-IP verdict is only suspicious
    )
    defaults.update(kw)
    return ConnectionSample(**defaults)  # type: ignore[arg-type]


def test_distributed_slowloris_in_one_subnet_is_flagged() -> None:
    samples = [_conn(f"10.0.0.{i}") for i in range(1, 7) for _ in range(4)]
    report = detect(samples)
    assert len(report.subnet_findings) == 1
    finding = report.subnet_findings[0]
    assert finding.subnet == "10.0.0.0/24"
    assert finding.distinct_ips == 6
    baseline = detect(samples, DetectorConfig(distributed_min_ips=7))
    assert all(a.verdict is Verdict.SUSPICIOUS for a in baseline.assessments)
    assert report.attack_detected
    assert [a.verdict for a in report.assessments].count(Verdict.MALICIOUS) == 6
    assert all("distributed slowloris" in a.reasons[-1] for a in report.assessments)
    assert len(report.malicious_ips) == 6
    payload = report_to_dict(report)
    assert {"assessments", "attack_detected", "malicious_ips", "suspicious_ips"} <= payload.keys()
    assessments = payload["assessments"]
    assert isinstance(assessments, list)
    assert "score" in assessments[0]
    json.dumps(payload)


def test_distributed_threshold_is_wired() -> None:
    samples = [_conn(f"10.0.0.{i}") for i in range(1, 7) for _ in range(4)]
    report = detect(samples, DetectorConfig(distributed_min_ips=7))
    assert report.subnet_findings == []
    assert not report.attack_detected
    assert all(a.verdict is Verdict.SUSPICIOUS for a in report.assessments)


def test_distributed_ipv6_uses_prefix64() -> None:
    samples = [_conn(f"2001:db8::{i}") for i in range(1, 7) for _ in range(4)]
    report = detect(samples)
    assert [f.subnet for f in report.subnet_findings] == ["2001:db8::/64"]


def test_continuous_risk_and_confidence_grow_with_samples() -> None:
    one = detect([_conn("1.1.1.1")]).assessments[0]
    many = detect([_conn("1.1.1.1") for _ in range(25)]).assessments[0]
    assert 0.0 <= one.risk <= many.risk <= 100.0
    assert one.confidence < many.confidence
    assert many.risk > 70


def test_trend_catches_sustained_growth_but_not_stable_load() -> None:
    def snapshot(count: int) -> list[ConnectionSample]:
        return [_conn("6.6.6.6") for _ in range(count)]

    stable = detect_trend([snapshot(3), snapshot(3), snapshot(3), snapshot(3)])
    assert stable.findings == []
    assert not stable.attack_detected

    growing = detect_trend([snapshot(3), snapshot(3), snapshot(3), snapshot(20), snapshot(40)])
    assert growing.attack_detected
    finding = growing.findings[0]
    assert finding.client_ip == "6.6.6.6"
    assert finding.verdict is Verdict.MALICIOUS
    assert finding.latest == 40
    assert finding.cusum >= TrendConfig.threshold
    json.dumps(trend_report_to_dict(growing))


def test_trend_config_rejects_bad_alpha() -> None:
    with pytest.raises(ValueError, match="alpha"):
        TrendConfig(alpha=0)


def test_trend_cli_exits_one_on_attack() -> None:
    def conn() -> dict[str, object]:
        return {
            "client_ip": "6.6.6.6",
            "age_seconds": 30,
            "bytes_received": 40,
            "request_complete": False,
            "idle_seconds": 10,
        }

    snapshots = [[conn()] * 3, [conn()] * 3, [conn()] * 20]
    result = CliRunner().invoke(cli, ["detect-trend"], input=json.dumps(snapshots))
    assert result.exit_code == 1
    assert '"attack_detected": true' in result.output


def test_trend_observability_and_cli_wiring(tmp_path) -> None:
    def conn() -> dict[str, object]:
        return {
            "client_ip": "6.6.6.6",
            "age_seconds": 30,
            "bytes_received": 40,
            "request_complete": False,
            "idle_seconds": 10,
        }

    snapshots = [[conn()] * 3, [conn()] * 3, [conn()] * 20]
    report = detect_trend([[_conn("6.6.6.6") for _ in range(n)] for n in (3, 3, 20)])
    prom = render_trend_prometheus(report)
    assert prom.count("# HELP") == prom.count("# TYPE")
    assert "slowloris_defense_trend_cusum" in prom
    html = render_trend_html(report)
    assert "<!doctype html>" in html
    assert "CUSUM" in html

    html_path = tmp_path / "trend.html"
    prom_path = tmp_path / "trend.prom"
    result = CliRunner().invoke(
        cli,
        [
            "detect-trend",
            "--report-html",
            str(html_path),
            "--report-prometheus",
            str(prom_path),
        ],
        input=json.dumps(snapshots),
    )
    assert result.exit_code == 1
    assert "attack_detected" not in result.output
    assert "CUSUM" in html_path.read_text()
    assert "slowloris_defense_trend_attack_detected 1" in prom_path.read_text()


def test_distributed_flood_below_single_flow_threshold() -> None:
    flows = [
        NetworkFlow(
            protocol="tcp",
            src_ip=f"192.0.2.{i}",
            src_port=1000 + i,
            dst_port=80,
            packets=400,
            bytes=24_000,
            syn_only=True,
        )
        for i in range(1, 7)
    ]
    report = detect_floods(flows)
    assert report.attack_detected
    finding = report.findings[0]
    assert finding.attack_type is AttackType.DISTRIBUTED
    assert finding.packets_per_second == 2400
    assert "6 sources" in finding.src_ip

    strict = detect_floods(flows, FloodDetectorConfig(distributed_total_pps=10_000))
    assert not strict.attack_detected


def test_comment_out_directive_is_not_active() -> None:
    cfg = generate_mitigation("nginx").replace(
        "client_header_timeout 10s;", "# client_header_timeout 10s;"
    )
    report = audit_config("nginx", cfg)
    assert "client_header_timeout" in {f.id for f in report.missing}


def test_inline_comment_keeps_directive() -> None:
    cfg = generate_mitigation("nginx").replace(
        "client_header_timeout 10s;", "client_header_timeout 10s; # keep this"
    )
    report = audit_config("nginx", cfg)
    assert "client_header_timeout" not in {f.id for f in report.gaps}


def test_sprt_catches_sustained_growth_but_not_stable_load() -> None:
    def snapshot(count: int) -> list[ConnectionSample]:
        return [_conn("7.7.7.7") for _ in range(count)]

    stable = detect_sprt([snapshot(3), snapshot(3), snapshot(3), snapshot(3)])
    assert stable.findings == []
    assert not stable.attack_detected

    growing = detect_sprt([snapshot(3), snapshot(3), snapshot(3), snapshot(20), snapshot(40)])
    assert growing.attack_detected
    finding = next(f for f in growing.findings if f.scope == "ip")
    assert finding.subject == "7.7.7.7"
    assert finding.verdict is Verdict.MALICIOUS
    assert finding.llr >= growing.upper_threshold
    json.dumps(sprt_report_to_dict(growing))


def test_sprt_catches_cross_subnet_botnet_that_trend_and_subnet_detectors_miss() -> None:
    def spread(size: int) -> list[ConnectionSample]:
        return [_conn(f"10.{i}.0.1") for i in range(1, size + 1)]

    snapshots = [spread(3), spread(3), spread(3), spread(40)]
    report = detect_sprt(snapshots)
    assert any(f.scope == "sources" and f.subject == "*" for f in report.findings)

    # Each source is steady at one connection and lives in its own /24.
    assert detect_trend(snapshots).findings == []
    assert not detect(snapshots[-1]).attack_detected


def test_sprt_config_rejects_bad_error_budget_and_effect_size() -> None:
    with pytest.raises(ValueError, match="alpha \\+ beta"):
        SprtConfig(alpha=0.6, beta=0.5)
    with pytest.raises(ValueError, match="lift"):
        SprtConfig(lift=1.0)


def test_sprt_renderers_and_cli(tmp_path) -> None:
    raw = [
        [
            {
                "client_ip": "8.8.8.8",
                "age_seconds": 30,
                "bytes_received": 40,
                "request_complete": False,
                "idle_seconds": 0,
            }
            for _ in range(count)
        ]
        for count in (3, 3, 3, 20, 40)
    ]
    input_path = tmp_path / "sprt-input.json"
    input_path.write_text(json.dumps(raw))
    result = CliRunner().invoke(
        cli,
        [
            "detect-sprt",
            "--input",
            str(input_path),
            "--report",
            str(tmp_path / "sprt.json"),
            "--report-html",
            str(tmp_path / "sprt.html"),
            "--report-prometheus",
            str(tmp_path / "sprt.prom"),
            "--alpha",
            "0.02",
            "--beta",
            "0.05",
            "--lift",
            "4",
            "--smoothing",
            "0.5",
            "--min-baseline",
            "2",
        ],
    )
    assert result.exit_code == 1
    payload = json.loads((tmp_path / "sprt.json").read_text())
    assert payload["attack_detected"] is True
    assert "slowloris_defense_sprt_log_likelihood" in (tmp_path / "sprt.prom").read_text()
    assert "8.8.8.8" in (tmp_path / "sprt.html").read_text()


def test_sprt_prometheus_pairs_help_and_type() -> None:
    report = detect_sprt([[_conn("9.9.9.9") for _ in range(3)] for _ in range(3)])
    prometheus = render_sprt_prometheus(report)
    for metric in (
        "snapshots",
        "attack_detected",
        "findings",
        "upper_threshold",
        "log_likelihood",
    ):
        assert f"# HELP slowloris_defense_sprt_{metric}" in prometheus
        assert f"# TYPE slowloris_defense_sprt_{metric} gauge" in prometheus
    assert "8.8.8.8" not in render_sprt_html(report)


def test_advanced_mad_flags_multi_feature_shift_but_not_stable_load() -> None:
    def baseline() -> list[ConnectionSample]:
        return [
            _conn("11.1.1.1", age_seconds=10, bytes_received=1000, idle_seconds=1) for _ in range(2)
        ]

    snapshots = [baseline() for _ in range(4)]
    quiet = detect_advanced(snapshots + [baseline()])
    assert quiet.findings == []
    assert not quiet.attack_detected

    shifted = [
        _conn("11.1.1.1", age_seconds=60, bytes_received=300, idle_seconds=12) for _ in range(12)
    ]
    report = detect_advanced(snapshots + [shifted])
    mad = next(f for f in report.findings if f.method == "mad")
    assert mad.subject == "11.1.1.1"
    assert len(mad.detail["features"]) >= 2  # type: ignore[arg-type]
    assert report.attack_detected
    assert report.fused_p_value < 0.05
    assert report.severity in ("medium", "high", "critical")
    assert report.tracked_ips == 1
    json.dumps(advanced_report_to_dict(report))


def test_advanced_entropy_flags_cross_prefix_burst_only() -> None:
    baseline = [_conn("2.0.0.1"), _conn("3.0.0.1")]
    snapshots = [baseline for _ in range(5)]

    spread = [_conn(f"10.{i}.0.1") for i in range(1, 7)]
    report = detect_advanced(snapshots + [spread])
    entropy = next(f for f in report.findings if f.method == "entropy")
    assert entropy.detail["new_sources"] == 6
    assert entropy.detail["distinct_prefixes"] == 6
    assert entropy.detail["entropy"] == 1.0

    same_prefix = [_conn(f"10.0.0.{i}") for i in range(1, 7)]
    assert not detect_advanced(snapshots + [same_prefix]).attack_detected

    two_prefixes = [_conn(f"10.{i % 2}.0.{i}") for i in range(1, 6)]
    narrow = detect_advanced(snapshots + [two_prefixes])
    assert not any(f.method == "entropy" for f in narrow.findings)
    assert not narrow.attack_detected

    widened = detect_advanced(
        snapshots + [two_prefixes],
        AdvancedConfig(min_distinct_prefixes=2),
    )
    assert any(f.method == "entropy" for f in widened.findings)


def test_advanced_timestamp_buckets_are_used() -> None:
    snapshots = [
        [_conn(ip, timestamp=float(i + 1)) for ip in ("5.0.0.1", "6.0.0.1")] for i in range(4)
    ]
    burst = [_conn(f"20.{i}.0.1", timestamp=5.2) for i in range(1, 7)]
    report = detect_advanced(snapshots + [burst], AdvancedConfig(bucket_seconds=1.0))
    entropy = next(f for f in report.findings if f.method == "entropy")
    assert entropy.subject == "bucket:5"


def test_advanced_hmm_flags_sustained_regime_but_not_transient_spike() -> None:
    baseline = [
        _conn("12.1.1.1", age_seconds=10, bytes_received=1000, idle_seconds=1) for _ in range(2)
    ]
    quiet = [
        _conn("12.1.1.1", age_seconds=10, bytes_received=1000, idle_seconds=1) for _ in range(2)
    ]
    spike = [
        _conn("12.1.1.1", age_seconds=10, bytes_received=1000, idle_seconds=1) for _ in range(7)
    ]

    transient = detect_advanced([baseline] * 4 + [spike] + [quiet] * 3)
    assert not any(f.method == "hmm" for f in transient.findings)

    sustained = detect_advanced([baseline] * 4 + [spike] * 4)
    hmm = next(f for f in sustained.findings if f.method == "hmm")
    assert hmm.detail["start"] == 4
    assert hmm.detail["end"] == 7
    peak = hmm.detail["peak_z"]
    assert isinstance(peak, (int, float)) and peak >= 3
    assert sustained.attack_detected


def test_advanced_hmm_duration_does_not_make_weak_regime_critical(monkeypatch) -> None:
    monkeypatch.setattr(
        defense,
        "_viterbi_states",
        lambda observations, config: [1] * len(observations),
    )
    monkeypatch.setattr(defense, "_mad_z", lambda value, history, floor: 1.5)
    snapshots = [[_conn("13.2.1.1")] for _ in range(14)]
    report = detect_advanced(snapshots)
    hmm = next(f for f in report.findings if f.method == "hmm")
    assert hmm.detail["peak_z"] == 1.5
    assert hmm.detail["start"] == 0
    assert hmm.detail["end"] == 13
    assert hmm.p_value > 0.05
    assert report.severity == "ok"
    assert not report.attack_detected


def test_advanced_config_rejects_bad_values() -> None:
    with pytest.raises(ValueError, match="bucket_seconds"):
        AdvancedConfig(bucket_seconds=0)
    with pytest.raises(ValueError, match="entropy_threshold"):
        AdvancedConfig(entropy_threshold=1.5)
    with pytest.raises(ValueError, match="persist"):
        AdvancedConfig(persist=1)
    with pytest.raises(ValueError, match="max_tracked_ips"):
        AdvancedConfig(max_tracked_ips=0)
    with pytest.raises(ValueError, match="history_ttl_seconds"):
        AdvancedConfig(history_ttl_seconds=0)
    with pytest.raises(ValueError, match="alert_p_threshold"):
        AdvancedConfig(alert_p_threshold=0)


def test_advanced_attack_detected_uses_fused_p_not_finding_count() -> None:
    weak = AdvancedReport(
        1,
        [
            AdvancedFinding(
                method="hmm", subject="snapshots:0-2", snapshot=0, detail={}, p_value=0.2
            )
        ],
        [],
        fused_p_value=0.2,
        severity="ok",
    )
    assert weak.findings
    assert not weak.attack_detected

    strong = AdvancedReport(
        1,
        [],
        [],
        fused_p_value=0.01,
        severity="high",
    )
    assert strong.attack_detected


def test_advanced_state_is_bounded_and_expires() -> None:
    many = [[_conn(f"30.{i}.0.1")] for i in range(1, 9)]
    capped = detect_advanced(many, AdvancedConfig(max_tracked_ips=3))
    assert capped.tracked_ips == 3

    old = [[_conn("31.0.0.1", timestamp=float(i))] for i in range(1, 6)]
    fresh = [[_conn("31.0.0.1", timestamp=100.0)]]
    report = detect_advanced(old + fresh, AdvancedConfig(history_ttl_seconds=1))
    assert report.tracked_ips == 1


def test_advanced_fusion_aggregates_layer_evidence() -> None:
    baseline = [
        [_conn("40.1.1.1", age_seconds=10, bytes_received=1000, idle_seconds=1) for _ in range(2)]
        for _ in range(4)
    ]
    quiet = detect_advanced(baseline)
    assert quiet.fused_p_value == 1.0
    assert quiet.severity == "ok"

    shifted = [
        _conn("40.1.1.1", age_seconds=60, bytes_received=300, idle_seconds=12) for _ in range(12)
    ]
    attack = detect_advanced(baseline + [shifted])
    assert len(attack.findings) >= 2
    assert attack.fused_p_value <= max(f.p_value for f in attack.findings)
    assert attack.severity == "critical"


def test_advanced_benchmark_meets_go_no_go_targets() -> None:
    baseline = [
        [_conn("50.1.1.1", age_seconds=10, bytes_received=1000, idle_seconds=1) for _ in range(2)]
        for _ in range(4)
    ]
    attack = [
        _conn("50.1.1.1", age_seconds=60, bytes_received=300, idle_seconds=12) for _ in range(12)
    ]
    positives = [(baseline + [attack], True, True) for _ in range(2)]
    negative_snapshots = [[_conn("60.0.0.1") for _ in range(20)] for _ in range(12)]
    negatives = [(negative_snapshots, False, False) for _ in range(48)]
    metrics = benchmark_advanced(positives + negatives, min_negative_connections=10)
    assert metrics["pr_auc"] == 1.0
    assert metrics["false_positives"] == 0
    assert metrics["fp_per_day"] == 0.0
    assert metrics["threshold_calibrated"] is True
    assert metrics["holdout_negatives"] == 24
    assert metrics["sufficient_negatives"] is True
    assert isinstance(metrics["alert_p_threshold"], float)
    assert metrics["meets_target"] is True
    upper_bound = metrics["fp_upper_bound_per_day"]
    assert isinstance(upper_bound, float)
    # 0/24 holdout hours still has a Wilson bound above the 1/day target.
    assert upper_bound > 1.0
    assert metrics["upper_bound_meets_target"] is False

    fixed = benchmark_advanced(
        positives + negatives, alert_p_threshold=0.01, min_negative_connections=10
    )
    assert fixed["threshold_calibrated"] is False
    assert fixed["alert_p_threshold"] == 0.01
    assert fixed["holdout_negatives"] == 48
    assert fixed["meets_target"] is True


def test_advanced_benchmark_rejects_unlabelled_and_empty_fixtures() -> None:
    probe = [[_conn("61.0.0.1") for _ in range(2)]]
    single = benchmark_advanced([(probe, True, True)])
    assert single["meets_target"] is False
    assert single["fp_per_day"] == 0.0
    assert single["sufficient_negatives"] is False

    thin = benchmark_advanced(
        [(probe, True, True), (probe, False, False)],
        min_negative_connections=1,
        flash_crowd_multiplier=1,
    )
    assert thin["meets_target"] is False
    assert thin["sufficient_negatives"] is False

    with pytest.raises(ValueError, match="no connections"):
        benchmark_advanced([([], True, True)])
    with pytest.raises(ValueError, match="probe_failed"):
        benchmark_advanced([(probe, True)])
    with pytest.raises(ValueError, match="contradicts"):
        benchmark_advanced([(probe, True, False)])
    with pytest.raises(ValueError, match="min_negative_connections"):
        benchmark_advanced([(probe, True, True), (probe, False, False)])
    with pytest.raises(ValueError, match="flash-crowd"):
        benchmark_advanced([(probe, True, True), (probe, False, False)], min_negative_connections=1)
    with pytest.raises(ValueError, match="min_negative_connections"):
        benchmark_advanced([], min_negative_connections=0)
    with pytest.raises(ValueError, match="flash_crowd_multiplier"):
        benchmark_advanced([], flash_crowd_multiplier=0)


def test_advanced_fusion_uses_one_p_per_layer_not_per_finding() -> None:
    weak = [
        AdvancedFinding(method=method, subject=f"s{i}", snapshot=i, detail={}, p_value=0.04)
        for i in range(20)
        for method in ("mad", "entropy", "hmm")
    ]
    fused = defense._fuse_by_layer(weak)
    assert fused > 0.001
    assert defense._severity_from_p(fused) != "critical"
    assert len(weak) == 60
    assert defense._fuse_by_layer(weak[:20]) == pytest.approx(fused)  # method mix unchanged


def test_advanced_benchmark_fp_counted_at_alert_threshold(monkeypatch) -> None:
    reports = iter(
        [
            AdvancedReport(1, [], [], fused_p_value=0.001, severity="high"),
            AdvancedReport(1, [], [], fused_p_value=0.2, severity="ok"),
        ]
    )
    monkeypatch.setattr(defense, "detect_advanced", lambda snapshots, config=None: next(reports))
    probe = [[_conn("62.0.0.1") for _ in range(2)]]
    metrics = benchmark_advanced(
        [(probe, True, True), (probe, False, False)],
        alert_p_threshold=0.05,
        min_negative_connections=1,
        flash_crowd_multiplier=1,
    )
    assert metrics["false_positives"] == 0
    assert metrics["fp_per_day"] == 0.0
    assert metrics["meets_target"] is False  # one negative cannot validate FP/day
    assert metrics["sufficient_negatives"] is False


def test_advanced_timestamp_guard_rejects_regression_and_jumps() -> None:
    regress = [
        [_conn("70.0.0.1", timestamp=10.0)],
        [_conn("70.0.0.1", timestamp=5.0)],
        [_conn("70.0.0.1", timestamp=6.0)],
    ]
    report = detect_advanced(regress, AdvancedConfig(history_ttl_seconds=1))
    assert report.timestamp_guard_triggers == 2
    assert report.tracked_ips == 1

    jump = [
        [_conn("71.0.0.1", timestamp=10.0)],
        [_conn("71.0.0.1", timestamp=1000.0)],
    ]
    assert (
        detect_advanced(jump, AdvancedConfig(history_ttl_seconds=1)).timestamp_guard_triggers == 1
    )


def test_advanced_forward_resync_keeps_ttl_and_real_buckets() -> None:
    old = [[_conn("81.0.0.1", timestamp=float(i))] for i in range(1, 4)]
    burst = [_conn(f"82.{i}.0.1", timestamp=5000.0) for i in range(1, 7)]
    report = detect_advanced(old + [burst], AdvancedConfig(history_ttl_seconds=10))
    assert report.timestamp_guard_triggers == 1
    entropy = next(f for f in report.findings if f.method == "entropy")
    assert entropy.subject == "bucket:5000"
    assert report.tracked_ips == 6  # stale 81.0.0.1 expired, six new IPs tracked


def test_advanced_stale_sample_keeps_real_timestamp_buckets() -> None:
    snapshots = [[_conn("90.0.0.1", timestamp=1000.0 + i)] for i in range(4)]
    burst = [_conn(f"91.{i}.0.1", timestamp=1004.0) for i in range(1, 7)]
    burst.append(_conn("92.0.0.1", timestamp=5.0))

    report = detect_advanced(snapshots + [burst], AdvancedConfig(history_ttl_seconds=100))
    assert report.timestamp_guard_triggers == 0  # median anchor absorbs the stale sample
    entropy = next(f for f in report.findings if f.method == "entropy")
    assert entropy.subject == "bucket:1004"
    assert entropy.detail["new_sources"] == 6  # type: ignore[arg-type]


def test_advanced_pr_auc_is_order_invariant_for_ties() -> None:
    tied_ab = defense._pr_auc([0, 1], [12.0, 12.0])
    tied_ba = defense._pr_auc([1, 0], [12.0, 12.0])
    assert tied_ab == tied_ba == pytest.approx(0.5)
    assert defense._pr_auc([1, 0], [3.0, 1.0]) == 1.0


def test_advanced_renderers_and_cli_wiring(tmp_path) -> None:
    baseline = {
        "client_ip": "13.1.1.1",
        "age_seconds": 10,
        "bytes_received": 1000,
        "request_complete": False,
        "idle_seconds": 1,
    }
    raw = [[baseline for _ in range(2)] for _ in range(4)]
    raw.append([{**baseline, "age_seconds": 60, "bytes_received": 300} for _ in range(12)])
    input_path = tmp_path / "advanced-input.json"
    input_path.write_text(json.dumps(raw))
    result = CliRunner().invoke(
        cli,
        [
            "detect-advanced",
            "--input",
            str(input_path),
            "--report",
            str(tmp_path / "advanced.json"),
            "--report-html",
            str(tmp_path / "advanced.html"),
            "--report-prometheus",
            str(tmp_path / "advanced.prom"),
            "--z-threshold",
            "2.5",
            "--mad-floor",
            "2",
            "--bucket-seconds",
            "2",
            "--min-new-sources",
            "3",
            "--min-distinct-prefixes",
            "4",
            "--entropy-threshold",
            "0.7",
            "--stay",
            "0.8",
            "--persist",
            "0.85",
            "--max-tracked-ips",
            "50",
            "--history-ttl-seconds",
            "120",
            "--alert-p-threshold",
            "0.04",
        ],
    )
    assert result.exit_code == 1
    payload = json.loads((tmp_path / "advanced.json").read_text())
    assert payload["attack_detected"] is True
    assert payload["alert_p_threshold"] == 0.04
    assert payload["timestamp_guard_triggers"] == 0
    assert "slowloris_defense_advanced_score" in (tmp_path / "advanced.prom").read_text()
    assert "13.1.1.1" in (tmp_path / "advanced.html").read_text()


def test_advanced_cli_accepts_calibrated_threshold_file(tmp_path) -> None:
    baseline = {
        "client_ip": "15.1.1.1",
        "age_seconds": 10,
        "bytes_received": 1000,
        "request_complete": False,
        "idle_seconds": 1,
    }
    raw = [[baseline for _ in range(2)] for _ in range(4)]
    raw.append([{**baseline, "age_seconds": 60, "bytes_received": 300} for _ in range(12)])
    input_path = tmp_path / "advanced-input.json"
    input_path.write_text(json.dumps(raw))
    calibration = tmp_path / "benchmark.json"
    calibration.write_text(json.dumps({"alert_p_threshold": 0.04}))

    result = CliRunner().invoke(
        cli,
        [
            "detect-advanced",
            "--input",
            str(input_path),
            "--report",
            str(tmp_path / "advanced.json"),
            "--calibrated-threshold",
            str(calibration),
        ],
    )
    assert result.exit_code == 1
    payload = json.loads((tmp_path / "advanced.json").read_text())
    assert payload["attack_detected"] is True
    assert payload["alert_p_threshold"] == 0.04
    assert payload["severity"] in ("medium", "high", "critical")


def test_advanced_prometheus_pairs_help_and_type() -> None:
    report = detect_advanced([[_conn("14.1.1.1") for _ in range(2)] for _ in range(4)])
    prometheus = render_advanced_prometheus(report)
    metric_types = {
        "snapshots": "gauge",
        "attack_detected": "gauge",
        "findings": "gauge",
        "score": "gauge",
        "fused_p": "gauge",
        "severity": "gauge",
        "alert_p_threshold": "gauge",
        "timestamp_guard": "counter",
    }
    for metric, metric_type in metric_types.items():
        assert f"# HELP slowloris_defense_advanced_{metric}" in prometheus
        assert f"# TYPE slowloris_defense_advanced_{metric} {metric_type}" in prometheus
    assert 'class="critical"' not in render_advanced_html(report)


def test_new_cli_thresholds_are_wired() -> None:
    conn = {
        "client_ip": "10.0.0.1",
        "age_seconds": 30,
        "bytes_received": 40,
        "request_complete": False,
        "idle_seconds": 0,
    }
    snapshot = [conn] * 4
    result = CliRunner().invoke(
        cli,
        ["detect", "--distributed-min-ips", "100", "--subnet-v4-prefix", "16"],
        input=json.dumps(snapshot),
    )
    assert result.exit_code == 0

    v6_conn = {**conn, "client_ip": "2001:db8::1"}
    v6 = CliRunner().invoke(
        cli, ["detect", "--subnet-v6-prefix", "128"], input=json.dumps([v6_conn] * 4)
    )
    assert v6.exit_code == 0

    flow = {
        "protocol": "udp",
        "src_ip": "192.0.2.1",
        "src_port": 11211,
        "dst_port": 80,
        "packets": 5000,
        "bytes": 5_000_000,
        "syn_only": False,
        "window_seconds": 1,
    }
    flood = CliRunner().invoke(
        cli, ["detect-flood", "--distributed-total-pps", "999999"], input=json.dumps([flow])
    )
    assert flood.exit_code == 1  # amplification still flagged; distributed cap is unreachable


def test_nftables_generator_uses_rate_params() -> None:
    cfg = generate_network_mitigation("nftables")
    assert "table inet slowloris_filter" in cfg
    assert "limit rate 25/second" in cfg
    assert "udp sport @amp_ports drop" in cfg
