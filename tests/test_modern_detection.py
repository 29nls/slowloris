"""Tests for upgraded statistical / distributed detection methods."""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from defense import (
    AdvancedConfig,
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


def test_advanced_config_rejects_bad_values() -> None:
    with pytest.raises(ValueError, match="bucket_seconds"):
        AdvancedConfig(bucket_seconds=0)
    with pytest.raises(ValueError, match="entropy_threshold"):
        AdvancedConfig(entropy_threshold=1.5)
    with pytest.raises(ValueError, match="persist"):
        AdvancedConfig(persist=1)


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
            "--entropy-threshold",
            "0.7",
            "--stay",
            "0.8",
            "--persist",
            "0.85",
        ],
    )
    assert result.exit_code == 1
    payload = json.loads((tmp_path / "advanced.json").read_text())
    assert payload["attack_detected"] is True
    assert "slowloris_defense_advanced_score" in (tmp_path / "advanced.prom").read_text()
    assert "13.1.1.1" in (tmp_path / "advanced.html").read_text()


def test_advanced_prometheus_pairs_help_and_type() -> None:
    report = detect_advanced([[_conn("14.1.1.1") for _ in range(2)] for _ in range(4)])
    prometheus = render_advanced_prometheus(report)
    for metric in ("snapshots", "attack_detected", "findings", "score"):
        assert f"# HELP slowloris_defense_advanced_{metric}" in prometheus
        assert f"# TYPE slowloris_defense_advanced_{metric} gauge" in prometheus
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
