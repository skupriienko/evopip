"""Unit tests for PyRisk, EvoPip, Kantian License Guard, and unified audit."""

from __future__ import annotations

import pytest

from evopip import (
    LicenseNode,
    PackageRiskInput,
    UpgradeCandidate,
    audit_kantian_licenses,
    classify_bump,
    classify_spdx_expression,
    parse_semver,
    run_full_audit,
    score_pyrisk,
    solve_evopip_upgrades,
)


def test_pyrisk_empty_input() -> None:
    report = score_pyrisk(())
    assert report.packages == ()
    assert report.max_risk == 0.0
    assert report.critical_count == 0


def test_pyrisk_abandoned_yanked_critical() -> None:
    pkgs = (
        PackageRiskInput(
            name="legacy-core",
            days_since_release=1200,
            maintainers_count=1,
            top_maintainer_commit_share=1.0,
            cve_count=2,
            yanked=True,
        ),
        PackageRiskInput(name="app-a", depends_on=("legacy-core",)),
        PackageRiskInput(name="app-b", depends_on=("app-a",)),
    )
    report = score_pyrisk(pkgs)
    by_name = {p.name: p for p in report.packages}
    core = by_name["legacy-core"]
    assert core.severity == "CRITICAL"
    assert core.effective_bus_factor == 1
    assert core.transitive_dependents == 2
    assert report.critical_count == 1


def test_evopip_topological_and_major_isolation() -> None:
    cands = (
        UpgradeCandidate(
            name="web-app",
            current_version="1.0.0",
            target_version="1.2.0",
            depends_on=("core-lib",),
            risk_score=15.0,
        ),
        UpgradeCandidate(
            name="core-lib",
            current_version="1.0.0",
            target_version="2.0.0",
            risk_score=65.0,
        ),
        UpgradeCandidate(
            name="utils",
            current_version="0.9.1",
            target_version="0.9.2",
            risk_score=5.0,
        ),
        UpgradeCandidate(
            name="unchanged",
            current_version="3.1.0",
            target_version="3.1.0",
        ),
    )
    plan = solve_evopip_upgrades(cands)
    assert plan.total_upgrades == 3
    assert plan.major_waves == 1
    assert plan.skipped_unchanged == ("unchanged",)
    # Wave 1: utils (safe_batch), Wave 2: core-lib (major_isolation), Wave 3: web-app (safe_batch)
    assert plan.waves[0].wave_type == "safe_batch"
    assert plan.waves[1].wave_type == "major_isolation"
    assert plan.waves[1].steps[0].name == "core-lib"
    assert plan.waves[2].steps[0].name == "web-app"


def test_evopip_cycle_detection() -> None:
    cands = (
        UpgradeCandidate(
            name="a", current_version="1.0.0", target_version="1.0.2", depends_on=("b",)
        ),
        UpgradeCandidate(
            name="b", current_version="1.0.0", target_version="1.0.2", depends_on=("a",)
        ),
    )
    with pytest.raises(ValueError, match="cycle"):
        solve_evopip_upgrades(cands)


def test_semver_classify_bump_variants() -> None:
    assert classify_bump(parse_semver("1.2.3-rc.1"), parse_semver("1.2.3")) == "patch"
    assert classify_bump(parse_semver("1.2.3"), parse_semver("1.3.0")) == "minor"
    assert classify_bump(parse_semver("1.2.3"), parse_semver("2.0.0")) == "major"
    assert classify_bump(parse_semver("2.0.0"), parse_semver("1.9.9")) == "downgrade"


def test_kantian_spdx_dual_and_conjunctive() -> None:
    assert classify_spdx_expression("GPL-3.0 OR MIT") == "permissive"
    assert classify_spdx_expression("MIT AND GPL-3.0") == "strong_copyleft"
    assert classify_spdx_expression("Apache-2.0") == "permissive"


def test_kantian_transitive_copyleft_taint() -> None:
    nodes = (
        LicenseNode(name="app", license_expr="Apache-2.0", depends_on=("mid",)),
        LicenseNode(name="mid", license_expr="MIT", depends_on=("leaf",)),
        LicenseNode(name="leaf", license_expr="GPL-3.0-only", copyright_holder="Leaf Org"),
    )
    report = audit_kantian_licenses(nodes, outbound_license="Apache-2.0")
    assert report.universalizable is False
    assert report.verdict == "FAIL"
    assert len(report.violations) == 3
    assert all(v.taint_source == "leaf" for v in report.violations)


def test_kantian_permissive_obligations() -> None:
    nodes = (
        LicenseNode(name="pkg-a", license_expr="Apache-2.0", copyright_holder="Acme"),
        LicenseNode(name="pkg-b", license_expr="MPL-2.0", modified=True),
    )
    report = audit_kantian_licenses(nodes, outbound_license="Apache-2.0")
    assert report.universalizable is True
    assert report.verdict == "WARN"
    assert any(o.obligation_type == "notice_preservation" for o in report.obligations)
    assert any(o.obligation_type == "weak_copyleft_disclosure" for o in report.obligations)


def test_full_audit_receipt_determinism() -> None:
    kwargs = {
        "dependencies": [
            {
                "name": "core",
                "days_since_release": 30,
                "maintainers_count": 4,
                "top_maintainer_commit_share": 0.4,
                "license": "MIT",
            },
        ],
        "upgrades": [
            {"name": "core", "current_version": "1.0.0", "target_version": "1.0.2"},
        ],
        "outbound_license": "Apache-2.0",
    }
    res1 = run_full_audit(**kwargs)
    res2 = run_full_audit(**kwargs)
    assert res1["overall_status"] == "PASS"
    assert res1["audit_receipt_sha256"] == res2["audit_receipt_sha256"]
    assert len(res1["audit_receipt_sha256"]) == 64
