"""Mutation-style sensitivity tests verifying critical signal propagation."""
from __future__ import annotations

from pyrisk_evopip_kantian_audit import (
    LicenseNode,
    PackageRiskInput,
    UpgradeCandidate,
    audit_kantian_licenses,
    score_pyrisk,
    solve_evopip_upgrades,
)


def test_mutation_bus_factor_drop_increases_risk() -> None:
    healthy = PackageRiskInput(
        name="lib",
        days_since_release=20,
        maintainers_count=5,
        top_maintainer_commit_share=0.25,
    )
    concentrated = PackageRiskInput(
        name="lib",
        days_since_release=20,
        maintainers_count=5,
        top_maintainer_commit_share=0.95,
    )
    r_healthy = score_pyrisk((healthy,)).packages[0]
    r_conc = score_pyrisk((concentrated,)).packages[0]
    assert r_conc.bus_factor_score > r_healthy.bus_factor_score
    assert r_conc.effective_bus_factor == 1


def test_mutation_major_bump_forces_isolation_wave() -> None:
    minor_only = (
        UpgradeCandidate(name="a", current_version="1.0.0", target_version="1.1.0"),
        UpgradeCandidate(name="b", current_version="1.0.0", target_version="1.2.0"),
    )
    with_major = (
        UpgradeCandidate(name="a", current_version="1.0.0", target_version="2.0.0"),
        UpgradeCandidate(name="b", current_version="1.0.0", target_version="1.2.0"),
    )
    plan_minor = solve_evopip_upgrades(minor_only)
    plan_major = solve_evopip_upgrades(with_major)
    assert plan_minor.major_waves == 0
    assert plan_minor.total_waves == 1
    assert plan_major.major_waves == 1
    assert plan_major.total_waves == 2


def test_mutation_unknown_license_fails_universalizability() -> None:
    clean = (LicenseNode(name="a", license_expr="MIT"),)
    mutated = (LicenseNode(name="a", license_expr="CUSTOM-UNREVIEWED"),)
    assert audit_kantian_licenses(clean, outbound_license="MIT").universalizable is True
    assert audit_kantian_licenses(mutated, outbound_license="MIT").universalizable is False
