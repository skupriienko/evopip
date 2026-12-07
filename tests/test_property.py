"""Property-based tests for PyRisk, EvoPip, and Kantian License Guard."""
from __future__ import annotations

import random

from pyrisk_evopip_kantian_audit import (
    LicenseNode,
    PackageRiskInput,
    UpgradeCandidate,
    audit_kantian_licenses,
    score_pyrisk,
    solve_evopip_upgrades,
)


def test_property_pyrisk_scores_always_bounded_and_monotonic() -> None:
    rng = random.Random(42)
    for _ in range(30):
        days = rng.randint(0, 2000)
        maintainers = rng.randint(0, 10)
        share = rng.random()
        cves = rng.randint(0, 5)
        pkg_low = PackageRiskInput(
            name="pkg",
            days_since_release=days,
            maintainers_count=maintainers,
            top_maintainer_commit_share=share,
            cve_count=cves,
            yanked=False,
        )
        pkg_yanked = PackageRiskInput(
            name="pkg",
            days_since_release=days,
            maintainers_count=maintainers,
            top_maintainer_commit_share=share,
            cve_count=cves,
            yanked=True,
        )
        r_low = score_pyrisk((pkg_low,)).packages[0]
        r_yanked = score_pyrisk((pkg_yanked,)).packages[0]
        assert 0.0 <= r_low.composite_risk <= 100.0
        assert 0.0 <= r_yanked.composite_risk <= 100.0
        assert r_yanked.composite_risk >= r_low.composite_risk


def test_property_evopip_topological_order_preserved() -> None:
    rng = random.Random(99)
    for _ in range(25):
        names = [f"p{i}" for i in range(6)]
        cands: list[UpgradeCandidate] = []
        for idx, name in enumerate(names):
            deps = tuple(names[j] for j in range(idx) if rng.random() < 0.4)
            major = rng.randint(1, 2)
            cands.append(
                UpgradeCandidate(
                    name=name,
                    current_version="1.0.0",
                    target_version=f"{major}.{rng.randint(0, 3)}.{rng.randint(1, 5)}",
                    depends_on=deps,
                )
            )
        plan = solve_evopip_upgrades(cands)
        wave_of: dict[str, int] = {}
        for wave in plan.waves:
            for step in wave.steps:
                wave_of[step.name] = wave.wave_index
        for c in cands:
            for dep in c.depends_on:
                assert wave_of[dep] < wave_of[c.name]


def test_property_kantian_permissive_graphs_always_universalizable() -> None:
    permissive = ("MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC")
    rng = random.Random(7)
    for _ in range(20):
        nodes = [
            LicenseNode(
                name=f"lib-{i}",
                license_expr=rng.choice(permissive),
                depends_on=(f"lib-{i - 1}",) if i > 0 else (),
            )
            for i in range(5)
        ]
        report = audit_kantian_licenses(nodes, outbound_license="Apache-2.0")
        assert report.universalizable is True
        assert report.violations == ()
