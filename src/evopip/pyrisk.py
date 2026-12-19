"""#167 PyRisk: dependency abandonment, maintainer bus-factor & blast-radius scorer."""

from __future__ import annotations

import math
from collections import deque
from collections.abc import Mapping, Sequence
from typing import Any

from .models import PackageRiskInput, PackageRiskResult, PyRiskReport, SeverityLevel


def _clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))


def _compute_transitive_dependents(nodes: Sequence[PackageRiskInput]) -> dict[str, int]:
    """Compute how many packages in the graph transitively depend on each node."""
    reverse_adj: dict[str, set[str]] = {n.name: set() for n in nodes}
    for node in nodes:
        for dep in node.depends_on:
            reverse_adj.setdefault(dep, set()).add(node.name)

    counts: dict[str, int] = {}
    for node in nodes:
        visited: set[str] = set()
        queue: deque[str] = deque(reverse_adj.get(node.name, ()))
        while queue:
            curr = queue.popleft()
            if curr in visited or curr == node.name:
                continue
            visited.add(curr)
            queue.extend(reverse_adj.get(curr, ()))
        counts[node.name] = max(node.dependents_count, len(visited))
    return counts


def _score_abandonment(pkg: PackageRiskInput) -> tuple[float, list[str]]:
    reasons: list[str] = []
    days = max(0, pkg.days_since_release)
    if days >= 1095:
        score = 90.0
        reasons.append(f"unmaintained >=3 years ({days}d)")
    elif days >= 730:
        score = 72.0
        reasons.append(f"stale >=2 years ({days}d)")
    elif days >= 365:
        score = 48.0
        reasons.append(f"stale >=1 year ({days}d)")
    elif days >= 180:
        score = 22.0
    else:
        score = min(15.0, (days / 180.0) * 15.0)

    if pkg.yanked:
        score = max(score, 85.0)
        score = _clamp(score + 15.0)
        reasons.append("latest release yanked")
    if not pkg.has_provenance:
        score = _clamp(score + 5.0)
    return round(score, 2), reasons


def _score_bus_factor(pkg: PackageRiskInput) -> tuple[float, int, list[str]]:
    reasons: list[str] = []
    maintainers = max(0, pkg.maintainers_count)
    share = max(0.0, min(1.0, pkg.top_maintainer_commit_share))

    if maintainers <= 0:
        eff_bf = 0
        score = 100.0
        reasons.append("zero active maintainers")
    elif maintainers == 1:
        eff_bf = 1
        score = 82.0
        reasons.append("single maintainer bus-factor=1")
    else:
        # Effective bus factor drops if one maintainer owns >= 85% of commits
        eff_bf = 1 if share >= 0.85 else min(maintainers, max(1, round(1.0 / max(share, 0.1))))
        concentration_penalty = max(0.0, (share - 0.5) * 90.0)
        breadth_relief = min(45.0, (maintainers - 1) * 12.0)
        score = _clamp(45.0 + concentration_penalty - breadth_relief)
        if share >= 0.85:
            reasons.append(f"maintainer concentration {share:.0%}")

    return round(score, 2), eff_bf, reasons


def _score_blast_radius(
    pkg: PackageRiskInput, transitive_dependents: int
) -> tuple[float, list[str]]:
    reasons: list[str] = []
    fan_in = max(0, transitive_dependents)
    cves = max(0, pkg.cve_count)

    fan_component = min(65.0, math.log1p(fan_in) * 14.0) if fan_in > 0 else 0.0
    cve_component = min(35.0, cves * 17.5)
    score = _clamp(fan_component + cve_component)
    if fan_in >= 10:
        reasons.append(f"high blast-radius ({fan_in} dependents)")
    if cves > 0:
        reasons.append(f"{cves} known CVE(s)")
    return round(score, 2), reasons


def _classify_severity(composite: float) -> SeverityLevel:
    if composite >= 75.0:
        return "CRITICAL"
    if composite >= 50.0:
        return "HIGH"
    if composite >= 25.0:
        return "MEDIUM"
    return "LOW"


def score_pyrisk(packages: Sequence[PackageRiskInput]) -> PyRiskReport:
    """Compute deterministic PyRisk scores for a sequence of packages."""
    if not packages:
        return PyRiskReport(
            packages=(),
            max_risk=0.0,
            mean_risk=0.0,
            critical_count=0,
            high_count=0,
        )

    transitive_map = _compute_transitive_dependents(packages)
    results: list[PackageRiskResult] = []
    for pkg in sorted(packages, key=lambda p: p.name):
        abandonment, ab_reasons = _score_abandonment(pkg)
        bus_score, eff_bf, bf_reasons = _score_bus_factor(pkg)
        trans_deps = transitive_map.get(pkg.name, pkg.dependents_count)
        blast_score, bl_reasons = _score_blast_radius(pkg, trans_deps)

        composite = round(
            _clamp(0.40 * abandonment + 0.30 * bus_score + 0.30 * blast_score),
            2,
        )
        severity = _classify_severity(composite)
        reasons = tuple(ab_reasons + bf_reasons + bl_reasons)
        results.append(
            PackageRiskResult(
                name=pkg.name,
                abandonment_score=abandonment,
                bus_factor_score=bus_score,
                blast_radius_score=blast_score,
                composite_risk=composite,
                severity=severity,
                effective_bus_factor=eff_bf,
                transitive_dependents=trans_deps,
                reasons=reasons,
            )
        )

    max_risk = max(r.composite_risk for r in results)
    mean_risk = round(sum(r.composite_risk for r in results) / len(results), 2)
    critical_count = sum(1 for r in results if r.severity == "CRITICAL")
    high_count = sum(1 for r in results if r.severity == "HIGH")
    return PyRiskReport(
        packages=tuple(results),
        max_risk=max_risk,
        mean_risk=mean_risk,
        critical_count=critical_count,
        high_count=high_count,
    )


def score_pyrisk_raw(raw_packages: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Parse raw dict payloads and run PyRisk scoring."""
    parsed: list[PackageRiskInput] = []
    for item in raw_packages:
        name = str(item.get("name", "")).strip()
        if not name:
            raise ValueError("Each dependency entry must include a non-empty 'name'.")
        depends_raw = item.get("depends_on") or ()
        parsed.append(
            PackageRiskInput(
                name=name,
                days_since_release=int(item.get("days_since_release", 0)),
                maintainers_count=int(item.get("maintainers_count", 1)),
                top_maintainer_commit_share=float(item.get("top_maintainer_commit_share", 1.0)),
                dependents_count=int(item.get("dependents_count", 0)),
                cve_count=int(item.get("cve_count", 0)),
                has_provenance=bool(item.get("has_provenance", False)),
                yanked=bool(item.get("yanked", False)),
                depends_on=tuple(str(d) for d in depends_raw),
            )
        )
    return score_pyrisk(parsed).to_dict()
