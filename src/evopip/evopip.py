"""#170 Evopip: Pareto-minimal safe SemVer upgrade sequence solver."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Mapping, Sequence
from typing import Any

from .models import (
    BumpKind,
    EvoPipPlan,
    SemVer,
    UpgradeCandidate,
    UpgradeStep,
    UpgradeWave,
)

_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def parse_semver(version: str) -> SemVer:
    """Parse a strict SemVer string into a SemVer object."""
    match = _SEMVER_RE.match(version.strip())
    if not match:
        raise ValueError(f"Invalid SemVer string: {version!r}")
    return SemVer(
        major=int(match.group(1)),
        minor=int(match.group(2)),
        patch=int(match.group(3)),
        prerelease=match.group(4) or "",
    )


def classify_bump(current: SemVer, target: SemVer) -> BumpKind:
    """Classify a SemVer transition."""
    curr_tuple = (current.major, current.minor, current.patch)
    targ_tuple = (target.major, target.minor, target.patch)
    if targ_tuple < curr_tuple:
        return "downgrade"
    if targ_tuple == curr_tuple:
        if current.prerelease and not target.prerelease:
            return "patch"
        return "none"
    if target.major > current.major:
        return "major"
    if target.minor > current.minor:
        return "minor"
    return "patch"


def _topological_levels(candidates: Sequence[UpgradeCandidate]) -> list[list[UpgradeCandidate]]:
    """Group candidates into topological levels (dependencies before dependents)."""
    by_name = {c.name: c for c in candidates}
    in_degree: dict[str, int] = {c.name: 0 for c in candidates}
    dependents: dict[str, list[str]] = defaultdict(list)

    for c in candidates:
        for dep in c.depends_on:
            if dep in by_name and dep != c.name:
                in_degree[c.name] += 1
                dependents[dep].append(c.name)

    queue: deque[str] = deque(sorted(name for name, deg in in_degree.items() if deg == 0))
    levels: list[list[UpgradeCandidate]] = []
    visited = 0

    while queue:
        level_names = sorted(queue)
        queue.clear()
        level_items: list[UpgradeCandidate] = []
        for name in level_names:
            visited += 1
            level_items.append(by_name[name])
            for dep_name in dependents[name]:
                in_degree[dep_name] -= 1
                if in_degree[dep_name] == 0:
                    queue.append(dep_name)
        levels.append(level_items)

    if visited != len(candidates):
        raise ValueError("Dependency cycle detected in EvoPip upgrade candidates.")
    return levels


def solve_evopip_upgrades(candidates: Sequence[UpgradeCandidate]) -> EvoPipPlan:
    """Solve a Pareto-minimal, topologically valid SemVer upgrade sequence."""
    if not candidates:
        return EvoPipPlan(
            waves=(),
            total_upgrades=0,
            total_waves=0,
            major_waves=0,
            pareto_score=100.0,
            skipped_unchanged=(),
        )

    levels = _topological_levels(candidates)
    waves: list[UpgradeWave] = []
    skipped: list[str] = []
    wave_idx = 1

    for level in levels:
        safe_steps: list[UpgradeStep] = []
        major_steps: list[UpgradeStep] = []
        downgrade_steps: list[UpgradeStep] = []

        for cand in level:
            curr = parse_semver(cand.current_version)
            targ = parse_semver(cand.target_version)
            bump = classify_bump(curr, targ)
            if bump == "none":
                skipped.append(cand.name)
                continue
            is_breaking = cand.breaking_changes or bump == "major"
            step = UpgradeStep(
                name=cand.name,
                current_version=cand.current_version,
                target_version=cand.target_version,
                bump_kind=bump,
                risk_score=round(cand.risk_score, 2),
                is_breaking=is_breaking,
            )
            if bump == "downgrade":
                downgrade_steps.append(step)
            elif is_breaking:
                major_steps.append(step)
            else:
                safe_steps.append(step)

        if safe_steps:
            waves.append(
                UpgradeWave(
                    wave_index=wave_idx,
                    wave_type="safe_batch",
                    rollback_checkpoint=f"ckpt-wave-{wave_idx:02d}-safe",
                    steps=tuple(safe_steps),
                    wave_risk=round(max(s.risk_score for s in safe_steps), 2),
                )
            )
            wave_idx += 1

        # Isolate breaking/major upgrades into individual canary waves to minimize blast radius
        for m_step in sorted(major_steps, key=lambda s: (s.risk_score, s.name)):
            waves.append(
                UpgradeWave(
                    wave_index=wave_idx,
                    wave_type="major_isolation",
                    rollback_checkpoint=f"ckpt-wave-{wave_idx:02d}-major-{m_step.name}",
                    steps=(m_step,),
                    wave_risk=m_step.risk_score,
                )
            )
            wave_idx += 1

        if downgrade_steps:
            waves.append(
                UpgradeWave(
                    wave_index=wave_idx,
                    wave_type="downgrade_hold",
                    rollback_checkpoint=f"ckpt-wave-{wave_idx:02d}-downgrade",
                    steps=tuple(downgrade_steps),
                    wave_risk=round(max(s.risk_score for s in downgrade_steps), 2),
                )
            )
            wave_idx += 1

    total_upgrades = sum(len(w.steps) for w in waves)
    major_waves = sum(1 for w in waves if w.wave_type == "major_isolation")
    if total_upgrades == 0:
        pareto_score = 100.0
    else:
        compression = 1.0 - ((len(waves) - 1) / max(1, total_upgrades))
        pareto_score = round(max(0.0, min(100.0, 50.0 + 50.0 * compression)), 2)

    return EvoPipPlan(
        waves=tuple(waves),
        total_upgrades=total_upgrades,
        total_waves=len(waves),
        major_waves=major_waves,
        pareto_score=pareto_score,
        skipped_unchanged=tuple(sorted(skipped)),
    )


def solve_evopip_upgrades_raw(raw_candidates: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Parse raw dict payloads and solve EvoPip upgrade waves."""
    parsed: list[UpgradeCandidate] = []
    for item in raw_candidates:
        name = str(item.get("name", "")).strip()
        if not name:
            raise ValueError("Each upgrade candidate must include a non-empty 'name'.")
        parsed.append(
            UpgradeCandidate(
                name=name,
                current_version=str(item["current_version"]),
                target_version=str(item["target_version"]),
                depends_on=tuple(str(d) for d in (item.get("depends_on") or ())),
                risk_score=float(item.get("risk_score", 0.0)),
                breaking_changes=bool(item.get("breaking_changes", False)),
            )
        )
    return solve_evopip_upgrades(parsed).to_dict()
