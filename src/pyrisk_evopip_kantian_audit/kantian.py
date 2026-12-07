"""#260 Kantian License Guard: Categorical-Imperative reciprocity, copyleft taint & attribution prover."""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from .models import (
    KantianAuditReport,
    KantianObligation,
    KantianVerdict,
    KantianViolation,
    LicenseNode,
    ReciprocityTier,
)

_SPDX_TIERS: dict[str, ReciprocityTier] = {
    "MIT": "permissive",
    "MIT-0": "permissive",
    "BSD-2-CLAUSE": "permissive",
    "BSD-3-CLAUSE": "permissive",
    "APACHE-2.0": "permissive",
    "ISC": "permissive",
    "0BSD": "permissive",
    "UNLICENSE": "permissive",
    "CC0-1.0": "permissive",
    "ZLIB": "permissive",
    "PSF-2.0": "permissive",
    "MPL-2.0": "weak_copyleft",
    "EPL-2.0": "weak_copyleft",
    "LGPL-2.1": "weak_copyleft",
    "LGPL-2.1-ONLY": "weak_copyleft",
    "LGPL-2.1-OR-LATER": "weak_copyleft",
    "LGPL-3.0": "weak_copyleft",
    "LGPL-3.0-ONLY": "weak_copyleft",
    "LGPL-3.0-OR-LATER": "weak_copyleft",
    "GPL-2.0": "strong_copyleft",
    "GPL-2.0-ONLY": "strong_copyleft",
    "GPL-2.0-OR-LATER": "strong_copyleft",
    "GPL-3.0": "strong_copyleft",
    "GPL-3.0-ONLY": "strong_copyleft",
    "GPL-3.0-OR-LATER": "strong_copyleft",
    "AGPL-3.0": "network_copyleft",
    "AGPL-3.0-ONLY": "network_copyleft",
    "AGPL-3.0-OR-LATER": "network_copyleft",
    "SSPL-1.0": "network_copyleft",
    "PROPRIETARY": "proprietary",
    "COMMERCIAL": "proprietary",
    "UNLICENSED": "proprietary",
}

_TIER_RANK: dict[ReciprocityTier, int] = {
    "permissive": 0,
    "weak_copyleft": 1,
    "strong_copyleft": 2,
    "network_copyleft": 3,
    "proprietary": 4,
    "unknown": 5,
}


def classify_spdx_expression(expr: str) -> ReciprocityTier:
    """Classify a single or compound (AND/OR) SPDX license expression."""
    cleaned = expr.strip().upper()
    if not cleaned:
        return "unknown"

    if " OR " in cleaned:
        parts = [classify_spdx_expression(p.strip(" ()")) for p in re.split(r"\s+OR\s+", cleaned)]
        # Dual-licensed: caller can elect the least restrictive valid option
        return min(parts, key=lambda t: _TIER_RANK[t])

    if " AND " in cleaned:
        parts = [classify_spdx_expression(p.strip(" ()")) for p in re.split(r"\s+AND\s+", cleaned)]
        # Conjunctive: must satisfy the most restrictive component
        return max(parts, key=lambda t: _TIER_RANK[t])

    token = cleaned.strip(" ()")
    return _SPDX_TIERS.get(token, "unknown")


def _is_universalizable(dep_tier: ReciprocityTier, dep_expr: str, outbound: str) -> tuple[bool, str]:
    """Check Kantian Universalizability between a dependency tier and outbound license."""
    out_tier = classify_spdx_expression(outbound)
    out_upper = outbound.strip().upper()
    dep_upper = dep_expr.strip().upper()

    if dep_tier == "unknown":
        return False, f"Unknown license '{dep_expr}' cannot be proven universalizable."

    if out_tier == "permissive":
        if dep_tier in {"strong_copyleft", "network_copyleft"}:
            return False, (
                f"{dep_expr} ({dep_tier}) contradicts universalizability under permissive "
                f"outbound license {outbound}."
            )
        if dep_tier == "proprietary":
            return False, f"Proprietary dependency ({dep_expr}) cannot be bundled under {outbound}."
        return True, ""

    if out_tier == "proprietary":
        if dep_tier in {"strong_copyleft", "network_copyleft"}:
            return False, (
                f"{dep_expr} ({dep_tier}) taints proprietary distribution {outbound}."
            )
        return True, ""

    if out_tier == "strong_copyleft":
        if "GPL-2.0-ONLY" in dep_upper and "APACHE-2.0" in out_upper:
            return False, "GPL-2.0-only is incompatible with Apache-2.0."
        if dep_tier == "network_copyleft" and "AGPL" not in out_upper:
            return False, f"{dep_expr} (network_copyleft) escalates beyond {outbound}."
        if dep_tier == "proprietary":
            return False, f"Proprietary dependency ({dep_expr}) cannot satisfy {outbound}."
        return True, ""

    return True, ""


def _build_obligations(node: LicenseNode, tier: ReciprocityTier) -> list[KantianObligation]:
    obligations: list[KantianObligation] = []
    holder = node.copyright_holder or f"{node.name} contributors"
    upper = node.license_expr.upper()

    if tier == "permissive":
        obligations.append(
            KantianObligation(
                package=node.name,
                license_expr=node.license_expr,
                obligation_type="attribution",
                detail=f"Retain copyright notice ({holder}) and license text in distribution.",
            )
        )
        if "APACHE-2.0" in upper:
            obligations.append(
                KantianObligation(
                    package=node.name,
                    license_expr=node.license_expr,
                    obligation_type="notice_preservation",
                    detail="Preserve upstream NOTICE file and mark any modified files.",
                )
            )
    elif tier == "weak_copyleft":
        obligations.append(
            KantianObligation(
                package=node.name,
                license_expr=node.license_expr,
                obligation_type="weak_copyleft_disclosure",
                detail=(
                    "Preserve attribution and provide source/relinking for modified or "
                    "dynamically linked library files."
                    if node.modified
                    else "Preserve attribution and dynamic-linking / relinking notice."
                ),
            )
        )
    elif tier in {"strong_copyleft", "network_copyleft"}:
        obligations.append(
            KantianObligation(
                package=node.name,
                license_expr=node.license_expr,
                obligation_type="reciprocal_source",
                detail="Must disclose complete corresponding source code under reciprocal terms.",
            )
        )
    return obligations


def audit_kantian_licenses(
    nodes: Sequence[LicenseNode],
    outbound_license: str = "Apache-2.0",
) -> KantianAuditReport:
    """Prove transitive license reciprocity and attribution obligations."""
    if not nodes:
        return KantianAuditReport(
            outbound_license=outbound_license,
            verdict="PASS",
            universalizable=True,
            violations=(),
            obligations=(),
            effective_tiers={},
        )

    by_name = {n.name: n for n in nodes}
    base_tiers = {n.name: classify_spdx_expression(n.license_expr) for n in nodes}

    # Propagate copyleft taint transitively through depends_on
    effective_tiers: dict[str, ReciprocityTier] = dict(base_tiers)
    taint_source: dict[str, str] = {n.name: n.name for n in nodes}

    changed = True
    while changed:
        changed = False
        for node in nodes:
            curr_rank = _TIER_RANK[effective_tiers[node.name]]
            for dep in node.depends_on:
                if dep in effective_tiers:
                    dep_tier = effective_tiers[dep]
                    if _TIER_RANK[dep_tier] > curr_rank:
                        effective_tiers[node.name] = dep_tier
                        taint_source[node.name] = taint_source[dep]
                        curr_rank = _TIER_RANK[dep_tier]
                        changed = True

    violations: list[KantianViolation] = []
    obligations: list[KantianObligation] = []

    for node in sorted(nodes, key=lambda n: n.name):
        own_tier = base_tiers[node.name]
        eff_tier = effective_tiers[node.name]
        ok, reason = _is_universalizable(eff_tier, by_name[taint_source[node.name]].license_expr, outbound_license)
        if not ok:
            violations.append(
                KantianViolation(
                    package=node.name,
                    license_expr=node.license_expr,
                    taint_source=taint_source[node.name],
                    reason=reason,
                )
            )
        obligations.extend(_build_obligations(node, own_tier))

    universalizable = len(violations) == 0
    if not universalizable:
        verdict: KantianVerdict = "FAIL"
    elif obligations:
        verdict = "WARN"
    else:
        verdict = "PASS"

    return KantianAuditReport(
        outbound_license=outbound_license,
        verdict=verdict,
        universalizable=universalizable,
        violations=tuple(violations),
        obligations=tuple(obligations),
        effective_tiers=effective_tiers,
    )


def audit_kantian_licenses_raw(
    raw_nodes: Sequence[Mapping[str, Any]],
    outbound_license: str = "Apache-2.0",
) -> dict[str, Any]:
    """Parse raw dict payloads and run Kantian License Guard."""
    parsed: list[LicenseNode] = []
    for item in raw_nodes:
        name = str(item.get("name", "")).strip()
        if not name:
            raise ValueError("Each license node must include a non-empty 'name'.")
        parsed.append(
            LicenseNode(
                name=name,
                license_expr=str(item.get("license_expr") or item.get("license") or "UNKNOWN"),
                depends_on=tuple(str(d) for d in (item.get("depends_on") or ())),
                copyright_holder=str(item.get("copyright_holder", "")),
                modified=bool(item.get("modified", False)),
            )
        )
    return audit_kantian_licenses(parsed, outbound_license=outbound_license).to_dict()
