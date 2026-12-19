"""Unified supply-chain audit orchestrator with canonical SHA-256 receipt."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

from .evopip import solve_evopip_upgrades_raw
from .kantian import audit_kantian_licenses_raw
from .pyrisk import score_pyrisk_raw


def run_full_audit(
    *,
    dependencies: Sequence[Mapping[str, Any]],
    upgrades: Sequence[Mapping[str, Any]] = (),
    licenses: Sequence[Mapping[str, Any]] = (),
    outbound_license: str = "Apache-2.0",
) -> dict[str, Any]:
    """Run PyRisk, EvoPip, and Kantian License Guard and emit a canonical SHA-256 receipt."""
    pyrisk_res = score_pyrisk_raw(dependencies)

    # Enrich upgrade candidates with PyRisk scores when not explicitly provided
    risk_by_name = {str(p["name"]): float(p["composite_risk"]) for p in pyrisk_res["packages"]}
    enriched_upgrades: list[dict[str, Any]] = []
    for cand in upgrades:
        item = dict(cand)
        if "risk_score" not in item:
            item["risk_score"] = risk_by_name.get(str(item.get("name", "")), 0.0)
        enriched_upgrades.append(item)

    evopip_res = solve_evopip_upgrades_raw(enriched_upgrades)

    license_nodes = (
        licenses
        if licenses
        else [
            {
                "name": d.get("name", ""),
                "license_expr": d.get("license_expr") or d.get("license") or "MIT",
                "depends_on": d.get("depends_on", ()),
            }
            for d in dependencies
        ]
    )
    kantian_res = audit_kantian_licenses_raw(license_nodes, outbound_license=outbound_license)

    overall_pass = pyrisk_res["critical_count"] == 0 and bool(kantian_res["universalizable"])
    payload: dict[str, Any] = {
        "overall_status": "PASS" if overall_pass else "FAIL",
        "pyrisk": pyrisk_res,
        "evopip": evopip_res,
        "kantian": kantian_res,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["audit_receipt_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload
