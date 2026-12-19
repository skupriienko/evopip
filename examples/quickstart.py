"""Quickstart example for evopip: PyRisk scoring, EvoPip upgrade waves, and Kantian license audit."""

from __future__ import annotations

import json

from evopip import run_full_audit


def main() -> None:
    report = run_full_audit(
        dependencies=[
            {
                "name": "httpx",
                "days_since_release": 45,
                "maintainers_count": 6,
                "dependents_count": 12,
                "cve_count": 0,
            },
            {
                "name": "legacy-xml",
                "days_since_release": 920,
                "maintainers_count": 1,
                "dependents_count": 4,
                "cve_count": 2,
            },
        ],
        upgrades=[
            {
                "name": "httpx",
                "current_version": "0.27.0",
                "target_version": "0.28.1",
                "risk_score": 0.1,
                "breaking_changes": 0,
            },
            {
                "name": "legacy-xml",
                "current_version": "1.2.0",
                "target_version": "1.2.4",
                "risk_score": 0.2,
                "breaking_changes": 0,
            },
        ],
        licenses=[
            {"name": "httpx", "license_expr": "BSD-3-Clause"},
            {"name": "legacy-xml", "license_expr": "MIT"},
        ],
        outbound_license="Apache-2.0",
    )

    assert "audit_receipt_sha256" in report
    assert "pyrisk" in report
    assert "evopip" in report
    assert "kantian" in report

    print(
        json.dumps(
            {
                "audit_receipt_sha256": report["audit_receipt_sha256"][:16],
                "overall_status": report["overall_status"],
                "pyrisk_count": len(report["pyrisk"].get("packages", [])),
                "upgrade_waves": len(report["evopip"].get("waves", [])),
                "kantian_universalizable": report["kantian"].get("universalizable"),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
