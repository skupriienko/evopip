"""Zero-dependency Python supply-chain audit suite: PyRisk + EvoPip + Kantian License Guard."""

from __future__ import annotations

from .audit import run_full_audit
from .evopip import classify_bump, parse_semver, solve_evopip_upgrades, solve_evopip_upgrades_raw
from .kantian import audit_kantian_licenses, audit_kantian_licenses_raw, classify_spdx_expression
from .models import (
    EvoPipPlan,
    KantianAuditReport,
    KantianObligation,
    KantianViolation,
    LicenseNode,
    PackageRiskInput,
    PackageRiskResult,
    PyRiskReport,
    SemVer,
    UpgradeCandidate,
    UpgradeStep,
    UpgradeWave,
)
from .pyrisk import score_pyrisk, score_pyrisk_raw

__all__ = [
    "EvoPipPlan",
    "KantianAuditReport",
    "KantianObligation",
    "KantianViolation",
    "LicenseNode",
    "PackageRiskInput",
    "PackageRiskResult",
    "PyRiskReport",
    "SemVer",
    "UpgradeCandidate",
    "UpgradeStep",
    "UpgradeWave",
    "audit_kantian_licenses",
    "audit_kantian_licenses_raw",
    "classify_bump",
    "classify_spdx_expression",
    "parse_semver",
    "run_full_audit",
    "score_pyrisk",
    "score_pyrisk_raw",
    "solve_evopip_upgrades",
    "solve_evopip_upgrades_raw",
]
__version__ = "1.0.2"
