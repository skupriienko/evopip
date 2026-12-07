"""Typed data models for pyrisk-evopip-kantian-audit."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

SeverityLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
BumpKind = Literal["none", "patch", "minor", "major", "downgrade"]
ReciprocityTier = Literal[
    "permissive",
    "weak_copyleft",
    "strong_copyleft",
    "network_copyleft",
    "proprietary",
    "unknown",
]
KantianVerdict = Literal["PASS", "WARN", "FAIL"]


@dataclass(frozen=True, slots=True)
class PackageRiskInput:
    """Input telemetry for a single dependency in PyRisk."""

    name: str
    days_since_release: int = 0
    maintainers_count: int = 1
    top_maintainer_commit_share: float = 1.0
    dependents_count: int = 0
    cve_count: int = 0
    has_provenance: bool = False
    yanked: bool = False
    depends_on: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PackageRiskResult:
    """Deterministic PyRisk breakdown for a single package."""

    name: str
    abandonment_score: float
    bus_factor_score: float
    blast_radius_score: float
    composite_risk: float
    severity: SeverityLevel
    effective_bus_factor: int
    transitive_dependents: int
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "abandonment_score": self.abandonment_score,
            "bus_factor_score": self.bus_factor_score,
            "blast_radius_score": self.blast_radius_score,
            "composite_risk": self.composite_risk,
            "severity": self.severity,
            "effective_bus_factor": self.effective_bus_factor,
            "transitive_dependents": self.transitive_dependents,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True, slots=True)
class PyRiskReport:
    """Aggregated PyRisk report across a dependency graph."""

    packages: tuple[PackageRiskResult, ...]
    max_risk: float
    mean_risk: float
    critical_count: int
    high_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "packages": [p.to_dict() for p in self.packages],
            "max_risk": self.max_risk,
            "mean_risk": self.mean_risk,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
        }


@dataclass(frozen=True, order=True, slots=True)
class SemVer:
    """Parsed semantic version (major.minor.patch)."""

    major: int
    minor: int
    patch: int
    prerelease: str = ""

    def __str__(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        return f"{base}-{self.prerelease}" if self.prerelease else base


@dataclass(frozen=True, slots=True)
class UpgradeCandidate:
    """Candidate package upgrade for EvoPip."""

    name: str
    current_version: str
    target_version: str
    depends_on: tuple[str, ...] = ()
    risk_score: float = 0.0
    breaking_changes: bool = False


@dataclass(frozen=True, slots=True)
class UpgradeStep:
    """Single planned package upgrade within a wave."""

    name: str
    current_version: str
    target_version: str
    bump_kind: BumpKind
    risk_score: float
    is_breaking: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "current_version": self.current_version,
            "target_version": self.target_version,
            "bump_kind": self.bump_kind,
            "risk_score": self.risk_score,
            "is_breaking": self.is_breaking,
        }


@dataclass(frozen=True, slots=True)
class UpgradeWave:
    """Topologically ordered upgrade wave with rollback checkpoint."""

    wave_index: int
    wave_type: Literal["safe_batch", "major_isolation", "downgrade_hold"]
    rollback_checkpoint: str
    steps: tuple[UpgradeStep, ...]
    wave_risk: float

    def to_dict(self) -> dict[str, object]:
        return {
            "wave_index": self.wave_index,
            "wave_type": self.wave_type,
            "rollback_checkpoint": self.rollback_checkpoint,
            "steps": [s.to_dict() for s in self.steps],
            "wave_risk": self.wave_risk,
        }


@dataclass(frozen=True, slots=True)
class EvoPipPlan:
    """Pareto-minimal upgrade plan across waves."""

    waves: tuple[UpgradeWave, ...]
    total_upgrades: int
    total_waves: int
    major_waves: int
    pareto_score: float
    skipped_unchanged: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, object]:
        return {
            "waves": [w.to_dict() for w in self.waves],
            "total_upgrades": self.total_upgrades,
            "total_waves": self.total_waves,
            "major_waves": self.major_waves,
            "pareto_score": self.pareto_score,
            "skipped_unchanged": list(self.skipped_unchanged),
        }


@dataclass(frozen=True, slots=True)
class LicenseNode:
    """Dependency node for Kantian License Guard."""

    name: str
    license_expr: str
    depends_on: tuple[str, ...] = ()
    copyright_holder: str = ""
    modified: bool = False


@dataclass(frozen=True, slots=True)
class KantianObligation:
    """Attribution or source-disclosure obligation."""

    package: str
    license_expr: str
    obligation_type: str
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {
            "package": self.package,
            "license_expr": self.license_expr,
            "obligation_type": self.obligation_type,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class KantianViolation:
    """Universalizability contradiction / copyleft taint violation."""

    package: str
    license_expr: str
    taint_source: str
    reason: str

    def to_dict(self) -> dict[str, object]:
        return {
            "package": self.package,
            "license_expr": self.license_expr,
            "taint_source": self.taint_source,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class KantianAuditReport:
    """Full Kantian Categorical-Imperative license audit report."""

    outbound_license: str
    verdict: KantianVerdict
    universalizable: bool
    violations: tuple[KantianViolation, ...]
    obligations: tuple[KantianObligation, ...]
    effective_tiers: dict[str, ReciprocityTier]

    def to_dict(self) -> dict[str, object]:
        return {
            "outbound_license": self.outbound_license,
            "verdict": self.verdict,
            "universalizable": self.universalizable,
            "violations": [v.to_dict() for v in self.violations],
            "obligations": [o.to_dict() for o in self.obligations],
            "effective_tiers": dict(self.effective_tiers),
        }
