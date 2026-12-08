# Technical Specification — `evopip` (`v1.0.1`)

## 1. Purpose & Scope
`evopip` (formerly `pyrisk-evopip-kantian-audit`) is a zero-dependency Python supply-chain audit suite combining dependency abandonment/bus-factor/blast-radius risk scoring (`pyrisk`), Pareto-minimal safe SemVer upgrade wave planning (`evopip`), and Kantian Categorical-Imperative SPDX license reciprocity proving (`kantian`), with canonical SHA-256 audit receipts.

## 2. Package Layout
- `src/evopip/__init__.py` — Public API exports (`__version__ = "1.0.1"`).
- `src/evopip/pyrisk.py` — `score_pyrisk`, `score_pyrisk_raw`.
- `src/evopip/evopip.py` — `parse_semver`, `classify_bump`, `solve_evopip_upgrades`, `solve_evopip_upgrades_raw`.
- `src/evopip/kantian.py` — `classify_spdx_expression`, `audit_kantian_licenses`, `audit_kantian_licenses_raw`.
- `src/evopip/audit.py` — `run_full_audit` producing unified report + `audit_receipt_sha256`.
- `src/evopip/models.py` — Typed dataclasses (`SemVer`, `PackageRiskInput`, `PackageRiskResult`, `PyRiskReport`, `UpgradeCandidate`, `UpgradeStep`, `UpgradeWave`, `EvoPipPlan`, `LicenseNode`, `KantianObligation`, `KantianViolation`, `KantianAuditReport`).
- `src/evopip/cli.py` — CLI entrypoint (`evopip`) with subcommands: `score-risk`, `solve-upgrades`, `audit-licenses`, `full-audit`.
- `src/evopip/mcp_server.py` — Stdio JSON-RPC 2.0 MCP server (`evopip-mcp`, `protocolVersion: "2026-07-28"`).

## 3. Verification Contract
- Unit, integration, property, fuzz, and mutation tests in `tests/` (`pytest -q`).
- Runnable end-to-end verification in `examples/quickstart.py`.
