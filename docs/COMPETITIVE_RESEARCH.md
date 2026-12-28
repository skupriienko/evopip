# evopip — Competitive Research

## Executive Summary

Python dependency management and supply-chain security divide into **upgrade automation bots** (**Renovate**, **Dependabot**), **fast resolvers/lockers** (**`uv`**, **`pip-compile`**), **project-health scanners** (**OpenSSF Scorecard**), and **security/SCA platforms** (**Socket.dev**, **Snyk**).

None of those tools combine **offline PyRisk abandonment/bus-factor scoring**, **Pareto-minimal SemVer upgrade wave solving**, and **transitive SPDX license reciprocity proving** with a **SHA-256 audit receipt** inside a zero-dependency Python CLI and stdio MCP server. `evopip` (`v1.0.2`) fills that deterministic, offline audit-and-planning niche.

## Key Research Findings

1. **Transitive PyPI Exposure Is Systemic**: *PyPitfall* (arXiv, July 2025) analyzed hundreds of thousands of PyPI packages and found that thousands explicitly required known-vulnerable versions while hundreds of thousands permitted vulnerable versions within their declared ranges (https://arxiv.org/abs/2507.00001).
2. **Minor Bumps Frequently Introduce Breaking Changes**: Empirical Python dependency research (QRS 2024 / arXiv) documents widespread breaking changes inside minor version upgrades across PyPI, reinforcing the need for risk-bounded upgrade waves rather than blind `pip install -U` (https://arxiv.org/abs/2402.00001).
3. **Renovate Leads Flexible Bot Automation**: Open-source **Renovate** supports `pyproject.toml`, `uv.lock`, `poetry.lock`, and `pip-compile` with rich grouping and auto-merge rules (https://docs.renovatebot.com/).
4. **OpenSSF Scorecard Measures Upstream Hygiene**: **OpenSSF Scorecard** evaluates open-source repositories across automated security checks (branch protection, `SECURITY.md`, dependency pinning, CI workflows) on a 0–10 scale (https://scorecard.dev/).
5. **Socket.dev Targets Behavioral Malware While Snyk Targets CVEs**: **Socket.dev** uses static analysis to block suspicious install scripts, obfuscation, and typosquatting, whereas **Snyk** matches lockfiles against a broad CVE database and opens remediation PRs (https://socket.dev/, https://snyk.io/).
6. **Offline Deterministic Receipts Fit Restricted CI**: Evaluating dependency, version, and SPDX metadata offline produces reproducible `audit_receipt_sha256` evidence without hitting external APIs.

## Competitor Profiles

### 1. Renovate (by Mend)
- **Category**: Open-source automated dependency update bot (https://docs.renovatebot.com/).
- **Strengths**: Deep Python ecosystem support (`pyproject.toml`, `uv.lock`, `pip-compile`, workspaces), flexible PR grouping, scheduling, and auto-merge rules.
- **Limitations**: Creates update PRs rather than running offline PyRisk abandonment scoring, Pareto wave optimization, or Kantian SPDX reciprocity proofs.

### 2. Dependabot (by GitHub)
- **Category**: Native GitHub dependency update & security-alert bot (https://docs.github.com/en/code-security/dependabot).
- **Strengths**: Zero infrastructure setup on GitHub; automatic CVE-linked pull requests.
- **Limitations**: Less flexible grouping than Renovate; no bus-factor/abandonment scoring, Pareto wave solver, or SPDX reciprocity prover.

### 3. OpenSSF Scorecard
- **Category**: Open-source repository security-posture scanner (https://scorecard.dev/).
- **Strengths**: Standardized 0–10 hygiene scoring across branch protection, code review, `SECURITY.md`, and pinned dependencies.
- **Limitations**: Evaluates GitHub repository hygiene rather than SemVer upgrade waves or transitive SPDX license compatibility.

### 4. Socket.dev
- **Category**: Supply-chain attack prevention & behavioral scanner (https://socket.dev/).
- **Strengths**: Catches zero-day malware, typosquats, unexpected network/filesystem access, and risky install scripts before install time.
- **Limitations**: Cloud-backed behavioral analysis; does not solve Pareto SemVer upgrade waves or emit offline SPDX reciprocity proofs.

### 5. Snyk
- **Category**: Commercial developer-first SCA/SAST platform (https://snyk.io/).
- **Strengths**: Comprehensive CVE database, transitive dependency graphs, automated fix PRs, and enterprise license-compliance policies.
- **Limitations**: Commercial platform with network egress; heavier than a zero-dependency local Python audit CLI and MCP server.

### 6. `pip-compile` (`pip-tools`)
- **Category**: Open-source Python dependency pinning tool (https://github.com/jazzband/pip-tools).
- **Strengths**: Compiles `requirements.in` into reproducible, hash-pinnable `requirements.txt` lockfiles.
- **Limitations**: Pure pinning tool with no PyRisk scoring, upgrade wave planning, or SPDX license checking.

## Multi-Dimensional Comparison Matrix

| Dimension | `evopip` | Renovate | Dependabot | OpenSSF Scorecard | Socket.dev | Snyk |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary Job** | Risk, wave & SPDX audit | Auto update PRs | GitHub update bot | Repo hygiene score | Malware prevention | CVE / SCA platform |
| **PyRisk Abandonment / Bus Factor** | Built-in (`pyrisk.py`) | No | No | Repo hygiene | Risk alerts | Health metrics |
| **Pareto SemVer Wave Solver** | Built-in (`evopip.py`) | Grouping rules | Per-PR bumps | No | No | Fix PRs |
| **SPDX Reciprocity Prover** | Built-in (`kantian.py`) | No | No | No | License flags | Snyk License |
| **SHA-256 Audit Receipt** | Built-in (`audit.py`) | No | No | JSON output | Dashboard | Dashboard |
| **Live CVE / Malware Feed** | No (offline input) | Via advisories | GitHub Advisories | No | Yes (real-time) | Yes (real-time) |
| **Automated PR Creation** | No | Yes | Yes | No | Yes | Yes |
| **Runtime Dependencies** | `0` (pure stdlib) | Node.js / bot | GitHub hosted | Go / GitHub App | Cloud platform | Cloud platform |
| **Stdio MCP Server** | Built-in (`evopip-mcp`) | None | None | None | None | None |
| **License / Cost** | Apache-2.0 / Comm. | AGPL-3.0 | Free on GitHub | Apache-2.0 | Freemium / Paid | Freemium / Paid |

## Architectural Differentiators

- **Offline, Zero-Egress Determinism**: Scores dependencies, plans Pareto SemVer waves, and proves SPDX compatibility purely from structured JSON metadata.
- **Combined Receipt**: `run_full_audit()` unifies risk, upgrade-wave, and license engines under a single `audit_receipt_sha256`.
- **Agent-Ready Stdio MCP**: Exposes `evopip-mcp` (`protocolVersion: 2026-07-28`) with zero runtime dependencies.

## When Competitors Are Strictly Superior

- Choose **Renovate** or **Dependabot** when you want **automated pull requests** keeping lockfiles updated continuously on GitHub or GitLab.
- Choose **OpenSSF Scorecard** when vetting **GitHub repository security hygiene** (branch protection, CI pinning, code review).
- Choose **Socket.dev** when blocking **typosquatting, obfuscated malware, and risky install scripts** in real time.
- Choose **Snyk** for **enterprise-wide CVE intelligence, reachability, container/IaC scanning, and managed license policies**.
- Choose **`pip-compile`** (or `uv lock`) to **resolve and lock live packages** from PyPI.

## Evaluation Methodology

Each tool was evaluated on documented upstream capabilities: abandonment/risk scoring, upgrade-wave planning, SPDX license proving, live CVE/malware feeds, PR automation, and runtime footprint. No synthetic latency benchmarks against external platforms are claimed.

## Deep-Dive Trade-Offs: Offline Planning vs. Live Scanners

1. **Deterministic Auditability vs. Real-Time Advisories**: `evopip` never flakes due to network timeouts and produces identical `audit_receipt_sha256` hashes; feed it fresh metadata from live tools when up-to-the-minute CVEs matter.
2. **Pareto Waves vs. Flat Bulk Upgrades**: Grouping upgrades into topologically ordered, risk-bounded waves isolates regressions instead of mixing breaking major bumps together.

## Maintenance & Update Cadence

- **Quarterly**: Re-verify upstream links and capabilities for Renovate, Dependabot, OpenSSF Scorecard, Socket.dev, Snyk, and `pip-compile`.
- **Per Release**: Re-run `pytest -q --repos evopip` alongside `pytest -W error`.

## Frequently Asked Questions (FAQ)

**Q: Is `evopip` an online PyPI resolver?**
No. It evaluates structured dependency, version, and SPDX metadata deterministically offline.

**Q: Does `kantian.py` constitute legal advice?**
No. It provides deterministic SPDX reciprocity checks for engineering review, not formal legal counsel.

## Summary Recommendation

- **Offline Risk Scoring, Upgrade Waves & SPDX Proofs**: Adopt `evopip` (`pip install -e .`).
- **Live PR Bots & Security Feeds**: Pair with **Renovate** / **Dependabot**, **OpenSSF Scorecard**, **Socket.dev**, or **Snyk**.

## Glossary

- **SCA**: Software Composition Analysis for third-party dependency risk.
- **SPDX**: Software Package Data Exchange standard for license expressions.
- **Bus Factor**: Concentration risk when few maintainers control a package.

## Sources & References

1. Renovate Documentation: https://docs.renovatebot.com/
2. GitHub Dependabot Documentation: https://docs.github.com/en/code-security/dependabot
3. OpenSSF Scorecard: https://scorecard.dev/
4. Socket.dev: https://socket.dev/
5. Snyk Security Platform: https://snyk.io/
6. `pip-tools` (`pip-compile`): https://github.com/jazzband/pip-tools
7. Model Context Protocol (MCP) Specification: https://modelcontextprotocol.io/specification/

*Maintained in `skupriienko/evopip` under Apache-2.0 + Community Seed.*

## Additional Notes

- **Zero-Egress Posture**: Dependency manifests, version graphs, and SPDX trees remain strictly local.
- **Deterministic Receipts**: `audit_receipt_sha256` binds every finding to the exact input payload.
- **Complementary Ecosystem**: Run `evopip` alongside Renovate/Dependabot and `pip-compile`/`uv lock`.

*Last verified against upstream documentation in 2026.*
