# evopip — Architecture

## 1. Architectural Overview

`evopip` (`v1.0.2`) is a zero-runtime-dependency, offline Python dependency risk scorer, Pareto-minimal SemVer upgrade wave solver, and transitive SPDX license reciprocity prover built solely on Python 3.10+ standard library modules (`dependencies = []`). It unifies three deterministic analysis engines under `run_full_audit()`, emitting a tamper-evident `audit_receipt_sha256` across a typed Python API, 4-subcommand CLI (`evopip`), and stdio JSON-RPC 2.0 MCP server (`evopip-mcp`, `protocolVersion: 2026-07-28`).

## 2. Processing Pipeline Diagram

```text
+-----------------------------------------------------------------------------+
|                         evopip (Python 3.10+ stdlib)                        |
|                                                                             |
|  audit_input.json (dependencies + upgrades + licenses + outbound_license)   |
|                                     |                                       |
|                                     v                                       |
|  [audit.py]   run_full_audit() Orchestrator                                 |
|                                     |                                       |
|         +---------------------------+---------------------------+           |
|         v                           v                           v           |
|  [pyrisk.py]                 [evopip.py]                 [kantian.py]       |
|  score_pyrisk() /            parse_semver()              classify_spdx_     |
|  score_pyrisk_raw()          classify_bump()             expression()       |
|  - abandonment / days        solve_evopip_upgrades()     audit_kantian_     |
|  - maintainer bus-factor     - topological wave order    licenses()         |
|  - CVE & blast radius        - Pareto risk-bounded       - reciprocity proof|
|         |                           |                           |           |
|         +---------------------------+---------------------------+           |
|                                     v                                       |
|  Deterministic Report + `audit_receipt_sha256`                              |
|                                     |                                       |
|         +---------------------------+---------------------------+           |
|         v                                                       v           |
|  [cli.py]  score-risk | solve-upgrades |                 [mcp_server.py]    |
|            audit-licenses | full-audit                    2026-07-28 stdio  |
+-----------------------------------------------------------------------------+
```

## 3. Source Module Map (`src/evopip/`)

| Module | Primary Responsibility | Key Contracts / Guarantees |
| :--- | :--- | :--- |
| `pyrisk.py` | `score_pyrisk` / `score_pyrisk_raw` | Abandonment, maintainer concentration, CVE & blast-radius scoring |
| `evopip.py` | `parse_semver`, `classify_bump`, `solve_evopip_upgrades` | Topologically ordered, risk-bounded Pareto upgrade waves |
| `kantian.py` | `classify_spdx_expression`, `audit_kantian_licenses` | Proves transitive SPDX compatibility with `outbound_license` |
| `audit.py` | `run_full_audit` orchestrator | Combines all three engines + emits `audit_receipt_sha256` |
| `cli.py` | CLI entrypoint (`evopip`) | `score-risk`, `solve-upgrades`, `audit-licenses`, `full-audit` |
| `mcp_server.py` | Stdio JSON-RPC 2.0 MCP server (`evopip-mcp`) | Protocol `2026-07-28`; bounded stdio framing |

## 4. Core Capabilities

1. **PyRisk Abandonment & Blast-Radius Scorer (`pyrisk.py`)**: Quantifies risk from `days_since_release`, `maintainers_count` (bus factor), `dependents_count`, and `cve_count`.
2. **Pareto SemVer Upgrade Wave Solver (`evopip.py`)**: Parses SemVer strings, classifies patch/minor/major bumps, and groups upgrades into topologically ordered, risk-bounded waves.
3. **Kantian SPDX Reciprocity Prover (`kantian.py`)**: Parses SPDX expressions and checks whether every transitive dependency is compatible with the project's `outbound_license`.
4. **Combined SHA-256 Receipt (`audit.py`)**: Produces reproducible JSON reports sealed with `audit_receipt_sha256`.

## 5. Core Design Invariants

1. **Zero Runtime Dependencies**: `pyproject.toml` declares `dependencies = []` — runs on Python 3.10+ stdlib.
2. **Strict Typing**: Configured with `mypy --strict` and `ruff` across `src/evopip`.
3. **Deterministic Offline Execution**: Identical JSON metadata always produces identical waves, license verdicts, and SHA-256 receipts.
4. **Zero Network Egress**: Does not hit PyPI, GitHub, or external advisory databases during evaluation.

## 6. AIAG-VDA FMEA (Failure Mode and Effects Analysis)

| ID | Failure Mode | Potential Effect | S | O | D | RPN | Mitigation & Control |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| F1 | Non-SemVer version string supplied | Parse failure in `parse_semver` | 5 | 3 | 1 | 15 | Explicit validation & structured error reporting |
| F2 | Missing `days_since_release` or CVE count | Skewed PyRisk score | 6 | 3 | 2 | 36 | Typed input contract in `pyrisk.py` |
| F3 | Unrecognized SPDX expression | Undetected copyleft incompatibility | 8 | 2 | 2 | 32 | Conservative handling in `classify_spdx_expression` |
| F4 | Expected live PyPI index resolution | Stale offline metadata | 5 | 2 | 1 | 10 | Explicit non-goal under `When NOT to Use` |
| F5 | Mistaking license check for legal advice | Unreviewed commercial distribution | 9 | 1 | 2 | 18 | Explicit non-goal: deterministic heuristic, not counsel |
| F6 | Broken wave ordering on upgrade graph | Cascading build break | 7 | 2 | 1 | 14 | Topological ordering in `solve_evopip_upgrades` |

## 7. CLI & MCP Integration Surface

- **Full Audit**: `evopip full-audit --input audit_input.json --outbound-license Apache-2.0`.
- **Single-Engine Commands**: `score-risk`, `solve-upgrades`, and `audit-licenses`.
- **MCP Server**: `evopip-mcp` (`protocolVersion: 2026-07-28`) over stdio JSON-RPC 2.0.

## 8. Verification & Quality Gates

- **Test Suite**: `pytest -W error` (with Hypothesis property-based tests)
- **Lint & Strict Typing**: `ruff check` and `mypy --strict`
- **Runnable Example**: `python examples/quickstart.py`
- **Related Docs**: `docs/spec.md`, `docs/COMPETITIVE_RESEARCH.md`

## 9. Scope Boundaries

`evopip` is **not** an online PyPI index resolver (like `pip` or `uv`), **not** a live CVE feed, and **not** legal counsel. It evaluates structured dependency, version, and SPDX metadata deterministically offline.

## 10. Operational Notes

- Pair `evopip` with `uv lock` or `pip-compile` to generate pinned metadata inputs before auditing.
- Archive `audit_receipt_sha256` alongside release artifacts for reproducible supply-chain evidence.
- See `LICENSE` and `LICENSE-COMMERCIAL.md` for Apache-2.0 + Community Seed terms.

## 11. Glossary

- **Bus Factor**: Risk concentration when very few maintainers control a critical package.
- **Pareto Wave**: Upgrade batch balancing risk minimization against forward version progress.
- **SPDX**: Software Package Data Exchange standard for machine-readable license expressions.
- **SemVer**: Semantic Versioning (`MAJOR.MINOR.PATCH`).

*Verified for `evopip` `v1.0.2` (`Apache-2.0` + Community Seed).*

## 12. Related Specifications

- Technical specification: `docs/spec.md`
- Competitive comparison: `docs/COMPETITIVE_RESEARCH.md`
- Example walkthrough: `examples/quickstart.py`
- License terms: `LICENSE` and `LICENSE-COMMERCIAL.md`
