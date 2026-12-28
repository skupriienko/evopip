# evopip

[![CI](https://github.com/skupriienko/evopip/actions/workflows/ci.yml/badge.svg)](https://github.com/skupriienko/evopip/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-1.0.1-blue.svg)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)
![MCP 2026-07-28](https://img.shields.io/badge/MCP-2026--07--28-purple.svg)
![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-green.svg)

> Stop guessing which dependency upgrades break builds or violate licenses: PyRisk abandonment/blast-radius scorer, Pareto-minimal SemVer upgrade wave solver, and Kantian SPDX reciprocity prover.

## The Problem
Blindly running `pip install -U` breaks production builds, while unvetted transitive dependencies introduce abandoned maintainers or copyleft license conflicts. `evopip` scores package abandonment and bus-factor risk, computes Pareto-minimal safe SemVer upgrade waves, proves SPDX license reciprocity, and emits a SHA-256 audit receipt.

## Installation

```bash
pip install -e . --no-build-isolation --no-deps
```

## Quickstart

Run the verified end-to-end example:

```bash
python examples/quickstart.py
```

```python
from evopip import run_full_audit

report = run_full_audit(
    dependencies=[
        {
            "name": "httpx",
            "days_since_release": 45,
            "maintainers_count": 6,
            "dependents_count": 12,
            "cve_count": 0,
        }
    ],
    upgrades=[
        {
            "name": "httpx",
            "current_version": "0.27.0",
            "target_version": "0.28.1",
            "risk_score": 0.1,
            "breaking_changes": 0,
        }
    ],
    licenses=[{"name": "httpx", "license_expr": "BSD-3-Clause"}],
    outbound_license="Apache-2.0",
)
```

## CLI & MCP Usage

```bash
evopip --help
evopip full-audit --input audit_input.json --outbound-license Apache-2.0
```

Stdio MCP server (`protocolVersion: 2026-07-28`):

```json
{
  "mcpServers": {
    "evopip": {
      "command": "evopip-mcp",
      "args": []
    }
  }
}
```

## Technical Architecture & Specialist Reference

- **`pyrisk.py`**: `score_pyrisk` / `score_pyrisk_raw` — Computes composite abandonment, maintainer concentration, CVE, and blast-radius risk.
- **`evopip.py`**: `parse_semver`, `classify_bump`, and `solve_evopip_upgrades` — Plans topologically ordered, risk-bounded upgrade waves.
- **`kantian.py`**: `classify_spdx_expression` and `audit_kantian_licenses` — Proves transitive SPDX license compatibility with an outbound license.
- **`audit.py`**: `run_full_audit` — Combines all three engines and emits `audit_receipt_sha256`.
- **`cli.py` & `mcp_server.py`**: 4 CLI subcommands (`score-risk`, `solve-upgrades`, `audit-licenses`, `full-audit`) and stdio MCP server (`protocolVersion: 2026-07-28`).

See [`docs/spec.md`](docs/spec.md) for the full module and verification contract.

## Competitive Comparison Matrix

| Capability | `evopip` | Renovate | Dependabot | OpenSSF Scorecard | Socket.dev / Snyk |
| :--- | :--- | :--- | :--- | :--- | :--- |
| PyRisk abandonment / bus-factor score | Built-in (`pyrisk.py`) | No | No | Repo hygiene | Advisory / malware |
| Pareto SemVer upgrade wave solver | Built-in (`evopip.py`) | Grouping rules | Per-PR bumps | No | Fix PRs |
| Transitive SPDX reciprocity prover | Built-in (`kantian.py`) | No | No | No | Snyk License |
| SHA-256 audit receipt | Built-in (`audit.py`) | No | No | JSON report | Dashboard |
| Runtime dependencies | `0` (pure stdlib) | Node.js / bot | GitHub hosted | Go / GitHub App | Cloud platform |
| Stdio MCP server | Built-in (`evopip-mcp`) | None | None | None | None |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/COMPETITIVE_RESEARCH.md](docs/COMPETITIVE_RESEARCH.md) for full profiles and verified citations.

## When NOT to Use

Do not use `evopip` as an online PyPI index resolver or legal counsel; it evaluates structured dependency, version, and SPDX metadata deterministically offline.

## Maintainer

Serhii Kupriienko (@skupriienko) — https://github.com/skupriienko · https://skupriienko.github.io/

## License

Licensed under **Apache-2.0** for open-source and **Community Seed** use. See [`LICENSE`](LICENSE) and [`LICENSE-COMMERCIAL.md`](LICENSE-COMMERCIAL.md).
