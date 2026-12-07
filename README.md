# PyRisk EvoPip Kantian Audit

Python supply-chain audit suite: abandonment/bus-factor risk scorer, Pareto-minimal SemVer upgrade solver, and Kantian SPDX license prover.

[![CI](https://github.com/skupriienko/pyrisk-evopip-kantian-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/skupriienko/pyrisk-evopip-kantian-audit/actions/workflows/ci.yml) [![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776AB.svg?logo=python&logoColor=white)](https://www.python.org/) [![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-2ea44f.svg)](pyproject.toml) [![MCP 2026-07-28](https://img.shields.io/badge/MCP-2026--07--28-6f42c1.svg)](https://modelcontextprotocol.io/) [![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE) [![Try Live](https://img.shields.io/badge/Try%20Live-skupriienko.github.io%2F%23ai--lab-ff69b4.svg)](https://skupriienko.github.io/#ai-lab)

## Why It Exists & First-Principles Architecture

Blindly running `pip install --upgrade` risks breaking APIs, while ignoring transitive SPDX licenses creates compliance debt. `pyrisk-evopip-kantian-audit` scores package abandonment, bus-factor, and blast-radius risk, solves Pareto-minimal safe SemVer upgrade waves, and proves Kantian categorical-imperative license reciprocity across your dependency graph.

| Module | Responsibility |
| :--- | :--- |
| `pyrisk.py` | Dependency abandonment, bus-factor, and blast-radius risk scorer (`PyRiskReport`, `PackageRiskResult`) |
| `evopip.py` | Pareto-minimal safe SemVer upgrade wave solver (`EvoPipPlan`, `UpgradeWave`) |
| `kantian.py` | SPDX license reciprocity and obligation prover (`KantianAuditReport`, `KantianViolation`) |
| `engine.py` | Unified supply-chain audit orchestrator |
| `cli.py` | CLI with `score-risk`, `solve-upgrades`, `audit-licenses`, and `full-audit` |
| `mcp_server.py` | Stdio JSON-RPC 2.0 MCP server (`2026-07-28`) |

## Installation

```bash
pip install "git+https://github.com/skupriienko/pyrisk-evopip-kantian-audit.git"
```

## CLI Quickstart

```bash
python -m pyrisk_evopip_kantian_audit.cli score-risk deps.json --format json
python -m pyrisk_evopip_kantian_audit.cli solve-upgrades upgrades.json --format json
python -m pyrisk_evopip_kantian_audit.cli audit-licenses licenses.json --outbound Apache-2.0
python -m pyrisk_evopip_kantian_audit.cli full-audit bundle.json
```

## Python API Quickstart

```python
from pyrisk_evopip_kantian_audit import (
    PackageRiskInput,
    LicenseNode,
    SemVer,
)

v = SemVer(1, 4, 2)
node = LicenseNode(name="core-lib", spdx="MIT", dependencies=[])
```

## MCP Server Configuration

`pyrisk-evopip-kantian-audit` ships a zero-dependency stdio JSON-RPC 2.0 MCP server (`2026-07-28`) exposing: `pyrisk_score_dependencies`, `evopip_solve_upgrades`, `kantian_audit_licenses`, `supply_chain_full_audit`, `check_license_status`.

```json
{
  "mcpServers": {
    "pyrisk-evopip-kantian-audit": {
      "command": "pyrisk-evopip-kantian-audit-mcp",
      "args": []
    }
  }
}
```

## License

Licensed under **Apache-2.0** (see [LICENSE](LICENSE)).

- **Community Seed Tier:** Free for individuals, open-source projects, and organizations with `<200 employees` and `<$10M` annual revenue.
- **Commercial & Enterprise SLA:** Organizations exceeding those thresholds or requiring priority support, custom integrations, or compliance SLAs should review [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).
