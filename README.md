# pyrisk-evopip-kantian-audit

Zero-dependency Python supply-chain audit suite consolidating three capabilities under an Open-Core Apache-2.0 license:

1. **#167 PyRisk** (`score_pyrisk`): Scores dependency abandonment, maintainer bus-factor concentration, CVE exposure, and transitive blast radius across dependency graphs.
2. **#170 Evopip** (`solve_evopip_upgrades`): Solves Pareto-minimal, topologically valid SemVer upgrade wave sequences that isolate breaking `major` upgrades into dedicated canary waves with rollback checkpoints.
3. **#260 Kantian License Guard** (`audit_kantian_licenses`): Proves Categorical-Imperative SPDX license universalizability, transitive copyleft taint propagation, and attribution/NOTICE obligations.

## CLI Usage

```bash
pyrisk-evopip-kantian-audit score-risk deps.json --format json
pyrisk-evopip-kantian-audit solve-upgrades upgrades.json --format json
pyrisk-evopip-kantian-audit audit-licenses licenses.json --outbound Apache-2.0
pyrisk-evopip-kantian-audit full-audit manifest.json --outbound Apache-2.0
pyrisk-evopip-kantian-audit-mcp
```

## MCP Server (`2026-07-28`)

Exposes 5 stdio JSON-RPC 2.0 tools with a 4 MiB line guard (`MAX_STDIN_LINE_BYTES = 4_194_304`):
- `pyrisk_score_dependencies`
- `evopip_solve_upgrades`
- `kantian_audit_licenses`
- `supply_chain_full_audit`
- `check_license_status`

## License

- Open-Source Core: `Apache-2.0` (`LICENSE`)
- Commercial Dual-Contour: `LICENSE-COMMERCIAL.md`
