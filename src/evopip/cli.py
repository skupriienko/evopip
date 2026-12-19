"""Zero-dependency CLI for evopip."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .audit import run_full_audit
from .evopip import solve_evopip_upgrades_raw
from .kantian import audit_kantian_licenses_raw
from .pyrisk import score_pyrisk_raw


def _load_json_input(source: str) -> Any:
    if source == "-":
        return json.loads(sys.stdin.read())
    return json.loads(Path(source).read_text(encoding="utf-8"))


def _emit(payload: dict[str, Any], fmt: str) -> None:
    if fmt == "json":
        print(json.dumps(payload, indent=2))
        return
    print(json.dumps(payload, indent=2, sort_keys=True))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evopip",
        description="PyRisk scorer, EvoPip SemVer solver, and Kantian License Guard.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_risk = sub.add_parser(
        "score-risk", help="Score dependency abandonment, bus-factor, and blast radius."
    )
    p_risk.add_argument("input", help="Path to JSON file or '-' for stdin.")
    p_risk.add_argument("--format", choices=("json", "text"), default="json")

    p_evo = sub.add_parser("solve-upgrades", help="Solve Pareto-minimal safe SemVer upgrade waves.")
    p_evo.add_argument("input", help="Path to JSON file or '-' for stdin.")
    p_evo.add_argument("--format", choices=("json", "text"), default="json")

    p_kant = sub.add_parser(
        "audit-licenses", help="Prove Kantian license reciprocity and obligations."
    )
    p_kant.add_argument("input", help="Path to JSON file or '-' for stdin.")
    p_kant.add_argument("--outbound", default="Apache-2.0", help="Target outbound SPDX license.")
    p_kant.add_argument("--format", choices=("json", "text"), default="json")

    p_full = sub.add_parser(
        "full-audit", help="Run all 3 engines and emit a SHA-256 audit receipt."
    )
    p_full.add_argument("input", help="Path to JSON file or '-' for stdin.")
    p_full.add_argument("--outbound", default="Apache-2.0", help="Target outbound SPDX license.")
    p_full.add_argument("--format", choices=("json", "text"), default="json")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    data = _load_json_input(str(args.input))

    if args.command == "score-risk":
        items = data["dependencies"] if isinstance(data, dict) else data
        _emit(score_pyrisk_raw(items), str(args.format))
        return 0

    if args.command == "solve-upgrades":
        items = data["candidates"] if isinstance(data, dict) else data
        _emit(solve_evopip_upgrades_raw(items), str(args.format))
        return 0

    if args.command == "audit-licenses":
        items = data["nodes"] if isinstance(data, dict) else data
        _emit(
            audit_kantian_licenses_raw(items, outbound_license=str(args.outbound)), str(args.format)
        )
        return 0

    if args.command == "full-audit":
        if not isinstance(data, dict):
            raise ValueError("full-audit input must be a JSON object.")
        result = run_full_audit(
            dependencies=data.get("dependencies", ()),
            upgrades=data.get("upgrades", ()),
            licenses=data.get("licenses", ()),
            outbound_license=str(data.get("outbound_license", args.outbound)),
        )
        _emit(result, str(args.format))
        return 0 if result["overall_status"] == "PASS" else 2

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
