"""Zero-dependency Stdio JSON-RPC 2.0 MCP Server (protocolVersion 2026-07-28)."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from .audit import run_full_audit
from .evopip import solve_evopip_upgrades_raw
from .kantian import audit_kantian_licenses_raw
from .pyrisk import score_pyrisk_raw

SERVER_NAME = "evopip-mcp"
SERVER_VERSION = "1.0.2"
PROTOCOL_VERSION = "2026-07-28"
MAX_STDIN_LINE_BYTES = 4_194_304

TOOLS: list[dict[str, Any]] = [
    {
        "name": "pyrisk_score_dependencies",
        "description": "Compute PyRisk abandonment, maintainer bus-factor, and transitive blast-radius scores.",
        "inputSchema": {
            "type": "object",
            "required": ["dependencies"],
            "properties": {"dependencies": {"type": "array"}},
        },
    },
    {
        "name": "evopip_solve_upgrades",
        "description": "Solve a Pareto-minimal, topologically ordered SemVer upgrade wave plan.",
        "inputSchema": {
            "type": "object",
            "required": ["candidates"],
            "properties": {"candidates": {"type": "array"}},
        },
    },
    {
        "name": "kantian_audit_licenses",
        "description": "Prove Kantian Categorical-Imperative license reciprocity, copyleft taint, and obligations.",
        "inputSchema": {
            "type": "object",
            "required": ["nodes"],
            "properties": {
                "nodes": {"type": "array"},
                "outbound_license": {"type": "string"},
            },
        },
    },
    {
        "name": "supply_chain_full_audit",
        "description": "Run PyRisk, EvoPip, and Kantian License Guard together and emit a SHA-256 receipt.",
        "inputSchema": {
            "type": "object",
            "required": ["dependencies"],
            "properties": {
                "dependencies": {"type": "array"},
                "upgrades": {"type": "array"},
                "licenses": {"type": "array"},
                "outbound_license": {"type": "string"},
            },
        },
    },
    {
        "name": "check_license_status",
        "description": "Return Open-Core Apache-2.0 and Commercial Dual-Contour license metadata.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "pyrisk_score_dependencies":
        return score_pyrisk_raw(args["dependencies"])
    if name == "evopip_solve_upgrades":
        return solve_evopip_upgrades_raw(args["candidates"])
    if name == "kantian_audit_licenses":
        return audit_kantian_licenses_raw(
            args["nodes"],
            outbound_license=str(args.get("outbound_license", "Apache-2.0")),
        )
    if name == "supply_chain_full_audit":
        return run_full_audit(
            dependencies=args["dependencies"],
            upgrades=args.get("upgrades", ()),
            licenses=args.get("licenses", ()),
            outbound_license=str(args.get("outbound_license", "Apache-2.0")),
        )
    if name == "check_license_status":
        return {
            "core_license": "Apache-2.0",
            "commercial_model": "Common Paper Software License Agreement v1.0",
            "community_seed": "Free (<200 employees and <$10M revenue)",
        }
    raise KeyError(f"Unknown tool {name!r}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = req.get("params") or {}
        try:
            payload = _call_tool(str(params.get("name", "")), dict(params.get("arguments") or {}))
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload)}],
                    "isError": False,
                },
            }
        except (KeyError, TypeError, ValueError, OSError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_stdio_server(stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    for line in in_stream:
        if len(line.encode("utf-8")) > MAX_STDIN_LINE_BYTES:
            resp: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Request line exceeds 4 MiB guard"},
            }
        else:
            raw = line.strip()
            if not raw:
                continue
            try:
                req = json.loads(raw)
                resp = handle_rpc_request(req)
            except json.JSONDecodeError as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": str(exc)},
                }
        if resp is not None:
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()


def main() -> None:
    run_stdio_server()


if __name__ == "__main__":
    main()
