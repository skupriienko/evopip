"""Integration tests for CLI subcommands and MCP 2026-07-28 stdio server."""
from __future__ import annotations

import io
import json
from pathlib import Path

from pyrisk_evopip_kantian_audit.cli import main as cli_main
from pyrisk_evopip_kantian_audit.mcp_server import PROTOCOL_VERSION, run_stdio_server


def test_integration_cli_full_audit(tmp_path: Path, capsys: object) -> None:
    manifest = {
        "outbound_license": "Apache-2.0",
        "dependencies": [
            {
                "name": "http-core",
                "days_since_release": 45,
                "maintainers_count": 3,
                "top_maintainer_commit_share": 0.45,
                "license": "MIT",
            },
            {
                "name": "cli-shell",
                "days_since_release": 10,
                "maintainers_count": 4,
                "top_maintainer_commit_share": 0.35,
                "depends_on": ["http-core"],
                "license": "Apache-2.0",
            },
        ],
        "upgrades": [
            {
                "name": "http-core",
                "current_version": "1.0.0",
                "target_version": "1.1.0",
            },
            {
                "name": "cli-shell",
                "current_version": "2.0.0",
                "target_version": "3.0.0",
                "depends_on": ["http-core"],
            },
        ],
    }
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(json.dumps(manifest), encoding="utf-8")

    rc = cli_main(["full-audit", str(manifest_file), "--format", "json"])
    assert rc == 0


def test_integration_mcp_protocol_and_tools() -> None:
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "pyrisk_score_dependencies",
                "arguments": {
                    "dependencies": [
                        {"name": "alpha", "days_since_release": 10, "maintainers_count": 3}
                    ]
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "kantian_audit_licenses",
                "arguments": {
                    "nodes": [{"name": "alpha", "license_expr": "GPL-3.0"}],
                    "outbound_license": "MIT",
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "check_license_status", "arguments": {}},
        },
        {"jsonrpc": "2.0", "id": 7, "method": "unknown/method"},
    ]
    stdin = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    stdout = io.StringIO()
    run_stdio_server(stdin=stdin, stdout=stdout)

    responses = [json.loads(line) for line in stdout.getvalue().strip().splitlines()]
    assert len(responses) == 7  # notification produces no response
    assert responses[0]["result"]["protocolVersion"] == PROTOCOL_VERSION
    assert len(responses[2]["result"]["tools"]) == 5
    pyrisk_payload = json.loads(responses[3]["result"]["content"][0]["text"])
    assert pyrisk_payload["packages"][0]["name"] == "alpha"
    kantian_payload = json.loads(responses[4]["result"]["content"][0]["text"])
    assert kantian_payload["verdict"] == "FAIL"
    assert responses[6]["error"]["code"] == -32601
