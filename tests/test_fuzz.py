"""Fuzz tests for malformed SemVer, extreme telemetry, SPDX strings, and RPC inputs."""
from __future__ import annotations

import io

import pytest

from pyrisk_evopip_kantian_audit import (
    PackageRiskInput,
    classify_spdx_expression,
    parse_semver,
    score_pyrisk,
)
from pyrisk_evopip_kantian_audit.mcp_server import MAX_STDIN_LINE_BYTES, run_stdio_server


@pytest.mark.parametrize(
    "bad_ver",
    ["", "1.2", "abc", "1.2.3.4", "v", "1.2.-alpha", "999.999.x"],
)
def test_fuzz_invalid_semver_rejected(bad_ver: str) -> None:
    with pytest.raises(ValueError):
        parse_semver(bad_ver)


def test_fuzz_negative_telemetry_clamped() -> None:
    pkg = PackageRiskInput(
        name="fuzz-pkg",
        days_since_release=-500,
        maintainers_count=-3,
        top_maintainer_commit_share=9.9,
        dependents_count=-10,
        cve_count=-2,
    )
    res = score_pyrisk((pkg,)).packages[0]
    assert 0.0 <= res.composite_risk <= 100.0
    assert res.effective_bus_factor == 0


@pytest.mark.parametrize(
    "expr",
    ["", "   ", "((()))", "MIT OR ", "AND GPL-3.0", "WEIRD-LICENSE-999"],
)
def test_fuzz_spdx_expressions_never_crash(expr: str) -> None:
    tier = classify_spdx_expression(expr)
    assert tier in {
        "permissive",
        "weak_copyleft",
        "strong_copyleft",
        "network_copyleft",
        "proprietary",
        "unknown",
    }


def test_fuzz_mcp_oversized_line_and_bad_json() -> None:
    oversized = "{" + ("a" * (MAX_STDIN_LINE_BYTES + 10)) + "}\n"
    bad_json = "{not-valid-json\n"
    stdin = io.StringIO(oversized + bad_json)
    stdout = io.StringIO()
    run_stdio_server(stdin=stdin, stdout=stdout)
    lines = stdout.getvalue().strip().splitlines()
    assert len(lines) == 2
    assert "4 MiB guard" in lines[0]
    assert "-32700" in lines[1]
