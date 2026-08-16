"""Tests for callgraph and xrefs builder functions (no real Ghidra required)."""
from __future__ import annotations

from dataclasses import dataclass, field
from unittest.mock import patch

import pytest

from cancer.core.config import Settings
from cancer.core.ghidra import get_callgraph, get_xrefs


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _settings(**kwargs) -> Settings:
    defaults = dict(
        app_name="cancer",
        workspace_root="/tmp/cancer-test",
        database_url="sqlite:///test.db",
        llm_provider="disabled",
        llm_model="",
        llm_base_url="",
        ghidra_enabled=False,
        ghidra_home="",
        ghidra_headless_path="",
        ghidra_timeout_seconds=60,
        log_level="WARNING",
    )
    defaults.update(kwargs)
    return Settings(**defaults)


@dataclass
class _FakeFn:
    """Minimal fake Function object."""

    id: str
    name: str
    address: str = ""
    risk_score: int = 0
    source: str = "basic"
    decompiled_path: str | None = None
    suspicious_indicators: list[str] = field(default_factory=list)
    callers: list[str] = field(default_factory=list)
    callees: list[str] = field(default_factory=list)
    xrefs_from: list[str] = field(default_factory=list)
    xrefs_to: list[str] = field(default_factory=list)


@dataclass
class _FakeResult:
    artifact_id: str
    functions: list[_FakeFn]
    warnings: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# get_callgraph
# ---------------------------------------------------------------------------


def test_callgraph_empty_when_no_functions() -> None:
    """get_callgraph returns empty nodes/edges when artifact has no functions."""
    result = _FakeResult(artifact_id="abc", functions=[])

    with patch("cancer.core.functions.list_functions", return_value=result):
        data = get_callgraph(_settings(), "abc")

    assert data["artifact_id"] == "abc"
    assert data["nodes"] == []
    assert data["edges"] == []
    assert data["warnings"] == []


def test_callgraph_from_function_records() -> None:
    """Nodes and edges are built correctly from Function records with callees."""
    fn_a = _FakeFn(id="id_a", name="foo", risk_score=80, callees=["bar"])
    fn_b = _FakeFn(id="id_b", name="bar", risk_score=20)
    result = _FakeResult(artifact_id="xyz", functions=[fn_a, fn_b])

    with patch("cancer.core.functions.list_functions", return_value=result):
        data = get_callgraph(_settings(), "xyz")

    node_ids = {n["id"] for n in data["nodes"]}
    assert "id_a" in node_ids
    assert "id_b" in node_ids

    edges = data["edges"]
    assert len(edges) == 1
    assert edges[0]["source"] == "id_a"
    assert edges[0]["target"] == "id_b"
    assert edges[0]["kind"] == "call"


def test_callgraph_source_is_ghidra_when_any_ghidra_function() -> None:
    """source field is 'ghidra' when at least one function comes from Ghidra."""
    fn_a = _FakeFn(id="id_a", name="foo", source="ghidra")
    fn_b = _FakeFn(id="id_b", name="bar", source="basic")
    result = _FakeResult(artifact_id="xyz", functions=[fn_a, fn_b])

    with patch("cancer.core.functions.list_functions", return_value=result):
        data = get_callgraph(_settings(), "xyz")

    assert data["source"] == "ghidra"


def test_callgraph_source_is_basic_when_no_ghidra_function() -> None:
    fn_a = _FakeFn(id="id_a", name="foo", source="rabin2")
    result = _FakeResult(artifact_id="xyz", functions=[fn_a])

    with patch("cancer.core.functions.list_functions", return_value=result):
        data = get_callgraph(_settings(), "xyz")

    assert data["source"] == "basic"


def test_callgraph_no_duplicate_edges() -> None:
    """Each callee edge is added only once even if callee appears multiple times."""
    fn_a = _FakeFn(id="id_a", name="foo", callees=["bar", "bar"])
    fn_b = _FakeFn(id="id_b", name="bar")
    result = _FakeResult(artifact_id="xyz", functions=[fn_a, fn_b])

    with patch("cancer.core.functions.list_functions", return_value=result):
        data = get_callgraph(_settings(), "xyz")

    assert len(data["edges"]) == 1


# ---------------------------------------------------------------------------
# get_xrefs
# ---------------------------------------------------------------------------


def test_xrefs_empty_when_no_functions() -> None:
    """get_xrefs returns empty xrefs list when artifact has no functions."""
    result = _FakeResult(artifact_id="abc", functions=[])

    with patch("cancer.core.functions.list_functions", return_value=result):
        data = get_xrefs(_settings(), "abc")

    assert data["artifact_id"] == "abc"
    assert data["xrefs"] == []
    assert data["warnings"] == []


def test_xrefs_from_function_xref_fields() -> None:
    """xrefs are built from both xrefs_from and xrefs_to fields."""
    fn = _FakeFn(id="id_a", name="foo", address="0x1000", xrefs_from=["extA"], xrefs_to=["extB"])
    result = _FakeResult(artifact_id="xyz", functions=[fn])

    with patch("cancer.core.functions.list_functions", return_value=result):
        data = get_xrefs(_settings(), "xyz")

    xrefs = data["xrefs"]
    assert any(x["source"] == "extA" and x["target"] == "0x1000" for x in xrefs)
    assert any(x["source"] == "0x1000" and x["target"] == "extB" for x in xrefs)
