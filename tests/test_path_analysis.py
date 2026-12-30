'''
Tests for the pure-Python static reachability and report-writing logic in
`path_analysis`:
  - known_block_addrs
  - is_address_reachable (over a small networkx DiGraph of Block-like nodes)
  - write_path_report (valid JSON, correct fields)

These tests are pure Python (no angr project, no gcc required). A fake CFG
object exposing a `.graph` networkx DiGraph of `Block`-like nodes (each with an
`.addr`) is used so the reachability logic can be exercised in isolation.
'''

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    import angr

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import networkx as nx  # noqa: E402

from path_analysis import (  # noqa: E402
    PathConfig,
    is_address_reachable,
    known_block_addrs,
    write_path_report,
)


class _Block:
    '''A minimal stand-in for an angr basic block: it only needs `.addr`.'''

    def __init__(self, addr: int) -> None:
        self.addr = addr


def _make_cfg(edges: list[tuple[int, int]]) -> "angr.analyses.CFGFast":
    '''
    Builds a fake CFG object whose `.graph` is a networkx DiGraph of `_Block`
    nodes. `edges` is a list of (start_addr, end_addr) tuples.
    '''
    graph = nx.DiGraph()
    seen: dict[int, _Block] = {}

    def _node(addr: int) -> _Block:
        if addr not in seen:
            seen[addr] = _Block(addr)
        return seen[addr]

    for u, v in edges:
        graph.add_edge(_node(u), _node(v))

    return cast("angr.analyses.CFGFast", SimpleNamespace(graph=graph))


# ---------------------------------------------------------------------------
# known_block_addrs
# ---------------------------------------------------------------------------

def test_known_block_addrs_returns_all_node_addrs() -> None:
    '''known_block_addrs returns the set of all node addresses in the CFG.'''
    cfg = _make_cfg([(0x1000, 0x2000), (0x2000, 0x3000)])
    assert known_block_addrs(cfg) == {0x1000, 0x2000, 0x3000}


def test_known_block_addrs_empty_graph() -> None:
    '''An empty graph yields an empty address set.'''
    cfg = _make_cfg([])
    assert known_block_addrs(cfg) == set()


# ---------------------------------------------------------------------------
# is_address_reachable
# ---------------------------------------------------------------------------

def test_reachable_connected_pair() -> None:
    '''A pair connected by a directed path is reachable.'''
    cfg = _make_cfg([(0x1000, 0x2000), (0x2000, 0x3000)])
    reachable, reason = is_address_reachable(cfg, 0x1000, 0x3000)
    assert reachable is True
    assert reason == "reachable"


def test_reachable_same_block() -> None:
    '''A block is trivially reachable from itself.'''
    cfg = _make_cfg([(0x1000, 0x2000)])
    reachable, reason = is_address_reachable(cfg, 0x1000, 0x1000)
    assert reachable is True
    assert reason == "reachable"


def test_not_reachable_disconnected() -> None:
    '''Blocks in separate components are not reachable from each other.'''
    cfg = _make_cfg([(0x1000, 0x2000), (0x4000, 0x5000)])
    reachable, reason = is_address_reachable(cfg, 0x1000, 0x5000)
    assert reachable is False
    assert reason == (
        "no control-flow path from 0x1000 to 0x5000")


def test_not_reachable_reverse_direction() -> None:
    '''The reverse direction of a directed edge is not a valid path.'''
    cfg = _make_cfg([(0x1000, 0x2000)])
    reachable, reason = is_address_reachable(cfg, 0x2000, 0x1000)
    assert reachable is False
    assert reason == (
        "no control-flow path from 0x2000 to 0x1000")


def test_unknown_start_address() -> None:
    '''An unknown start address is reported with a "not a known basic block" reason.'''
    cfg = _make_cfg([(0x1000, 0x2000)])
    reachable, reason = is_address_reachable(cfg, 0xDEAD, 0x2000)
    assert reachable is False
    assert reason == "start address 0xdead is not a known basic block"


def test_unknown_end_address() -> None:
    '''An unknown end address is reported with a "not a known basic block" reason.'''
    cfg = _make_cfg([(0x1000, 0x2000)])
    reachable, reason = is_address_reachable(cfg, 0x1000, 0xBEEF)
    assert reachable is False
    assert reason == "end address 0xbeef is not a known basic block"


def test_unknown_both_addresses_reports_start_first() -> None:
    '''When both addresses are unknown, the start address is reported first.'''
    cfg = _make_cfg([(0x1000, 0x2000)])
    reachable, reason = is_address_reachable(cfg, 0xDEAD, 0xBEEF)
    assert reachable is False
    assert "start address" in reason


# ---------------------------------------------------------------------------
# write_path_report
# ---------------------------------------------------------------------------

def test_write_path_report_not_reached(tmp_path: Path) -> None:
    '''A not-reached report is valid JSON with the correct fields and no seed fields.'''
    cfg = PathConfig(start_addr=0x1000, end_addr=0x2000, with_args=False)
    out = tmp_path / "path_manifest.json"
    returned = write_path_report(
        str(out), "/bin/fake", cfg, False,
        "no control-flow path from 0x1000 to 0x2000",
        budget={"timeout": 120, "max_steps": 20000})
    assert returned == str(out)
    assert out.is_file()

    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["binary"] == "/bin/fake"
    assert data["start"] == "0x1000"
    assert data["end"] == "0x2000"
    assert data["with_args"] is False
    assert data["reached"] is False
    assert data["reason"] == "no control-flow path from 0x1000 to 0x2000"
    assert data["budget"] == {"timeout": 120, "max_steps": 20000}
    # Optional seed fields are absent when not provided.
    assert "seed_path" not in data
    assert "argv_bytes" not in data
    assert "stdin_bytes" not in data
    assert "seed_bytes" not in data


def test_write_path_report_reached_with_seed(tmp_path: Path) -> None:
    '''A reached report includes the seed path, path length, and byte breakdown.'''
    cfg = PathConfig(start_addr=0x1000, end_addr=0x2000, with_args=True)
    out = tmp_path / "path_manifest.json"
    write_path_report(
        str(out), "/bin/fake", cfg, True, "reachable",
        seed_path="path_seed_0000.bin", path_length=7,
        budget={"timeout": 120, "max_steps": 20000},
        argv_bytes=b"a\x00", stdin_bytes=b"hello", seed_bytes=b"a\x00hello")

    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["reached"] is True
    assert data["reason"] == "reachable"
    assert data["with_args"] is True
    assert data["seed_path"] == "path_seed_0000.bin"
    assert data["path_length"] == 7
    assert data["argv_bytes"] == "6100"
    assert data["stdin_bytes"] == "68656c6c6f"
    assert data["seed_bytes"] == "610068656c6c6f"


def test_write_path_report_none_cfg(tmp_path: Path) -> None:
    '''A None cfg is tolerated and yields null start/end in the report.'''
    out = tmp_path / "path_manifest.json"
    write_path_report(str(out), "/bin/fake", None, False, "reason-x")
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["start"] is None
    assert data["end"] is None
    assert data["with_args"] is False


def test_write_path_report_returns_path(tmp_path: Path) -> None:
    '''write_path_report returns the path of the report it wrote.'''
    cfg = PathConfig(start_addr=0x1000, end_addr=0x2000)
    out = tmp_path / "path_manifest.json"
    assert write_path_report(str(out), "/bin/fake", cfg, True, "reachable") == str(out)
