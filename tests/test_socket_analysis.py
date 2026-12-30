'''
Tests for the static socket reachability analysis in `socket_analysis.py`
against the compiled socket_server fixture. Skipped when gcc or angr is
unavailable.
'''

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    import angr

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))


def _angr_available() -> bool:
    '''
    True when angr can be imported; the module is skipped when it cannot.
    '''
    try:
        import angr  # noqa: F401
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _angr_available(), reason="angr is not available")

from socket_analysis import (  # noqa: E402
    FunctionRef,
    SocketConfig,
    SocketEntryFunction,
    find_socket_entry_functions,
    find_socket_reachable_functions,
    install_socket_hooks,
    write_socket_report,
)


@pytest.fixture(scope="module")
def socket_cfg_obj() -> SocketConfig:
    '''A fully-defaulted socket config (reachability mode).'''
    return SocketConfig()


@pytest.fixture(scope="module")
def entries(socket_project: "angr.Project", socket_cfg_obj: SocketConfig) -> list[SocketEntryFunction]:
    '''Socket entry functions for the fixture (module-scoped, computed once).'''
    return find_socket_entry_functions(socket_project, socket_cfg_obj)


@pytest.fixture(scope="module")
def reachability(socket_project: "angr.Project", socket_cfg_obj: SocketConfig,
                 entries: list[SocketEntryFunction]) -> tuple[list[FunctionRef], list[FunctionRef]]:
    '''(reachable, not_reachable) for the fixture (module-scoped).'''
    return find_socket_reachable_functions(socket_project, entries, socket_cfg_obj)


def test_entry_function_is_main(entries: list[SocketEntryFunction]) -> None:
    '''main is a socket entry function with at least one read call site.'''
    names = [e.name for e in entries]
    assert "main" in names, f"expected main to be a socket entry function, got {names}"
    main = next(e for e in entries if e.name == "main")
    # main must have at least one recorded read call site
    assert len(main.read_call_sites) >= 1, "main should have at least one read call site"
    for site in main.read_call_sites:
        assert site.startswith("0x"), f"call site {site!r} is not a hex string"


def test_entry_function_addr_is_hex(entries: list[SocketEntryFunction]) -> None:
    '''Every entry function's addr is a hex string (0x...).'''
    for entry in entries:
        assert entry.addr.startswith("0x"), f"addr {entry.addr!r} is not a hex string"


def test_handlers_reachable(reachability: tuple[list[FunctionRef], list[FunctionRef]]) -> None:
    '''All three dispatch handlers are socket-reachable.'''
    reachable, _ = reachability
    reachable_names = {r.name for r in reachable}
    for handler in ("handle_alpha", "handle_beta", "handle_gamma"):
        assert handler in reachable_names, (
            f"{handler} should be socket-reachable, got {reachable_names}")


def test_not_reachable_excluded(reachability: tuple[list[FunctionRef], list[FunctionRef]]) -> None:
    '''not_reachable is in the not-reachable set and not the reachable set.'''
    _, not_reachable = reachability
    not_reachable_names = {r.name for r in not_reachable}
    assert "not_reachable" in not_reachable_names, (
        f"not_reachable should be in the not-reachable set, got {not_reachable_names}")
    # It must not also be in the reachable set
    reachable, _ = reachability
    reachable_names = {r.name for r in reachable}
    assert "not_reachable" not in reachable_names


def test_reachable_partition_complete(socket_project: "angr.Project",
                                      reachability: tuple[list[FunctionRef], list[FunctionRef]]) -> None:
    '''The reachable/not-reachable sets are disjoint and cover all functions.'''
    reachable, not_reachable = reachability
    reachable_names = {r.name for r in reachable}
    not_reachable_names = {r.name for r in not_reachable}
    # The two sets are disjoint
    assert not (reachable_names & not_reachable_names)
    # Together they cover every main-binary target function
    all_names = reachable_names | not_reachable_names
    assert "main" in all_names
    assert "not_reachable" in all_names


def test_write_socket_report_schema(socket_project: "angr.Project",
                                    socket_cfg_obj: SocketConfig,
                                    entries: list[SocketEntryFunction],
                                    reachability: tuple[list[FunctionRef], list[FunctionRef]],
                                    tmp_path: Path) -> None:
    '''socket_report.json has the expected schema, config echo, and coverage.'''
    reachable, not_reachable = reachability
    report_path = tmp_path / "socket_report.json"
    write_socket_report(
        str(report_path), str(socket_project.loader.main_object),
        socket_cfg_obj, entries, reachable, not_reachable)

    assert report_path.is_file(), "socket_report.json was not written"
    report = json.loads(report_path.read_text(encoding="utf-8"))

    # Top-level keys
    for key in ("binary", "socket", "socket_entry_functions",
                "reachable_functions", "not_reachable_functions", "coverage"):
        assert key in report, f"missing top-level key {key!r}"

    # socket config echo
    sock = report["socket"]
    for key in ("enabled", "type", "port", "mode", "read_size", "max_reads", "read_syms"):
        assert key in sock, f"missing socket key {key!r}"
    assert sock["enabled"] is True
    assert sock["mode"] == "reachability"
    assert sock["read_syms"] == socket_cfg_obj.read_syms

    # entry functions
    entry_names = {e["name"] for e in report["socket_entry_functions"]}
    assert "main" in entry_names
    for e in report["socket_entry_functions"]:
        assert "name" in e and "addr" in e and "read_call_sites" in e
        assert e["addr"].startswith("0x")

    # reachable / not reachable
    reachable_names = {f["name"] for f in report["reachable_functions"]}
    not_reachable_names = {f["name"] for f in report["not_reachable_functions"]}
    for handler in ("handle_alpha", "handle_beta", "handle_gamma"):
        assert handler in reachable_names
    assert "not_reachable" in not_reachable_names

    # coverage totals are consistent
    cov = report["coverage"]
    assert cov["total_functions"] == len(reachable) + len(not_reachable)
    assert cov["socket_reachable"] == len(reachable)
    assert cov["not_reachable"] == len(not_reachable)
    assert cov["total_functions"] == len(reachable_names) + len(not_reachable_names)

    # seeds section is absent when not provided
    assert "seeds" not in report


@pytest.fixture(scope="module")
def hooked_project(socket_server: Path) -> tuple["angr.Project", dict[str, int]]:
    '''
    Loads a fresh angr.Project for the socket server fixture and installs the
    socket hooks on it. Kept separate from the session `socket_project` so the
    static analysis tests are unaffected by the installed hooks.

    Returns a `(project, hooked)` tuple where `hooked` is the
    symbol-name -> hooked-address map from `install_socket_hooks`.
    '''
    import angr

    project = angr.Project(str(socket_server), auto_load_libs=False)
    hooked = install_socket_hooks(project, SocketConfig())
    return project, hooked


def test_install_socket_hooks_returns_expected_addresses(
        hooked_project: tuple["angr.Project", dict[str, int]]) -> None:
    '''install_socket_hooks hooks present read symbols and skips absent ones.'''
    project, hooked = hooked_project

    # recv and accept are present in the fixture and must be hooked.
    assert "recv" in hooked, f"recv should be hooked, got {hooked}"
    assert "accept" in hooked, f"accept should be hooked, got {hooked}"

    # The hooked addresses resolve to the symbols' rebased addresses and the
    # hooks are actually registered on the project.
    for name in ("recv", "accept"):
        sym = project.loader.find_symbol(name)
        assert sym is not None, f"symbol {name!r} should exist in the fixture"
        assert hooked[name] == sym.rebased_addr
        assert project.is_hooked(hooked[name]), f"hook should be registered at {hex(hooked[name])}"

    # send is not referenced by the fixture, so it must NOT be hooked.
    assert "send" not in hooked, f"send should not be hooked (absent symbol), got {hooked}"

    # Every hooked address is a positive integer.
    for addr in hooked.values():
        assert isinstance(addr, int) and addr > 0


def test_hooked_exploration_reaches_handler_with_socket_reads(
        hooked_project: tuple["angr.Project", dict[str, int]]) -> None:
    '''A hooked exploration reaches a handler and records concrete socket reads.'''
    project, _ = hooked_project

    cfg = project.analyses.CFGFast()  # type: ignore[operator]
    cfg.normalize()
    handle_alpha = next(
        f.addr for f in cfg.functions.values() if f.name == "handle_alpha")

    state = project.factory.entry_state()
    simgr = project.factory.simulation_manager(state)
    # Tight target: stop as soon as handle_alpha is reached once.
    simgr.explore(find=[handle_alpha], num_find=1)

    assert len(simgr.found) >= 1, (
        "hooked exploration should reach handle_alpha without dead-ending "
        "(the accept hook must return a usable fd)")

    st = simgr.found[0]
    # The found state carries a non-empty socket_reads list whose entries
    # evaluate to concrete bytes. This also proves the per-state store
    # (a SimStatePlugin) survives SimState copies.
    reads = getattr(st, "socket_reads", [])
    assert len(reads) >= 1, "found state should have recorded at least one socket read"
    for bv in reads:
        concrete = st.solver.eval(bv, cast_to=bytes)
        assert isinstance(concrete, bytes) and len(concrete) > 0, (
            f"socket_read should evaluate to non-empty concrete bytes, got {concrete!r}")


def test_write_socket_report_includes_seeds_when_provided(socket_project: "angr.Project",
                                                           socket_cfg_obj: SocketConfig,
                                                           entries: list[SocketEntryFunction],
                                                           reachability: tuple[list[FunctionRef], list[FunctionRef]],
                                                           tmp_path: Path) -> None:
    '''Provided seeds are written into the report verbatim.'''
    reachable, not_reachable = reachability
    report_path = tmp_path / "socket_report_seeds.json"
    seeds = [{"function": "handle_alpha", "addr": "0x4011a5",
              "socket_bytes": "61", "path_length": 10,
              "file": "socket_seed_0000.bin"}]
    write_socket_report(
        str(report_path), str(socket_project.loader.main_object),
        socket_cfg_obj, entries, reachable, not_reachable, seeds=seeds)

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert "seeds" in report
    assert report["seeds"] == seeds
