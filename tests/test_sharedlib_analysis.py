'''
Tests for the static shared-library export reachability analysis in
`sharedlib_analysis.py` against the compiled libtest.so fixture (ELF) and the
precompiled testlib.dll fixture (PE, when present). Skipped when gcc or angr
is unavailable.
'''

from __future__ import annotations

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

from sharedlib_analysis import (  # noqa: E402
    ExportFunction,
    FunctionRef,
    find_export_functions,
    find_reachable_from_exports,
)

EXPECTED_EXPORTS = ("add", "classify", "dispatch", "uses_helper", "orphan")


@pytest.fixture(scope="module")
def exports(sharedlib_project: "angr.Project",
            sharedlib_cfg: "angr.analyses.CFGFast") -> list[ExportFunction]:
    '''Exported functions of libtest.so (module-scoped, computed once).'''
    return find_export_functions(sharedlib_project, sharedlib_cfg)


@pytest.fixture(scope="module")
def reachability(sharedlib_project: "angr.Project",
                 sharedlib_cfg: "angr.analyses.CFGFast",
                 exports: list[ExportFunction]) -> tuple[
                     dict[int, list[FunctionRef]], list[FunctionRef], list[FunctionRef]]:
    '''(per_export, reachable, not_reachable) for the fixture (module-scoped).'''
    return find_reachable_from_exports(sharedlib_project, exports, sharedlib_cfg)


def test_exports_are_exactly_the_five_expected(exports: list[ExportFunction]) -> None:
    '''The exports are exactly the five public functions; static internal_helper is not one.'''
    names = [e.name for e in exports]
    assert sorted(names) == sorted(EXPECTED_EXPORTS), (
        f"expected exactly the 5 exports {sorted(EXPECTED_EXPORTS)}, got {names}")
    # The static (non-exported) function must not be reported as an export.
    assert "internal_helper" not in names, (
        f"internal_helper is static and must not be an export, got {names}")


def test_export_addrs_are_hex_and_ordinals_none(exports: list[ExportFunction]) -> None:
    '''Export addresses are hex strings; ELF/SO exports carry no ordinals.'''
    for exp in exports:
        assert isinstance(exp, ExportFunction)
        assert exp.addr.startswith("0x"), f"addr {exp.addr!r} is not a hex string"
        # ELF/SO libraries carry no export ordinals.
        assert exp.ordinal is None, f"{exp.name} should have ordinal None, got {exp.ordinal}"


def test_export_addrs_resolve_to_cfg_functions(sharedlib_project: "angr.Project",
                                               exports: list[ExportFunction]) -> None:
    '''Each export address resolves to a CFG function with the same name.'''
    cfg = sharedlib_project.analyses.CFGFast()  # type: ignore[operator]
    for exp in exports:
        func = cfg.functions.get_by_addr(int(exp.addr, 16))
        assert func is not None, f"export {exp.name} addr {exp.addr} is not a CFG function entry"
        assert func.name == exp.name, (
            f"export {exp.name} at {exp.addr} resolves to CFG function {func.name!r}")


def test_pe_exports(dll_fixture: Path) -> None:
    '''
    `find_export_functions` on the precompiled PE testlib.dll returns its
    export-directory functions (skipped when the artifact is absent).
    '''
    import angr

    project = angr.Project(str(dll_fixture), auto_load_libs=False)
    cfg = project.analyses.CFGFast()  # type: ignore[operator]
    cfg.normalize()
    exports = find_export_functions(project, cfg)

    assert len(exports) >= 1, "testlib.dll should expose at least one export"
    for exp in exports:
        assert exp.name, "PE exports should have a name"
        assert exp.addr.startswith("0x"), f"addr {exp.addr!r} is not a hex string"
        # PE export-directory entries carry an ordinal.
        assert isinstance(exp.ordinal, int), (
            f"{exp.name} should have an int ordinal, got {exp.ordinal!r}")


def _addr_by_name(exports: list[ExportFunction], name: str) -> int:
    '''Returns the entry address (int) of the export named `name`.'''
    return next(int(e.addr, 16) for e in exports if e.name == name)


def test_internal_helper_reachable_via_uses_helper(
        exports: list[ExportFunction],
        reachability: tuple[dict[int, list[FunctionRef]], list[FunctionRef],
                            list[FunctionRef]]) -> None:
    '''internal_helper is reachable, specifically via uses_helper.'''
    per_export, reachable, _ = reachability
    reachable_names = {r.name for r in reachable}
    assert "internal_helper" in reachable_names, (
        f"internal_helper should be reachable (via uses_helper), got {reachable_names}")
    # It must be reachable from uses_helper specifically.
    uses_helper_names = {r.name for r in per_export[_addr_by_name(exports, "uses_helper")]}
    assert "internal_helper" in uses_helper_names, (
        f"internal_helper should be reachable from uses_helper, got {uses_helper_names}")


def test_orphan_reachable_only_from_itself(
        exports: list[ExportFunction],
        reachability: tuple[dict[int, list[FunctionRef]], list[FunctionRef],
                            list[FunctionRef]]) -> None:
    '''orphan's reachable set contains only itself (no callers).'''
    per_export, _, _ = reachability
    orphan_names = {r.name for r in per_export[_addr_by_name(exports, "orphan")]}
    assert orphan_names == {"orphan"}, (
        f"orphan's reachable set should contain only itself, got {orphan_names}")


def test_dispatch_reaches_add_and_classify(
        exports: list[ExportFunction],
        reachability: tuple[dict[int, list[FunctionRef]], list[FunctionRef],
                            list[FunctionRef]]) -> None:
    '''dispatch reaches both add and classify.'''
    per_export, _, _ = reachability
    dispatch_names = {r.name for r in per_export[_addr_by_name(exports, "dispatch")]}
    for callee in ("add", "classify"):
        assert callee in dispatch_names, (
            f"dispatch should reach {callee}, got {dispatch_names}")


def test_partition_complete_and_disjoint(
        sharedlib_project: "angr.Project",
        reachability: tuple[dict[int, list[FunctionRef]], list[FunctionRef],
                            list[FunctionRef]]) -> None:
    '''The reachable / not_reachable sets are disjoint and cover every target function.'''
    _, reachable, not_reachable = reachability
    reachable_names = {r.name for r in reachable}
    not_reachable_names = {r.name for r in not_reachable}
    # The two sets are disjoint
    assert not (reachable_names & not_reachable_names)
    # Together they cover every main-binary target function
    all_names = reachable_names | not_reachable_names
    for name in EXPECTED_EXPORTS:
        assert name in all_names
    assert "internal_helper" in all_names


def test_max_depth_zero_is_self_only(sharedlib_project: "angr.Project",
                                     sharedlib_cfg: "angr.analyses.CFGFast",
                                     exports: list[ExportFunction]) -> None:
    '''With max_depth=0 each export's reachable set is just itself.'''
    per_export, reachable, _ = find_reachable_from_exports(
        sharedlib_project, exports, sharedlib_cfg, max_depth=0)
    for _entry, refs in per_export.items():
        names = {r.name for r in refs}
        # At depth 0 each export's reachable set is just itself.
        assert len(refs) == 1, (
            f"max_depth=0 should yield only the export itself, got {names}")
        entry_name = next(r.name for r in refs)
        assert entry_name in EXPECTED_EXPORTS
    # The union at depth 0 is exactly the exports themselves.
    reachable_names = {r.name for r in reachable}
    assert reachable_names == set(EXPECTED_EXPORTS), (
        f"max_depth=0 union should be the exports themselves, got {reachable_names}")


def test_find_export_functions_degrades_gracefully(angr_project: "angr.Project",
                                                   angr_cfg: "angr.analyses.CFGFast") -> None:
    '''
    `find_export_functions` does not crash on a non-library object (a plain
    executable): it returns a list of `ExportFunction` (the executable's
    globally-exported symbols, e.g. `main`) rather than raising.
    '''
    exports = find_export_functions(angr_project, angr_cfg)
    assert isinstance(exports, list)
    for exp in exports:
        assert isinstance(exp, ExportFunction)
        assert exp.addr.startswith("0x"), f"addr {exp.addr!r} is not a hex string"
    # A plain executable does expose its global symbols, so `main` is present.
    names = [e.name for e in exports]
    assert "main" in names, f"expected main among the executable's exports, got {names}"
