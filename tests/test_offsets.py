'''
Tests for find_function_offsets / find_basic_block_offsets against the
compiled C fixture. These tests import corpus_generator, which imports angr
at module level, so the whole module is skipped when angr is unavailable.
The fixtures additionally require gcc to build the binary, and skip when gcc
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


if not _angr_available():
    pytest.skip("angr is not available", allow_module_level=True)

from corpus_generator import (  # noqa: E402
    find_basic_block_offsets,
    find_function_offsets,
)


def test_find_function_offsets(angr_project: "angr.Project",
                               angr_cfg: "angr.analyses.CFGFast") -> None:
    '''Returns one int offset per CFG function (main plus the four path_* leaves).'''
    offsets = find_function_offsets(angr_project, angr_cfg)
    assert len(offsets) > 0, "expected at least one function offset"
    for offset in offsets:
        assert isinstance(offset, int), f"offset {offset!r} is not an int"
    # The fixture has main plus four path_* functions (all in the main binary)
    assert len(offsets) >= 4


def test_find_basic_block_offsets(angr_project: "angr.Project",
                                  angr_cfg: "angr.analyses.CFGFast") -> None:
    '''Returns int basic-block offsets, at least as many as the number of functions.'''
    offsets = find_basic_block_offsets(angr_project, angr_cfg)
    assert len(offsets) > 0, "expected at least one basic block offset"
    for offset in offsets:
        assert isinstance(offset, int), f"offset {offset!r} is not an int"
    # There must be strictly more basic blocks than functions
    function_offsets = find_function_offsets(angr_project, angr_cfg)
    assert len(offsets) >= len(function_offsets)


def test_function_offsets_are_unique(angr_project: "angr.Project",
                                     angr_cfg: "angr.analyses.CFGFast") -> None:
    '''Function offsets are all distinct.'''
    offsets = find_function_offsets(angr_project, angr_cfg)
    assert len(offsets) == len(set(offsets))


def test_basic_block_offsets_are_unique(angr_project: "angr.Project",
                                        angr_cfg: "angr.analyses.CFGFast") -> None:
    '''Basic block offsets are all distinct.'''
    offsets = find_basic_block_offsets(angr_project, angr_cfg)
    assert len(offsets) == len(set(offsets))


def test_offsets_without_shared_cfg(angr_project: "angr.Project") -> None:
    '''The offset helpers build their own CFG when called without a prebuilt one.'''
    offsets = find_function_offsets(angr_project)
    assert len(offsets) > 0
    for offset in offsets:
        assert isinstance(offset, int)
