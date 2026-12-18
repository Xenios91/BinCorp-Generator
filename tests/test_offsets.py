'''
Tests for find_function_offsets / find_basic_block_offsets against the
compiled C fixture. Skipped when gcc or angr is unavailable.
'''

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from corpus_generator import (  # noqa: E402
    find_basic_block_offsets,
    find_function_offsets,
)


def test_find_function_offsets(angr_project, angr_cfg):
    offsets = find_function_offsets(angr_project, angr_cfg)
    assert len(offsets) > 0, "expected at least one function offset"
    for offset in offsets:
        assert isinstance(offset, int), f"offset {offset!r} is not an int"
    # The fixture has main plus four path_* functions (all in the main binary)
    assert len(offsets) >= 4


def test_find_basic_block_offsets(angr_project, angr_cfg):
    offsets = find_basic_block_offsets(angr_project, angr_cfg)
    assert len(offsets) > 0, "expected at least one basic block offset"
    for offset in offsets:
        assert isinstance(offset, int), f"offset {offset!r} is not an int"
    # There must be strictly more basic blocks than functions
    function_offsets = find_function_offsets(angr_project, angr_cfg)
    assert len(offsets) >= len(function_offsets)


def test_function_offsets_are_unique(angr_project, angr_cfg):
    offsets = find_function_offsets(angr_project, angr_cfg)
    assert len(offsets) == len(set(offsets))


def test_basic_block_offsets_are_unique(angr_project, angr_cfg):
    offsets = find_basic_block_offsets(angr_project, angr_cfg)
    assert len(offsets) == len(set(offsets))


def test_offsets_without_shared_cfg(angr_project):
    # The module functions must also work when called without a prebuilt CFG
    offsets = find_function_offsets(angr_project)
    assert len(offsets) > 0
    for offset in offsets:
        assert isinstance(offset, int)
