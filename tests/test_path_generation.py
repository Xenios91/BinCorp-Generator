'''
End-to-end tests for the start → end address path generation pipeline
(`CorpusGenerator._run_path_mode` / `generate_corpus` with a `PathConfig`).

These tests require both angr and gcc (they build and symbolically execute the
`branch_prog` fixture), so they rely on the session-scoped `fixture_binary` and
`angr_cfg` fixtures from `conftest.py`, which skip when the toolchain is
unavailable.

The fixture program (`tests/fixtures/branch_prog.c`) branches on `argv[1][0]`:
'a' → `path_one`, 'b' → `path_two`, 'c' → `path_three`, 'd' → `path_four`. The
leaf functions are siblings, so a path from one leaf to another does not exist
in the CFG (a good "not possible" case).

Function addresses are discovered at runtime from the CFG (the binary is
recompiled by the fixture, so hard-coded addresses would be fragile).
'''

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    import angr

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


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
    ArgumentDetails,
    CorpusGenerator,
    PathResult,
)
from path_analysis import (  # noqa: E402
    PathConfig,
    is_address_reachable,
)


@pytest.fixture(scope="module")
def path_generator(fixture_binary: Path,
                   tmp_path_factory: pytest.TempPathFactory) -> CorpusGenerator:
    '''
    A CorpusGenerator for the branch_prog fixture with no mode enabled, built
    once per module. Each test sets `path_config` and `output_dir` before
    calling `generate_corpus()`, which dispatches on `self.path_config`.
    '''
    out = tmp_path_factory.mktemp("path_corpus")
    return CorpusGenerator(
        str(fixture_binary), [ArgumentDetails(4, "arg0")],
        max_offsets=-1, discovery="function",
        stdin_size=16, load_libs=False,
        timeout=120, max_steps=20000,
        output_dir=str(out / "corpus"),
        show_progress=False)


def _func_addr(cfg: "angr.analyses.CFGFast", name: str) -> int:
    '''
    Returns the entry address of the named function in the CFG, failing the
    test if the function is not found.
    '''
    for func in cfg.functions.values():
        if func.name == name:
            return func.addr
    pytest.fail(f"function {name!r} not found in CFG")


def _read_manifest(out_dir: Path) -> dict[str, Any]:
    '''
    Reads and returns the `path_manifest.json` report from `out_dir`.
    '''
    with open(out_dir / "path_manifest.json", encoding="utf-8") as f:
        return json.load(f)


def test_path_reachable_entry_to_path_one(path_generator: CorpusGenerator,
                                          angr_cfg: "angr.analyses.CFGFast",
                                          tmp_path: Path) -> None:
    '''
    Happy path: start at the binary's entry point and end at `path_one`.
    Because the start address equals `project.entry`, the pipeline builds a
    normal entry state (seeded with a symbolic argv[1]), so the
    `argv[1][0] == 'a'` branch is solvable and the path is found. The seed's
    first byte (argv[1][0]) must be `ord('a')`.
    '''
    entry = path_generator.project.entry
    path_one = _func_addr(angr_cfg, "path_one")

    out = tmp_path / "entry_to_path_one"
    path_generator.output_dir = str(out)
    path_generator.path_config = PathConfig(start_addr=entry, end_addr=path_one)

    result = path_generator.generate_corpus()

    assert isinstance(result, PathResult)
    assert result.reached is True
    assert result.reason == "reachable"
    assert result.path_length is not None and result.path_length > 0

    # The concrete seed is written to the output directory.
    seed_path = out / "path_seed_0000.bin"
    assert seed_path.exists()
    seed = seed_path.read_bytes()
    assert len(seed) >= 4
    # argv[1][0] must be 'a' for the branch to path_one to be taken.
    assert seed[0] == ord("a")

    # The manifest reports reached=true with the seed and byte breakdown.
    manifest = _read_manifest(out)
    assert manifest["reached"] is True
    assert manifest["reason"] == "reachable"
    assert manifest["start"] == hex(entry)
    assert manifest["end"] == hex(path_one)
    assert manifest["with_args"] is False
    assert manifest["seed_path"] == "path_seed_0000.bin"
    assert manifest["path_length"] == result.path_length
    assert manifest["argv_bytes"].startswith("61")  # 'a'
    assert manifest["seed_bytes"] == seed.hex()


def test_path_unreachable_siblings(path_generator: CorpusGenerator,
                                   angr_cfg: "angr.analyses.CFGFast",
                                   tmp_path: Path) -> None:
    '''
    `path_one` and `path_two` are sibling leaf functions; there is no
    control-flow path between them. The static pre-check reports "not
    possible" immediately (no symbolic exploration) and no seed is written.
    '''
    path_one = _func_addr(angr_cfg, "path_one")
    path_two = _func_addr(angr_cfg, "path_two")

    out = tmp_path / "one_to_two"
    path_generator.output_dir = str(out)
    path_generator.path_config = PathConfig(start_addr=path_one, end_addr=path_two)

    result = path_generator.generate_corpus()

    assert isinstance(result, PathResult)
    assert result.reached is False
    assert "no control-flow path" in result.reason
    assert result.seed_path is None

    # A not-reached manifest is still written (no seed file).
    manifest = _read_manifest(out)
    assert manifest["reached"] is False
    assert "no control-flow path" in manifest["reason"]
    assert manifest["start"] == hex(path_one)
    assert manifest["end"] == hex(path_two)
    assert "seed_path" not in manifest
    assert not (out / "path_seed_0000.bin").exists()


def test_path_unknown_end_address(path_generator: CorpusGenerator,
                                  angr_cfg: "angr.analyses.CFGFast",
                                  tmp_path: Path) -> None:
    '''
    An end address that is not a known basic block is rejected by the static
    pre-check with a "not a known basic block" reason.
    '''
    entry = path_generator.project.entry
    bogus = 0xDEADBEEF

    out = tmp_path / "unknown_end"
    path_generator.output_dir = str(out)
    path_generator.path_config = PathConfig(start_addr=entry, end_addr=bogus)

    result = path_generator.generate_corpus()

    assert isinstance(result, PathResult)
    assert result.reached is False
    assert "not a known basic block" in result.reason

    manifest = _read_manifest(out)
    assert manifest["reached"] is False
    assert "not a known basic block" in manifest["reason"]
    assert manifest["end"] == hex(bogus)


def test_path_start_equals_end(path_generator: CorpusGenerator,
                               tmp_path: Path) -> None:
    '''
    When start == end, the start state already satisfies the find condition,
    so the path is trivially reached (zero-length path).
    '''
    entry = path_generator.project.entry

    out = tmp_path / "start_eq_end"
    path_generator.output_dir = str(out)
    path_generator.path_config = PathConfig(start_addr=entry, end_addr=entry)

    result = path_generator.generate_corpus()

    assert isinstance(result, PathResult)
    assert result.reached is True
    assert result.reason == "reachable"

    manifest = _read_manifest(out)
    assert manifest["reached"] is True
    assert manifest["start"] == hex(entry)
    assert manifest["end"] == hex(entry)


def test_path_blank_state_start_with_args(path_generator: CorpusGenerator,
                                          angr_cfg: "angr.analyses.CFGFast",
                                          tmp_path: Path) -> None:
    '''
    A start address inside `main` (not the entry point) uses a blank state
    with a usable stack and, with `with_args=True`, fresh symbolic arguments
    placed in the argument registers. The assertions are lenient because a
    blank state has no real argv/stdin, but the pipeline must complete, return
    a PathResult, and write a manifest whose `reached` matches the result.
    '''
    main_addr = _func_addr(angr_cfg, "main")
    path_three = _func_addr(angr_cfg, "path_three")

    # Pick a main-internal block (after the entry) that is statically
    # reachable to path_three, so the pre-check passes and stage 2 runs.
    start_addr = None
    for block in path_generator.cfg.graph.nodes:
        addr = getattr(block, "addr", None)
        if addr is None or addr <= main_addr:
            continue
        # Confirm this block belongs to main by checking it is reachable from
        # main and can reach path_three.
        from_main, _ = is_address_reachable(path_generator.cfg, main_addr, addr)
        to_three, _ = is_address_reachable(path_generator.cfg, addr, path_three)
        if from_main and to_three:
            start_addr = addr
            break
    assert start_addr is not None, (
        "could not find a main-internal block that reaches path_three")

    out = tmp_path / "blank_with_args"
    path_generator.output_dir = str(out)
    path_generator.path_config = PathConfig(
        start_addr=start_addr, end_addr=path_three, with_args=True)

    result = path_generator.generate_corpus()

    assert isinstance(result, PathResult)
    manifest = _read_manifest(out)
    assert manifest["reached"] == result.reached
    assert manifest["with_args"] is True
    assert manifest["start"] == hex(start_addr)
    assert manifest["end"] == hex(path_three)
    if result.reached:
        assert (out / "path_seed_0000.bin").exists()
