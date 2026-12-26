'''
End-to-end tests: build the C fixture, run the tool via subprocess, and
verify the output artifacts (seeds + manifest) and the console/coverage
report.

- default mode: function discovery on branch_prog; verifies the seed files,
  the manifest, and the "Targets reached" report.
- path mode: start/end address generation; verifies the path seed, the
  path_manifest.json (reached / reason), and the exit codes (0 reached,
  3 not possible).

Skipped when gcc or angr is unavailable.
'''

import json
import subprocess
import sys
from pathlib import Path

import pytest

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


def test_end_to_end(fixture_binary: Path, tmp_path: Path):
    '''
    Default (non-socket) mode: run the tool on the branch_prog fixture and
    verify the seed files, the manifest, and the "Targets reached" coverage
    report on stdout.
    '''
    out_dir = tmp_path / "corpus_out"
    cfg_path = tmp_path / "cfg.yml"

    cfg_text = f"""
binaryfile: "{fixture_binary}"
arg_count: 1
args_size: 4
max_offsets: 3
discovery: function
stdin_size: 16
load_libs: false
timeout: 120
max_steps: 20000
output_dir: null
"""
    cfg_path.write_text(cfg_text, encoding="utf-8")

    cmd = [
        sys.executable, str(REPO_ROOT / "bincorp_generator.py"),
        "--config", str(cfg_path),
        "--output-dir", str(out_dir),
        "--timeout", "120",
        "--max-steps", "20000",
    ]
    result = subprocess.run(
        cmd, capture_output=True, text=True, timeout=300, cwd=str(REPO_ROOT))

    assert result.returncode == 0, (
        f"tool exited with {result.returncode}\n"
        f"--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}")

    # Output dir exists
    assert out_dir.is_dir(), "output directory was not created"

    # manifest.json exists and is valid JSON
    manifest_path = out_dir / "manifest.json"
    assert manifest_path.is_file(), "manifest.json was not written"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert "seeds" in manifest
    assert isinstance(manifest["seeds"], list)
    assert len(manifest["seeds"]) >= 1, "expected at least one seed in the manifest"

    # At least one seed_*.bin exists and matches the manifest
    seed_files = sorted(out_dir.glob("seed_*.bin"))
    assert len(seed_files) >= 1, "no seed_*.bin files were written"
    for entry in manifest["seeds"]:
        assert (out_dir / entry["file"]).is_file(), f"missing seed file {entry['file']}"
        assert "target" in entry and entry["target"].startswith("0x")
        assert "argv" in entry and "stdin" in entry and "path_length" in entry

    # The coverage report indicates at least one target was reached
    assert "Targets reached" in result.stdout, (
        "coverage report missing from stdout:\n" + result.stdout)
    assert "REACHED" in result.stdout, (
        "no target reported as REACHED:\n" + result.stdout)


def _func_addr(cfg, name: str) -> int:
    '''
    Returns the entry address of the named function in the CFG, failing if the
    function is not found.
    '''
    for func in cfg.functions.values():
        if func.name == name:
            return func.addr
    pytest.fail(f"function {name!r} not found in CFG")


def _run_tool(cfg_path: Path, out_dir: Path, extra: list[str]) -> subprocess.CompletedProcess:
    '''
    Runs the tool via subprocess with the given config, output dir, and extra
    CLI flags, returning the completed process.
    '''
    cmd = [
        sys.executable, str(REPO_ROOT / "bincorp_generator.py"),
        "--config", str(cfg_path),
        "--output-dir", str(out_dir),
        "--timeout", "120",
        "--max-steps", "20000",
        "--no-progress",
    ] + extra
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=300, cwd=str(REPO_ROOT))


def _base_config(fixture_binary: Path) -> str:
    '''
    Returns the base YAML config text for the branch_prog fixture.
    '''
    return f"""
binaryfile: "{fixture_binary}"
arg_count: 1
args_size: 4
max_offsets: 3
discovery: function
stdin_size: 16
load_libs: false
timeout: 120
max_steps: 20000
output_dir: null
"""


def test_end_to_end_path_reachable(fixture_binary: Path, angr_project,
                                   angr_cfg, tmp_path: Path):
    '''
    Path mode, reachable case: start at the entry point, end at `path_one`.
    Expects exit code 0, a `path_seed_0000.bin` seed, and a
    `path_manifest.json` with `reached: true`.
    '''
    entry = angr_project.entry
    path_one = _func_addr(angr_cfg, "path_one")

    out_dir = tmp_path / "path_out"
    cfg_path = tmp_path / "cfg.yml"
    cfg_path.write_text(_base_config(fixture_binary), encoding="utf-8")

    result = _run_tool(cfg_path, out_dir, [
        "--start-addr", hex(entry), "--end-addr", hex(path_one)])

    assert result.returncode == 0, (
        f"tool exited with {result.returncode}\n"
        f"--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}")

    # The concrete seed is written.
    seed_path = out_dir / "path_seed_0000.bin"
    assert seed_path.is_file(), "path_seed_0000.bin was not written"
    seed = seed_path.read_bytes()
    assert len(seed) >= 4
    assert seed[0] == ord("a")  # argv[1][0] must be 'a' to reach path_one

    # The manifest reports reached=true.
    manifest_path = out_dir / "path_manifest.json"
    assert manifest_path.is_file(), "path_manifest.json was not written"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["reached"] is True
    assert manifest["reason"] == "reachable"
    assert manifest["start"] == hex(entry)
    assert manifest["end"] == hex(path_one)
    assert manifest["seed_path"] == "path_seed_0000.bin"


def test_end_to_end_path_unreachable(fixture_binary: Path, angr_cfg,
                                     tmp_path: Path):
    '''
    Path mode, unreachable case: start at `path_one`, end at its sibling
    `path_two`. Expects exit code 3 (EXIT_NO_PATH) and a
    `path_manifest.json` with `reached: false` and a "no control-flow path"
    reason. No seed is written.
    '''
    path_one = _func_addr(angr_cfg, "path_one")
    path_two = _func_addr(angr_cfg, "path_two")

    out_dir = tmp_path / "path_out"
    cfg_path = tmp_path / "cfg.yml"
    cfg_path.write_text(_base_config(fixture_binary), encoding="utf-8")

    result = _run_tool(cfg_path, out_dir, [
        "--start-addr", hex(path_one), "--end-addr", hex(path_two)])

    assert result.returncode == 3, (
        f"tool exited with {result.returncode} (expected 3)\n"
        f"--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}")

    # The manifest reports reached=false with a not-possible reason.
    manifest_path = out_dir / "path_manifest.json"
    assert manifest_path.is_file(), "path_manifest.json was not written"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["reached"] is False
    assert "no control-flow path" in manifest["reason"]
    assert manifest["start"] == hex(path_one)
    assert manifest["end"] == hex(path_two)

    # No seed is written for a not-possible path.
    assert not (out_dir / "path_seed_0000.bin").exists()
