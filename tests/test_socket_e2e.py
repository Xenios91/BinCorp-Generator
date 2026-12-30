'''
End-to-end tests for socket mode: build the socket_server fixture, run the
tool via subprocess, and verify the outputs.

- reachability mode: `socket: {enabled: true, mode: reachability}` is a
  static-only pass (no symbolic execution), so it must be fast; it verifies
  `socket_report.json` and the console report.
- symbolic mode: `socket: {enabled: true, mode: symbolic}` explores with the
  hooked symbolic socket reads and verifies the socket seeds, the manifest
  `socket_seeds` section, and the report `seeds` section.

Skipped when gcc or angr is unavailable.
'''

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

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


def test_socket_reachability_e2e(socket_server: Path, tmp_path: Path) -> None:
    '''
    Reachability mode: a static-only pass that writes socket_report.json and
    the console report, with no manifest or seed files (no symbolic
    execution).
    '''
    out_dir = tmp_path / "socket_out"
    cfg_path = tmp_path / "cfg.yml"

    cfg_text = f"""
binaryfile: "{socket_server}"
arg_count: 0
args_size: 4
max_offsets: -1
discovery: function
load_libs: false
timeout: 120
max_steps: 20000
output_dir: null
socket:
  enabled: true
  mode: reachability
"""
    cfg_path.write_text(cfg_text, encoding="utf-8")

    cmd = [
        sys.executable, str(REPO_ROOT / "bincorp_generator.py"),
        "--config", str(cfg_path),
        "--output-dir", str(out_dir),
    ]
    # Static reachability is fast; keep a generous but bounded timeout.
    result = subprocess.run(
        cmd, capture_output=True, text=True, timeout=300, cwd=str(REPO_ROOT))

    assert result.returncode == 0, (
        f"tool exited with {result.returncode}\n"
        f"--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}")

    # Output dir exists
    assert out_dir.is_dir(), "output directory was not created"

    # socket_report.json exists and is valid JSON
    report_path = out_dir / "socket_report.json"
    assert report_path.is_file(), "socket_report.json was not written"
    report = json.loads(report_path.read_text(encoding="utf-8"))

    # Schema keys
    for key in ("binary", "socket", "socket_entry_functions",
                "reachable_functions", "not_reachable_functions", "coverage"):
        assert key in report, f"missing top-level key {key!r}"

    # The three handlers are reachable; not_reachable is excluded
    reachable_names = {f["name"] for f in report["reachable_functions"]}
    not_reachable_names = {f["name"] for f in report["not_reachable_functions"]}
    for handler in ("handle_alpha", "handle_beta", "handle_gamma"):
        assert handler in reachable_names, (
            f"{handler} should be reachable, got {reachable_names}")
    assert "not_reachable" in not_reachable_names, (
        f"not_reachable should be excluded, got {not_reachable_names}")
    assert "not_reachable" not in reachable_names

    # Coverage totals are consistent
    cov = report["coverage"]
    assert cov["total_functions"] == len(report["reachable_functions"]) + \
        len(report["not_reachable_functions"])
    assert cov["socket_reachable"] == len(report["reachable_functions"])
    assert cov["not_reachable"] == len(report["not_reachable_functions"])

    # Console report is present
    assert "=== Socket Reachability Report ===" in result.stdout, (
        "socket reachability report missing from stdout:\n" + result.stdout)
    assert "REACHED" in result.stdout
    assert "UNREACHABLE" in result.stdout

    # No symbolic exploration happened: no manifest / seeds in the output dir
    assert not (out_dir / "manifest.json").exists(), (
        "reachability mode must not write a seed manifest")
    assert not any(out_dir.glob("seed_*.bin")), (
        "reachability mode must not write seed files")


def test_socket_symbolic_e2e(socket_server: Path, tmp_path: Path) -> None:
    '''
    Symbolic mode: explore with the hooked symbolic socket reads and produce
    socket-stream seeds. The budget is kept small (read_size 16, max_steps
    20000, timeout 120) so the test stays fast; the fixture is single-
    connection with a single recv, so all three dispatch handlers are
    reliably reached within this budget.
    '''
    out_dir = tmp_path / "socket_sym_out"
    cfg_path = tmp_path / "cfg.yml"

    cfg_text = f"""
binaryfile: "{socket_server}"
arg_count: 0
args_size: 4
max_offsets: -1
discovery: function
load_libs: false
timeout: 120
max_steps: 20000
output_dir: null
socket:
  enabled: true
  mode: symbolic
  read_size: 16
"""
    cfg_path.write_text(cfg_text, encoding="utf-8")

    cmd = [
        sys.executable, str(REPO_ROOT / "bincorp_generator.py"),
        "--config", str(cfg_path),
        "--output-dir", str(out_dir),
    ]
    result = subprocess.run(
        cmd, capture_output=True, text=True, timeout=300, cwd=str(REPO_ROOT))

    assert result.returncode == 0, (
        f"tool exited with {result.returncode}\n"
        f"--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}")

    # Output dir exists
    assert out_dir.is_dir(), "output directory was not created"

    # socket_report.json exists and includes the seeds section
    report_path = out_dir / "socket_report.json"
    assert report_path.is_file(), "socket_report.json was not written"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert "seeds" in report, "socket_report.json is missing the 'seeds' section"
    seeds = report["seeds"]
    assert isinstance(seeds, list) and len(seeds) >= 1, (
        f"expected at least one socket seed, got {seeds!r}")
    for seed in seeds:
        for key in ("function", "addr", "socket_bytes", "path_length", "file"):
            assert key in seed, f"seed missing key {key!r}: {seed!r}"
        assert seed["addr"].startswith("0x")
        assert isinstance(seed["socket_bytes"], str) and seed["socket_bytes"]
        assert (out_dir / seed["file"]).is_file(), (
            f"seed file {seed['file']!r} referenced by the report is missing")

    # socket_seed_*.bin files are written
    seed_files = sorted(out_dir.glob("socket_seed_*.bin"))
    assert len(seed_files) >= 1, "no socket_seed_*.bin files were written"
    for seed_file in seed_files:
        data = seed_file.read_bytes()
        assert len(data) > 0, f"seed file {seed_file.name} is empty"

    # manifest.json has a socket_seeds section consistent with the files
    manifest_path = out_dir / "manifest.json"
    assert manifest_path.is_file(), "manifest.json was not written"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert "socket_seeds" in manifest, "manifest.json is missing 'socket_seeds'"
    assert isinstance(manifest["socket_seeds"], list)
    assert len(manifest["socket_seeds"]) == len(seed_files), (
        "manifest socket_seeds count does not match the written seed files")
    for entry in manifest["socket_seeds"]:
        assert (out_dir / entry["file"]).is_file(), (
            f"manifest references missing seed file {entry['file']!r}")
        assert isinstance(entry["socket_bytes"], str) and len(entry["socket_bytes"]) > 0
    # The existing manifest contract is preserved
    assert "binary" in manifest and "seeds" in manifest

    # The dispatch handlers are reached: each has a seed whose first byte is
    # the dispatch character ('a'/'b'/'c' = 0x61/0x62/0x63).
    seeds_by_function: dict[str, list[Any]] = {}
    for seed in seeds:
        seeds_by_function.setdefault(seed["function"], []).append(seed)
    for handler, first_byte in (("handle_alpha", "61"),
                                ("handle_beta", "62"),
                                ("handle_gamma", "63")):
        assert handler in seeds_by_function, (
            f"{handler} was not reached (no seed); seeds: "
            f"{sorted(seeds_by_function)}")
        matching = [s for s in seeds_by_function[handler]
                    if s["socket_bytes"].startswith(first_byte)]
        assert matching, (
            f"{handler} seed does not start with dispatch byte {first_byte}: "
            f"{seeds_by_function[handler]!r}")

    # Console report is present with the per-function seed lines
    assert "=== Socket Reachability Report ===" in result.stdout, (
        "socket report missing from stdout:\n" + result.stdout)
    assert "REACHED" in result.stdout
    assert "Socket seeds written" in result.stdout
