'''
End-to-end tests for shared-library mode: build the libtest.so fixture, run
the tool via subprocess, and verify the outputs.

- reachability mode: `sharedlib: {enabled: true, mode: reachability}` is a
  static-only pass (no symbolic execution), so it must be fast; it verifies
  `sharedlib_report.json` and the console report, and that no seeds/manifest
  are written.
- symbolic mode: `sharedlib: {enabled: true, mode: symbolic}` explores each
  exported function with fresh symbolic arguments and verifies the argument
  seeds, the manifest `seeds` section, and the report `seeds` section. The
  `classify` export is a three-way branch (x < 0 / x == 0 / x > 0); the test
  asserts that its seeds cover all three branches (three distinct found
  targets, and three distinct sign categories).
- PE reachability: verifies the same pass against a PE shared library when the
  `testlib.dll` fixture is present (skipped otherwise).
- mutual exclusion: enabling both `socket` and `sharedlib` must fail config
  validation with exit code 2.

Skipped when angr is unavailable.
'''

from __future__ import annotations

import json
import struct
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


def _run_tool(cfg_path: Path, out_dir: Path, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    '''Runs the tool via subprocess with the given config and output dir.'''
    cmd = [
        sys.executable, str(REPO_ROOT / "bincorp_generator.py"),
        "--config", str(cfg_path),
        "--output-dir", str(out_dir),
    ]
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, cwd=str(REPO_ROOT))


def test_sharedlib_reachability_e2e(libtest_so: Path, tmp_path: Path) -> None:
    '''
    Reachability mode: a static-only pass that writes sharedlib_report.json
    and the console report, with no manifest or seed files (no symbolic
    execution).
    '''
    out_dir = tmp_path / "sharedlib_out"
    cfg_path = tmp_path / "cfg.yml"

    cfg_text = f"""
binaryfile: "{libtest_so}"
arg_count: 0
args_size: 4
max_offsets: -1
discovery: basic_block
load_libs: false
timeout: 120
max_steps: 20000
output_dir: null
sharedlib:
  enabled: true
  mode: reachability
"""
    cfg_path.write_text(cfg_text, encoding="utf-8")

    result = _run_tool(cfg_path, out_dir)

    assert result.returncode == 0, (
        f"tool exited with {result.returncode}\n"
        f"--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}")

    # Output dir exists
    assert out_dir.is_dir(), "output directory was not created"

    # sharedlib_report.json exists and is valid JSON
    report_path = out_dir / "sharedlib_report.json"
    assert report_path.is_file(), "sharedlib_report.json was not written"
    report = json.loads(report_path.read_text(encoding="utf-8"))

    # Schema keys
    for key in ("binary", "sharedlib", "export_functions",
                "reachable_functions", "not_reachable_functions", "coverage"):
        assert key in report, f"missing top-level key {key!r}"

    # The five exports are reported
    export_names = {f["name"] for f in report["export_functions"]}
    for export in ("add", "classify", "dispatch", "uses_helper", "orphan"):
        assert export in export_names, (
            f"{export} should be an export, got {export_names}")

    # internal_helper is reachable (via uses_helper); orphan is reachable (self)
    reachable_names = {f["name"] for f in report["reachable_functions"]}
    assert "internal_helper" in reachable_names, (
        f"internal_helper should be reachable via uses_helper, got {reachable_names}")
    assert "orphan" in reachable_names, (
        f"orphan should be reachable from itself, got {reachable_names}")

    # Coverage totals are consistent
    cov = report["coverage"]
    assert cov["total_functions"] == len(report["reachable_functions"]) + \
        len(report["not_reachable_functions"])
    assert cov["export_reachable"] == len(report["reachable_functions"])
    assert cov["not_reachable"] == len(report["not_reachable_functions"])

    # Console report is present
    assert "=== Shared Library Report ===" in result.stdout, (
        "sharedlib report missing from stdout:\n" + result.stdout)
    assert "EXPORT" in result.stdout
    assert "UNREACHABLE" in result.stdout

    # No symbolic exploration happened: no manifest / seeds in the output dir
    assert not (out_dir / "manifest.json").exists(), (
        "reachability mode must not write a seed manifest")
    assert not any(out_dir.glob("seed_*.bin")), (
        "reachability mode must not write seed files")


def test_sharedlib_symbolic_e2e(libtest_so: Path, tmp_path: Path) -> None:
    '''
    Symbolic mode: explore each exported function with fresh symbolic
    arguments and produce argument seeds. The budget is kept small
    (arg_size 4, arg_count 1, max_steps 20000, timeout 120) so the test stays
    fast; libtest.so is a tiny -O0 shared library, so every export's endpoint
    blocks are reliably reached within this budget.
    '''
    out_dir = tmp_path / "sharedlib_sym_out"
    cfg_path = tmp_path / "cfg.yml"

    cfg_text = f"""
binaryfile: "{libtest_so}"
arg_count: 0
args_size: 4
max_offsets: -1
discovery: basic_block
load_libs: false
timeout: 120
max_steps: 20000
output_dir: null
sharedlib:
  enabled: true
  mode: symbolic
  arg_size: 4
  arg_count: 1
"""
    cfg_path.write_text(cfg_text, encoding="utf-8")

    result = _run_tool(cfg_path, out_dir)

    assert result.returncode == 0, (
        f"tool exited with {result.returncode}\n"
        f"--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}")

    # Output dir exists
    assert out_dir.is_dir(), "output directory was not created"

    # sharedlib_report.json exists and includes the seeds section
    report_path = out_dir / "sharedlib_report.json"
    assert report_path.is_file(), "sharedlib_report.json was not written"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert "seeds" in report, "sharedlib_report.json is missing the 'seeds' section"
    seeds = report["seeds"]
    assert isinstance(seeds, list) and len(seeds) >= 1, (
        f"expected at least one sharedlib seed, got {seeds!r}")
    for seed in seeds:
        for key in ("export", "export_addr", "target", "argv", "seed",
                    "path_length", "file"):
            assert key in seed, f"seed missing key {key!r}: {seed!r}"
        assert seed["export_addr"].startswith("0x")
        assert seed["target"].startswith("0x")
        assert (out_dir / seed["file"]).is_file(), (
            f"seed file {seed['file']!r} referenced by the report is missing")

    # seed_*.bin files are written and non-empty
    seed_files = sorted(out_dir.glob("seed_*.bin"))
    assert len(seed_files) >= 1, "no seed_*.bin files were written"
    for seed_file in seed_files:
        data = seed_file.read_bytes()
        assert len(data) > 0, f"seed file {seed_file.name} is empty"

    # manifest.json has a seeds section consistent with the files
    manifest_path = out_dir / "manifest.json"
    assert manifest_path.is_file(), "manifest.json was not written"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert "seeds" in manifest, "manifest.json is missing 'seeds'"
    assert isinstance(manifest["seeds"], list)
    assert len(manifest["seeds"]) == len(seed_files), (
        "manifest seeds count does not match the written seed files")
    for entry in manifest["seeds"]:
        assert (out_dir / entry["file"]).is_file(), (
            f"manifest references missing seed file {entry['file']!r}")
        assert isinstance(entry["seed"], str) and len(entry["seed"]) > 0
    # The manifest contract is preserved
    assert "binary" in manifest
    assert "seed_layout" in manifest and manifest["seed_layout"] == "arg0"

    # classify covers all three branches. The three return blocks of classify
    # are distinct find targets, and each seed's arg0 decodes (big-endian,
    # matching eval(bv, cast_to=bytes)) to a value in a distinct sign
    # category: x < 0, x == 0, x > 0.
    classify_seeds = [s for s in seeds if s["export"] == "classify"]
    assert classify_seeds, (
        f"classify produced no seeds; seeds: {sorted(s['export'] for s in seeds)}")
    distinct_targets = {s["target"] for s in classify_seeds}
    assert len(distinct_targets) >= 3, (
        f"classify seeds cover only {len(distinct_targets)} distinct targets "
        f"(need >= 3): {sorted(distinct_targets)}")
    categories = set()
    for s in classify_seeds:
        arg0 = bytes.fromhex(s["argv"][0])
        value = struct.unpack(">i", arg0)[0]
        categories.add(-1 if value < 0 else (0 if value == 0 else 1))
    assert len(categories) == 3, (
        f"classify seeds cover only {len(categories)} sign categories "
        f"(need 3): {sorted(categories)}")

    # Console report is present with the seed lines
    assert "=== Shared Library Report ===" in result.stdout, (
        "sharedlib report missing from stdout:\n" + result.stdout)
    assert "EXPORT" in result.stdout
    assert "Sharedlib seeds written" in result.stdout


def test_sharedlib_pe_reachability_e2e(dll_fixture: Path, tmp_path: Path) -> None:
    '''
    Reachability mode against the precompiled PE fixture testlib.dll
    (skipped when the artifact is absent): the report schema, export list,
    and coverage totals hold.
    '''
    out_dir = tmp_path / "sharedlib_pe_out"
    cfg_path = tmp_path / "cfg.yml"

    cfg_text = f"""
binaryfile: "{dll_fixture}"
arg_count: 0
args_size: 4
max_offsets: -1
discovery: basic_block
load_libs: false
timeout: 120
max_steps: 20000
output_dir: null
sharedlib:
  enabled: true
  mode: reachability
"""
    cfg_path.write_text(cfg_text, encoding="utf-8")

    result = _run_tool(cfg_path, out_dir)

    assert result.returncode == 0, (
        f"tool exited with {result.returncode}\n"
        f"--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}")

    report_path = out_dir / "sharedlib_report.json"
    assert report_path.is_file(), "sharedlib_report.json was not written"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    for key in ("binary", "sharedlib", "export_functions",
                "reachable_functions", "not_reachable_functions", "coverage"):
        assert key in report, f"missing top-level key {key!r}"
    # A PE shared library has at least one export
    assert len(report["export_functions"]) >= 1, (
        f"expected at least one PE export, got {report['export_functions']!r}")
    cov = report["coverage"]
    assert cov["total_functions"] == len(report["reachable_functions"]) + \
        len(report["not_reachable_functions"])
    assert "=== Shared Library Report ===" in result.stdout


def test_sharedlib_socket_mutual_exclusion_e2e(libtest_so: Path, tmp_path: Path) -> None:
    '''
    Enabling both `socket` and `sharedlib` in a single config is a validation
    error and must exit with the config error code (2).
    '''
    out_dir = tmp_path / "sharedlib_mutex_out"
    cfg_path = tmp_path / "cfg.yml"

    cfg_text = f"""
binaryfile: "{libtest_so}"
arg_count: 0
args_size: 4
max_offsets: -1
discovery: basic_block
load_libs: false
timeout: 120
max_steps: 20000
output_dir: null
socket:
  enabled: true
  mode: reachability
sharedlib:
  enabled: true
  mode: reachability
"""
    cfg_path.write_text(cfg_text, encoding="utf-8")

    result = _run_tool(cfg_path, out_dir, timeout=120)

    assert result.returncode == 2, (
        f"expected exit code 2 (config error) for mutually exclusive modes, "
        f"got {result.returncode}\n"
        f"--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}")
