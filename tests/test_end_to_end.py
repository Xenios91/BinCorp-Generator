'''
End-to-end test: build the C fixture, run the tool via subprocess, and verify
the output artifacts (seeds + manifest) and the coverage report.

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
    try:
        import angr  # noqa: F401
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _angr_available(), reason="angr is not available")


def test_end_to_end(fixture_binary: Path, tmp_path: Path):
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
