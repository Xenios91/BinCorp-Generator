'''
Shared pytest fixtures for the BinCorp-Generator test suite.

The fixture binary is built once per session (session scope) with gcc.
Tests that require gcc or angr are skipped when those tools are missing.
'''

import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
FIXTURE_SOURCE = FIXTURES_DIR / "branch_prog.c"
FIXTURE_BINARY = FIXTURES_DIR / "branch_prog"


def _angr_available() -> bool:
    try:
        import angr  # noqa: F401
        return True
    except Exception:
        return False


def _gcc_available() -> bool:
    return shutil.which("gcc") is not None


def _require_gcc():
    if not _gcc_available():
        pytest.skip("gcc is not available; cannot build the fixture binary")


def _require_angr():
    if not _angr_available():
        pytest.skip("angr is not available; skipping angr-dependent test")


@pytest.fixture(scope="session")
def fixture_binary() -> Path:
    '''
    Builds tests/fixtures/branch_prog once per session. Returns the path to
    the compiled binary. Skips when gcc is missing or the build fails.
    '''
    _require_gcc()

    if not FIXTURE_SOURCE.is_file():
        pytest.skip(f"fixture source not found: {FIXTURE_SOURCE}")

    build_cmd = ["gcc", "-O0", "-o", str(FIXTURE_BINARY), str(FIXTURE_SOURCE)]
    result = subprocess.run(
        build_cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
    if result.returncode != 0:
        pytest.skip(f"failed to build fixture binary:\n{result.stderr}")

    return FIXTURE_BINARY


@pytest.fixture(scope="session")
def angr_project(fixture_binary) -> "object":
    '''
    Loads the fixture binary into a single shared angr Project (session scope)
    so CFG analysis is only done once. Skips when angr is unavailable.
    '''
    _require_angr()
    import angr

    project = angr.Project(str(fixture_binary), auto_load_libs=False)
    return project


@pytest.fixture(scope="session")
def angr_cfg(angr_project):
    '''
    Shared CFGFast analysis for the fixture project.
    '''
    cfg = angr_project.analyses.CFGFast()
    cfg.normalize()
    return cfg
