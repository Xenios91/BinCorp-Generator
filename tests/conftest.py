'''
Shared pytest fixtures for the BinCorp-Generator test suite.

The fixture binary is built once per session (session scope) with gcc.
Tests that require gcc or angr are skipped when those tools are missing.
'''

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    import angr

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
FIXTURE_SOURCE = FIXTURES_DIR / "branch_prog.c"
FIXTURE_BINARY = FIXTURES_DIR / "branch_prog"
SOCKET_FIXTURE_SOURCE = FIXTURES_DIR / "socket_server.c"
SOCKET_FIXTURE_BINARY = FIXTURES_DIR / "socket_server"
SHARED_LIB_FIXTURE_SOURCE = FIXTURES_DIR / "libtest.c"
SHARED_LIB_FIXTURE_BINARY = FIXTURES_DIR / "libtest.so"
SHARED_LIB_PE_FIXTURE = FIXTURES_DIR / "testlib.dll"
COMPLEX_FIXTURE_SOURCE = FIXTURES_DIR / "complex_paths.c"
COMPLEX_FIXTURE_BINARY = FIXTURES_DIR / "complex_paths"


def _angr_available() -> bool:
    '''
    True when angr can be imported; used to skip angr-dependent tests.
    '''
    try:
        import angr  # noqa: F401
        return True
    except Exception:
        return False


def _gcc_available() -> bool:
    '''
    True when the `gcc` binary is on the PATH.
    '''
    return shutil.which("gcc") is not None


def _require_gcc() -> None:
    '''
    Skips the calling test when gcc is not available.
    '''
    if not _gcc_available():
        pytest.skip("gcc is not available; cannot build the fixture binary")


def _require_angr() -> None:
    '''
    Skips the calling test when angr is not available.
    '''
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
def socket_server() -> Path:
    '''
    Builds tests/fixtures/socket_server.c once per session. Returns the path
    to the compiled single-connection TCP server binary. Skips when gcc is
    missing or the build fails.
    '''
    _require_gcc()

    if not SOCKET_FIXTURE_SOURCE.is_file():
        pytest.skip(f"fixture source not found: {SOCKET_FIXTURE_SOURCE}")

    build_cmd = ["gcc", "-O0", "-o", str(SOCKET_FIXTURE_BINARY), str(SOCKET_FIXTURE_SOURCE)]
    result = subprocess.run(
        build_cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
    if result.returncode != 0:
        pytest.skip(f"failed to build socket server fixture binary:\n{result.stderr}")

    return SOCKET_FIXTURE_BINARY


@pytest.fixture(scope="session")
def angr_project(fixture_binary: Path) -> "angr.Project":
    '''
    Loads the fixture binary into a single shared angr Project (session scope)
    so CFG analysis is only done once. Skips when angr is unavailable.
    '''
    _require_angr()
    import angr

    project = angr.Project(str(fixture_binary), auto_load_libs=False)
    return project


@pytest.fixture(scope="session")
def socket_project(socket_server: Path) -> "angr.Project":
    '''
    Loads the socket server fixture into a single shared angr Project
    (session scope) so CFG analysis is only done once. Skips when angr is
    unavailable.
    '''
    _require_angr()
    import angr

    project = angr.Project(str(socket_server), auto_load_libs=False)
    return project


@pytest.fixture(scope="session")
def angr_cfg(angr_project: "angr.Project") -> "angr.analyses.CFGFast":
    '''
    Shared CFGFast analysis for the fixture project.
    '''
    cfg = angr_project.analyses.CFGFast()  # type: ignore[operator]
    cfg.normalize()
    return cfg


@pytest.fixture(scope="session")
def socket_cfg(socket_project: "angr.Project") -> "angr.analyses.CFGFast":
    '''
    Shared CFGFast analysis for the socket server project.
    '''
    cfg = socket_project.analyses.CFGFast()  # type: ignore[operator]
    cfg.normalize()
    return cfg


@pytest.fixture(scope="session")
def complex_paths_binary() -> Path:
    '''
    Builds tests/fixtures/complex_paths.c once per session with `gcc -O0`
    (optimization must stay off so the 12 leaf functions are not inlined into
    main). Returns the path to the compiled binary. Skips when gcc is missing
    or the build fails.
    '''
    _require_gcc()

    if not COMPLEX_FIXTURE_SOURCE.is_file():
        pytest.skip(f"fixture source not found: {COMPLEX_FIXTURE_SOURCE}")

    build_cmd = ["gcc", "-O0", "-o", str(COMPLEX_FIXTURE_BINARY), str(COMPLEX_FIXTURE_SOURCE)]
    result = subprocess.run(
        build_cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
    if result.returncode != 0:
        pytest.skip(f"failed to build complex_paths fixture binary:\n{result.stderr}")

    return COMPLEX_FIXTURE_BINARY


@pytest.fixture(scope="session")
def complex_paths_project(complex_paths_binary: Path) -> "angr.Project":
    '''
    Loads the complex_paths fixture into a single shared angr Project
    (session scope) so CFG analysis is only done once. Skips when angr is
    unavailable.
    '''
    _require_angr()
    import angr

    project = angr.Project(str(complex_paths_binary), auto_load_libs=False)
    return project


@pytest.fixture(scope="session")
def complex_paths_cfg(complex_paths_project: "angr.Project") -> "angr.analyses.CFGFast":
    '''
    Shared CFGFast analysis for the complex_paths project.
    '''
    cfg = complex_paths_project.analyses.CFGFast()  # type: ignore[operator]
    cfg.normalize()
    return cfg


@pytest.fixture(scope="session")
def libtest_so() -> Path:
    '''
    Builds tests/fixtures/libtest.so once per session. Returns the path to
    the compiled shared library. Skips when gcc is missing or the build fails.
    '''
    _require_gcc()

    if not SHARED_LIB_FIXTURE_SOURCE.is_file():
        pytest.skip(f"fixture source not found: {SHARED_LIB_FIXTURE_SOURCE}")

    build_cmd = ["gcc", "-O0", "-shared", "-fPIC",
                 "-o", str(SHARED_LIB_FIXTURE_BINARY), str(SHARED_LIB_FIXTURE_SOURCE)]
    result = subprocess.run(
        build_cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
    if result.returncode != 0:
        pytest.skip(f"failed to build shared library fixture:\n{result.stderr}")

    return SHARED_LIB_FIXTURE_BINARY


@pytest.fixture(scope="session")
def sharedlib_project(libtest_so: Path) -> "angr.Project":
    '''
    Loads the libtest.so fixture into a single shared angr Project (session
    scope) so CFG analysis is only done once. Skips when angr is unavailable.
    '''
    _require_angr()
    import angr

    project = angr.Project(str(libtest_so), auto_load_libs=False)
    return project


@pytest.fixture(scope="session")
def sharedlib_cfg(sharedlib_project: "angr.Project") -> "angr.analyses.CFGFast":
    '''
    Shared CFGFast analysis for the shared library project, registered as the
    project's shared CFG so the sharedlib analysis reuses it.
    '''
    from socket_analysis import register_shared_cfg

    cfg = sharedlib_project.analyses.CFGFast()  # type: ignore[operator]
    cfg.normalize()
    register_shared_cfg(sharedlib_project, cfg)
    return cfg


@pytest.fixture(scope="session")
def dll_fixture() -> Path:
    '''
    Returns the path to the precompiled PE fixture testlib.dll, or skips the
    calling test when the artifact is not present. testlib.dll is not committed;
    build it by cross-compiling tests/fixtures/libtest.c with MinGW (e.g.
    `x86_64-w64-mingw32-gcc -shared -O0 -o tests/fixtures/testlib.dll
    tests/fixtures/libtest.c`) — the PE tests skip automatically when it is
    missing.
    '''
    if not SHARED_LIB_PE_FIXTURE.is_file():
        pytest.skip("PE fixture testlib.dll not present")
    return SHARED_LIB_PE_FIXTURE
