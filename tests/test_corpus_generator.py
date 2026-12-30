'''
In-process unit tests for corpus_generator.CorpusGenerator and its helpers.

The existing end-to-end tests drive the tool via subprocess, which is
invisible to pytest-cov. These tests construct CorpusGenerator in-process
against the compiled fixtures so coverage sees the same (already proven)
code paths, plus targeted unit tests of the individual helper methods.

Skipped when gcc or angr is unavailable.
'''

from __future__ import annotations

import json
import logging
import sys
import time
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, Literal, cast

import pytest

if TYPE_CHECKING:
    import angr
    import claripy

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

from angr.exploration_techniques import ExplorationTechnique  # noqa: E402

from corpus_generator import (  # noqa: E402
    ArgumentDetails,
    CorpusGenerator,
    StepLimiter,
    Timer,
    default_cores,
)
from sharedlib_analysis import (  # noqa: E402
    ExportFunction,
    SharedLibConfig,
)
from socket_analysis import (  # noqa: E402
    FunctionRef,
    SocketConfig,
    SocketEntryFunction,
)


@pytest.fixture(scope="module")
def branch_generator(fixture_binary: Path,
                     tmp_path_factory: pytest.TempPathFactory) -> CorpusGenerator:
    '''
    A CorpusGenerator for the branch_prog fixture in non-socket mode
    (function discovery), built once per module.
    '''
    out = tmp_path_factory.mktemp("branch_corpus")
    return CorpusGenerator(
        str(fixture_binary), [ArgumentDetails(4, "arg0")],
        max_offsets=-1, discovery="function",
        stdin_size=16, load_libs=False,
        timeout=120, max_steps=20000,
        output_dir=str(out / "corpus"))


@pytest.fixture(scope="module")
def socket_generator(socket_server: Path,
                     tmp_path_factory: pytest.TempPathFactory) -> CorpusGenerator:
    '''
    A CorpusGenerator for the socket_server fixture with socket mode enabled
    in reachability mode (the default), built once per module.
    '''
    out = tmp_path_factory.mktemp("socket_corpus")
    return CorpusGenerator(
        str(socket_server), [],
        max_offsets=-1, discovery="function",
        load_libs=False, timeout=120, max_steps=20000,
        output_dir=str(out / "corpus"),
        socket_config=SocketConfig())


@pytest.fixture(scope="module")
def sharedlib_generator(libtest_so: Path,
                        tmp_path_factory: pytest.TempPathFactory) -> CorpusGenerator:
    '''
    A CorpusGenerator for the libtest.so fixture with sharedlib mode enabled
    in reachability mode, built once per module.
    '''
    out = tmp_path_factory.mktemp("sharedlib_corpus")
    return CorpusGenerator(
        str(libtest_so), [],
        max_offsets=-1, discovery="basic_block",
        load_libs=False, timeout=120, max_steps=20000,
        output_dir=str(out / "corpus"),
        sharedlib_config=SharedLibConfig(mode="reachability"))


def _bare(**attrs: object) -> CorpusGenerator:
    '''
    Creates a CorpusGenerator instance without running __init__ (so no angr
    Project is loaded) and sets the given attributes. Used to unit-test the
    pure helper methods in isolation.
    '''
    gen = object.__new__(CorpusGenerator)
    attrs.setdefault("show_progress", True)
    # cores=1 keeps the seed-extraction helpers serial so the tests exercise
    # the plain-comprehension path (the real default is set in __init__).
    attrs.setdefault("cores", 1)
    for key, value in attrs.items():
        setattr(gen, key, value)
    return gen


# ---------------------------------------------------------------------------
# Fake state objects for the seed-extraction helpers
# ---------------------------------------------------------------------------

class _FakeStdinFile:
    '''
    Stand-in for the state's POSIX stdin file: a `pos` and the bytes
    `read` returns.
    '''

    def __init__(self, pos: int, data: bytes) -> None:
        self.pos = pos
        self._data = data

    def read(self, offset: int, size: int) -> tuple[bytes, None, None]:
        return self._data, None, None


class _FakeSolver:
    '''
    Stand-in for the claripy solver whose `eval` returns values as-is.
    '''

    def eval(self, value: object, cast_to: type | None = None) -> object:
        return value


class _FakeStateWithStdin:
    '''
    Minimal state exposing `posix.stdin` (a `_FakeStdinFile`) and a
    `_FakeSolver`, for testing `_consumed_stdin` in isolation.
    '''

    def __init__(self, pos: int, data: bytes) -> None:
        self.posix = SimpleNamespace(stdin=_FakeStdinFile(pos, data))
        self.solver = _FakeSolver()


class _FakeFoundState:
    '''
    Minimal "found" state for `_extract_seeds` tests: an address, the
    argv/stdin bytes, and a fake `history.block_count`.
    '''

    def __init__(self, addr: int, argv_bytes: list[bytes], stdin_bytes: bytes,
                 block_count: int = 10) -> None:
        self.addr = addr
        self._argv = argv_bytes
        self._stdin = stdin_bytes
        self.history = SimpleNamespace(block_count=block_count)
        self.posix = SimpleNamespace(stdin=_FakeStdinFile(len(stdin_bytes), stdin_bytes))
        self.solver = _FakeSolver()


class _FakeSocketState:
    '''
    Minimal state for `_extract_socket_seeds` tests: an address, a
    `socket_reads` list holding the socket bytes, and a fake
    `history.block_count`.
    '''

    def __init__(self, addr: int, socket_bytes: bytes, block_count: int = 10) -> None:
        self.addr = addr
        self._socket_bytes = socket_bytes
        self.socket_reads = [socket_bytes]
        self.history = SimpleNamespace(block_count=block_count)
        self.solver = _FakeSolver()


class _FakeSharedlibState:
    '''
    Minimal "found" state for `_extract_sharedlib_seeds` tests: an address and
    a fake `history.block_count`. The per-argument bytes are produced by the
    `_FakeSolver` (which returns the evaluated bit-vector as-is), so the
    `arg_bvs` passed to the method are plain bytes objects.
    '''

    def __init__(self, addr: int, block_count: int = 10) -> None:
        self.addr = addr
        self.history = SimpleNamespace(block_count=block_count)
        self.solver = _FakeSolver()


def _fake_simgr(states: Sequence[object]) -> "angr.sim_manager.SimulationManager":
    '''
    Builds a minimal simulation-manager stand-in whose `found` stash holds
    the given states.
    '''
    return cast("angr.sim_manager.SimulationManager",
                SimpleNamespace(stashes={"found": list(states)}))


class _RecordingExecutor:
    '''
    Stand-in for `concurrent.futures.ThreadPoolExecutor` that records the
    `max_workers` it was constructed with and applies `func` to each item
    serially in order. Lets tests assert the worker count without spawning
    real threads.
    '''

    last_max_workers: int | None = None

    def __init__(self, max_workers: int | None = None) -> None:
        self.max_workers = max_workers
        _RecordingExecutor.last_max_workers = max_workers

    def __enter__(self) -> "_RecordingExecutor":
        return self

    def __exit__(self, *exc: object) -> Literal[False]:
        return False

    def map(self, func: Callable[[object], object],
            items: list[object]) -> list[object]:
        return [func(item) for item in items]


@pytest.fixture(autouse=True)
def _reset_recording_executor() -> Iterator[None]:
    '''
    Resets the shared `last_max_workers` sentinel before each test so the
    "serial path never spawns a pool" assertions are not polluted by a value
    recorded by a previous test.
    '''
    _RecordingExecutor.last_max_workers = None
    yield


# ---------------------------------------------------------------------------
# Timer / StepLimiter exploration techniques
# ---------------------------------------------------------------------------

def test_timer_is_exploration_technique() -> None:
    '''Timer and StepLimiter are angr ExplorationTechniques.'''
    assert isinstance(Timer(1.0), ExplorationTechnique)
    assert isinstance(StepLimiter(1), ExplorationTechnique)


def test_timer_complete_false_before_setup() -> None:
    '''complete() is False before setup() has been called.'''
    timer = Timer(1.0)
    assert timer.complete(cast("angr.sim_manager.SimulationManager", None)) is False


def test_timer_not_complete_within_timeout() -> None:
    '''complete() stays False while the timeout has not elapsed.'''
    timer = Timer(60.0)
    timer.setup(cast("angr.sim_manager.SimulationManager", None))
    assert timer.complete(cast("angr.sim_manager.SimulationManager", None)) is False


def test_timer_complete_after_timeout() -> None:
    '''complete() becomes True once the timeout has elapsed.'''
    timer = Timer(0.01)
    timer.setup(cast("angr.sim_manager.SimulationManager", None))
    time.sleep(0.02)
    assert timer.complete(cast("angr.sim_manager.SimulationManager", None)) is True


def test_step_limiter_counts_steps() -> None:
    '''StepLimiter completes after the configured number of steps and forwards step kwargs.'''
    class _FakeSimgr:
        def __init__(self) -> None:
            self.stepped: list[tuple[object, dict[str, object]]] = []

        def step_state(self, state: object, **kwargs: object) -> bool:
            self.stepped.append((state, kwargs))
            return True

    simgr = _FakeSimgr()
    limiter = StepLimiter(2)
    assert limiter.complete(cast("angr.sim_manager.SimulationManager", simgr)) is False
    limiter.step_state(cast("angr.sim_manager.SimulationManager", simgr),
                       cast("angr.SimState", "state1"))
    assert limiter.complete(cast("angr.sim_manager.SimulationManager", simgr)) is False
    limiter.step_state(cast("angr.sim_manager.SimulationManager", simgr),
                       cast("angr.SimState", "state2"), extra=1)
    assert limiter.complete(cast("angr.sim_manager.SimulationManager", simgr)) is True
    assert simgr.stepped == [("state1", {}), ("state2", {"extra": 1})]


# ---------------------------------------------------------------------------
# ArgumentDetails
# ---------------------------------------------------------------------------

def test_argument_details_defaults() -> None:
    '''ArgumentDetails defaults: name "arg" and the given size.'''
    arg = ArgumentDetails(4)
    assert arg.arg_name == "arg"
    assert arg.argument_size == 4


def test_argument_details_get_arg() -> None:
    '''get_arg() returns a fresh symbolic bit-vector sized to the argument.'''
    arg = ArgumentDetails(4, "arg0")
    bv = arg.get_arg()
    assert bv.size() == 32
    # claripy appends a uniqueness suffix to the variable name
    assert bv.args[0].startswith("arg0")


# ---------------------------------------------------------------------------
# CorpusGenerator.__init__
# ---------------------------------------------------------------------------

def test_init_function_discovery(branch_generator: CorpusGenerator) -> None:
    '''Function discovery initializes all generator state and discovers targets.'''
    gen = branch_generator
    assert gen.filename
    assert len(gen.argument_details) == 1
    assert gen.max_offsets == -1
    assert gen.stdin_size == 16
    assert gen.timeout == 120
    assert gen.max_steps == 20000
    assert gen.output_dir
    assert gen.arch is None
    assert gen.num_finds is None
    assert gen.socket_config is None
    assert gen.socket_hooked_addrs == {}
    assert gen.arg_corpus == set()
    assert gen.stdin_corpus == set()
    assert gen.arg_list == []
    assert gen._targets == []
    # main plus the four path_* functions
    assert len(gen.offsets) >= 5
    assert all(isinstance(o, int) for o in gen.offsets)
    assert gen.project is not None
    assert gen.cfg is not None


def test_init_basic_block_discovery(fixture_binary: Path) -> None:
    '''Basic-block discovery finds the basic-block offsets.'''
    gen = CorpusGenerator(str(fixture_binary), [], max_offsets=-1,
                          discovery="basic_block", load_libs=False)
    assert len(gen.offsets) >= 6
    assert all(isinstance(o, int) for o in gen.offsets)


def test_init_offset_list_discovery(fixture_binary: Path) -> None:
    '''An explicit offset list is used verbatim as the targets.'''
    gen = CorpusGenerator(str(fixture_binary), [], max_offsets=-1,
                          discovery=[0x401000, 0x401010], load_libs=False)
    assert gen.offsets == [0x401000, 0x401010]


def test_init_invalid_discovery_raises(fixture_binary: Path) -> None:
    '''An invalid discovery type raises on construction.'''
    with pytest.raises(Exception, match="Invalid discovery type"):
        CorpusGenerator(str(fixture_binary), [], max_offsets=-1,
                        discovery=42,  # type: ignore[arg-type]
                        load_libs=False)


def test_init_with_arch(fixture_binary: Path) -> None:
    '''A given arch is honored by the angr project.'''
    gen = CorpusGenerator(str(fixture_binary), [], max_offsets=-1,
                          discovery="function", load_libs=False, arch="x86_64")
    assert gen.arch == "x86_64"
    # angr names the 64-bit x86 architecture "AMD64"
    assert gen.project.arch.name == "AMD64"


def test_init_socket_config_installs_hooks(socket_generator: CorpusGenerator) -> None:
    '''A socket config installs the socket hooks at init time.'''
    gen = socket_generator
    assert gen.socket_config is not None
    assert gen.socket_config.enabled is True
    assert "recv" in gen.socket_hooked_addrs
    assert "accept" in gen.socket_hooked_addrs
    for addr in gen.socket_hooked_addrs.values():
        assert isinstance(addr, int) and addr > 0


# ---------------------------------------------------------------------------
# _select_targets
# ---------------------------------------------------------------------------

def test_select_targets_caps_at_max_offsets() -> None:
    '''_select_targets caps the target list at max_offsets.'''
    gen = _bare(offsets=[1, 2, 3, 4, 5], max_offsets=3)
    assert gen._select_targets() == [1, 2, 3]


@pytest.mark.parametrize("max_offsets", [-1, 0, None])
def test_select_targets_unlimited(max_offsets: int | None) -> None:
    '''Unlimited max_offsets (-1/0/None) keeps all offsets.'''
    gen = _bare(offsets=[1, 2, 3], max_offsets=max_offsets)
    assert gen._select_targets() == [1, 2, 3]


def test_select_targets_cap_larger_than_offsets() -> None:
    '''A cap larger than the offset list keeps all offsets.'''
    gen = _bare(offsets=[1, 2], max_offsets=10)
    assert gen._select_targets() == [1, 2]


def test_select_targets_excludes_entry_address(branch_generator: CorpusGenerator) -> None:
    '''
    The binary's entry address is excluded from the standard pipeline's find
    targets. The entry state starts at the entry address, so angr would stash
    it as "found" with block_count 0 before any instruction executes,
    terminating the run and yielding a single garbage seed. Because the entry
    is a CFG function / basic block in the main binary, it is present in the
    discovered offsets but must be dropped by `_select_targets`.
    '''
    gen = branch_generator
    entry = gen.project.entry
    # Precondition: the entry address is discovered as a target (it is a CFG
    # function and a basic block in the main binary).
    assert entry in gen.offsets, (
        f"entry address 0x{entry:x} not in discovered offsets; the "
        "precondition for the entry-exclusion fix does not hold")
    targets = gen._select_targets()
    assert entry not in targets, (
        f"entry address 0x{entry:x} must not be a find target")
    assert all(isinstance(t, int) for t in targets)
    assert all(t in gen.offsets for t in targets)


def test_select_targets_keeps_only_leaf_functions(branch_generator: CorpusGenerator) -> None:
    '''
    In function-discovery mode the find targets must be exactly the leaf
    functions of the main body: the four branch functions. `main` (which calls
    them) and the C-runtime startup functions (which run before `main`) are
    not safe find targets and must be pruned.
    '''
    gen = branch_generator
    targets = set(gen._select_targets())
    for name in ("path_one", "path_two", "path_three", "path_four"):
        addr = next(f.addr for f in gen.cfg.functions.values() if f.name == name)
        assert addr in targets, f"{name} missing from {targets}"
    for name in ("main", "__libc_csu_init"):
        addr = next((f.addr for f in gen.cfg.functions.values() if f.name == name), None)
        if addr is not None:
            assert addr not in targets, f"{name} must be pruned from find targets"


# ---------------------------------------------------------------------------
# _consumed_stdin
# ---------------------------------------------------------------------------

def test_consumed_stdin_returns_read_bytes() -> None:
    '''_consumed_stdin returns the bytes consumed by the state.'''
    gen = _bare()
    assert gen._consumed_stdin(
        cast("angr.SimState", _FakeStateWithStdin(5, b"hello"))) == b"hello"


def test_consumed_stdin_empty_when_pos_zero() -> None:
    '''No bytes consumed (pos == 0) yields an empty result.'''
    gen = _bare()
    assert gen._consumed_stdin(
        cast("angr.SimState", _FakeStateWithStdin(0, b"hello"))) == b""


def test_consumed_stdin_empty_on_error() -> None:
    '''A state whose stdin read fails yields an empty result.'''
    gen = _bare()

    class _BrokenState:
        solver = _FakeSolver()

    assert gen._consumed_stdin(cast("angr.SimState", _BrokenState())) == b""


# ---------------------------------------------------------------------------
# _resolve_output_dir
# ---------------------------------------------------------------------------

def test_resolve_output_dir_uses_configured_dir() -> None:
    '''A configured output_dir is used as-is.'''
    gen = _bare(output_dir="/custom/out")
    assert gen._resolve_output_dir() == "/custom/out"


def test_resolve_output_dir_defaults_next_to_binary(tmp_path: Path) -> None:
    '''The default output dir is <binary>_corpus next to the binary.'''
    binary = tmp_path / "prog"
    gen = _bare(filename=str(binary), output_dir=None)
    assert gen._resolve_output_dir() == str(tmp_path / "prog_corpus")


# ---------------------------------------------------------------------------
# _write_seeds
# ---------------------------------------------------------------------------

def test_write_seeds(tmp_path: Path) -> None:
    '''_write_seeds writes the seed files and the manifest.'''
    out = tmp_path / "out"
    gen = _bare(filename="/tmp/prog", output_dir=str(out))
    seeds = [
        {"target": 0x401000, "argv": [b"aa"], "stdin": b"xx", "seed": b"aaxx", "path_length": 5},
        {"target": 0x401050, "argv": [b"bb"], "stdin": b"", "seed": b"bb", "path_length": 7},
    ]
    out_dir, manifest_path = gen._write_seeds(seeds)
    assert out_dir == str(out)
    assert manifest_path == str(out / "manifest.json")
    assert (out / "seed_0000.bin").read_bytes() == b"aaxx"
    assert (out / "seed_0001.bin").read_bytes() == b"bb"

    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["binary"] == "/tmp/prog"
    assert len(manifest["seeds"]) == 2
    assert manifest["seeds"][0]["file"] == "seed_0000.bin"
    assert manifest["seeds"][0]["target"] == "0x401000"
    assert manifest["seeds"][0]["argv"] == ["6161"]
    assert manifest["seeds"][0]["stdin"] == "7878"
    assert manifest["seeds"][0]["path_length"] == 5
    assert manifest["seeds"][1]["stdin"] == ""


def test_write_seeds_empty(tmp_path: Path) -> None:
    '''An empty seed list writes a manifest with no seed files.'''
    out = tmp_path / "out"
    gen = _bare(filename="/tmp/prog", output_dir=str(out))
    out_dir, manifest_path = gen._write_seeds([])
    assert (out / "manifest.json").is_file()
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["seeds"] == []
    assert not any(out.glob("seed_*.bin"))


# ---------------------------------------------------------------------------
# _report_coverage
# ---------------------------------------------------------------------------

def test_report_coverage(caplog: pytest.LogCaptureFixture) -> None:
    '''The coverage report logs the expected summary lines.'''
    gen = _bare(offsets=[1, 2, 3, 4], _targets=[0x100, 0x200])
    with caplog.at_level(logging.INFO, logger="corpus_generator"):
        gen._report_coverage({0x100}, [{}], "/out", "/out/manifest.json")
    text = caplog.text
    assert "=== Coverage Report ===" in text
    assert "Targets discovered : 4" in text
    assert "Targets explored    : 2" in text
    assert "Targets reached     : 1" in text
    assert "Targets missed      : 1" in text
    assert "Seeds written       : 1" in text
    assert "REACHED" in text
    assert "missed" in text
    assert "Seeds directory     : /out" in text
    assert "Manifest            : /out/manifest.json" in text


# ---------------------------------------------------------------------------
# _release_simgr
# ---------------------------------------------------------------------------

def test_release_simgr_clears_stashes() -> None:
    '''_release_simgr empties the simgr stashes.'''
    class _FakeSimgr:
        def __init__(self) -> None:
            self.stashes = {"active": [1, 2], "found": [3]}

    simgr = _FakeSimgr()
    _bare()._release_simgr(cast("angr.sim_manager.SimulationManager", simgr))
    assert simgr.stashes["active"] == []
    assert simgr.stashes["found"] == []


def test_release_simgr_ignores_errors() -> None:
    '''_release_simgr swallows errors from a broken simgr.'''
    class _BrokenSimgr:
        @property
        def stashes(self) -> dict[str, list[object]]:
            raise RuntimeError("boom")

    _bare()._release_simgr(
        cast("angr.sim_manager.SimulationManager", _BrokenSimgr()))  # must not raise


# ---------------------------------------------------------------------------
# _extract_seeds
# ---------------------------------------------------------------------------

def test_extract_seeds_basic() -> None:
    '''_extract_seeds builds seed dicts from found states.'''
    gen = _bare(arg_list=["prog", b"aa", b"bb"], num_finds=None)
    states = [
        _FakeFoundState(0x100, [b"aa", b"bb"], b"in1"),
        _FakeFoundState(0x200, [b"aa", b"bb"], b""),
    ]
    seeds = gen._extract_seeds(_fake_simgr(states))
    assert len(seeds) == 2
    assert seeds[0]["target"] == 0x100
    assert seeds[0]["argv"] == [b"aa", b"bb"]
    assert seeds[0]["stdin"] == b"in1"
    assert seeds[0]["seed"] == b"aabb" + b"in1"
    assert seeds[0]["path_length"] == 10
    # argv bytes come from the shared self.arg_list, so the second seed
    # differs only by its (empty) stdin
    assert seeds[1]["target"] == 0x200
    assert seeds[1]["stdin"] == b""
    assert seeds[1]["seed"] == b"aabb"


def test_extract_seeds_respects_num_finds() -> None:
    '''num_finds caps the number of extracted seeds.'''
    gen = _bare(arg_list=["prog", b"aa"], num_finds=1)
    states = [_FakeFoundState(0x100, [b"aa"], b""),
              _FakeFoundState(0x200, [b"aa"], b"")]
    seeds = gen._extract_seeds(_fake_simgr(states))
    assert len(seeds) == 1
    assert seeds[0]["target"] == 0x100


def test_extract_seeds_num_finds_zero() -> None:
    '''num_finds=0 extracts no seeds.'''
    gen = _bare(arg_list=["prog", b"aa"], num_finds=0)
    states = [_FakeFoundState(0x100, [b"aa"], b"")]
    assert gen._extract_seeds(_fake_simgr(states)) == []


def test_extract_seeds_deduplicates() -> None:
    '''Identical seeds (same target and bytes) are deduplicated.'''
    gen = _bare(arg_list=["prog", b"aa"], num_finds=None)
    states = [_FakeFoundState(0x100, [b"aa"], b""),
              _FakeFoundState(0x200, [b"aa"], b"")]
    seeds = gen._extract_seeds(_fake_simgr(states))
    assert len(seeds) == 1
    assert seeds[0]["target"] == 0x100


# ---------------------------------------------------------------------------
# default_cores / cores / _parallel_map
# ---------------------------------------------------------------------------

def test_default_cores_from_cpu_count(monkeypatch: pytest.MonkeyPatch) -> None:
    '''default_cores() is os.cpu_count() + 1.'''
    monkeypatch.setattr("corpus_generator.os.cpu_count", lambda: 8)
    assert default_cores() == 9


def test_default_cores_fallback_when_cpu_count_none(monkeypatch: pytest.MonkeyPatch) -> None:
    '''default_cores() falls back to 2 when os.cpu_count() is None.'''
    monkeypatch.setattr("corpus_generator.os.cpu_count", lambda: None)
    assert default_cores() == 2


def test_default_cores_fallback_when_cpu_count_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    '''default_cores() falls back to 2 when os.cpu_count() reports 0.'''
    monkeypatch.setattr("corpus_generator.os.cpu_count", lambda: 0)
    assert default_cores() == 2


def test_init_cores_default(monkeypatch: pytest.MonkeyPatch,
                            fixture_binary: Path) -> None:
    '''Omitting cores resolves to the platform default (cpu_count + 1).'''
    monkeypatch.setattr("corpus_generator.os.cpu_count", lambda: 8)
    gen = CorpusGenerator(str(fixture_binary), [], max_offsets=-1,
                          discovery=[0x401000], load_libs=False)
    assert gen.cores == 9


def test_init_cores_explicit(fixture_binary: Path) -> None:
    '''An explicit cores value is used verbatim.'''
    gen = CorpusGenerator(str(fixture_binary), [], max_offsets=-1,
                          discovery=[0x401000], load_libs=False, cores=3)
    assert gen.cores == 3


def test_parallel_map_sizes_pool_to_cores(monkeypatch: pytest.MonkeyPatch) -> None:
    '''_parallel_map builds a pool with max_workers == self.cores.'''
    gen = _bare(cores=4)
    monkeypatch.setattr("corpus_generator.ThreadPoolExecutor", _RecordingExecutor)
    assert gen._parallel_map(lambda x: x * 2, [1, 2, 3]) == [2, 4, 6]
    assert _RecordingExecutor.last_max_workers == 4


def test_parallel_map_serial_when_cores_one() -> None:
    '''cores <= 1 degrades to a serial comprehension (no pool).'''
    gen = _bare(cores=1)
    assert gen._parallel_map(lambda x: x * 2, [1, 2, 3]) == [2, 4, 6]
    assert _RecordingExecutor.last_max_workers is None


def test_parallel_map_serial_when_empty() -> None:
    '''An empty item list never spawns a pool.'''
    gen = _bare(cores=4)
    assert gen._parallel_map(lambda x: x, []) == []
    assert _RecordingExecutor.last_max_workers is None


def test_extract_seeds_uses_cores_pool(monkeypatch: pytest.MonkeyPatch) -> None:
    '''_extract_seeds parallelizes the per-state work across self.cores.'''
    gen = _bare(arg_list=["prog", b"aa"], num_finds=None, cores=3)
    monkeypatch.setattr("corpus_generator.ThreadPoolExecutor", _RecordingExecutor)
    # Distinct stdin bytes keep the two seeds distinct (dedup is on the
    # resolved seed bytes, which here come from the shared arg_list).
    states = [_FakeFoundState(0x100, [b"aa"], b"in1"),
              _FakeFoundState(0x200, [b"aa"], b"in2")]
    seeds = gen._extract_seeds(_fake_simgr(states))
    assert len(seeds) == 2
    assert seeds[0]["target"] == 0x100
    assert seeds[0]["stdin"] == b"in1"
    assert seeds[1]["target"] == 0x200
    assert seeds[1]["stdin"] == b"in2"
    assert _RecordingExecutor.last_max_workers == 3


# ---------------------------------------------------------------------------
# _extract_socket_seeds
# ---------------------------------------------------------------------------

def test_extract_socket_seeds_basic() -> None:
    '''_extract_socket_seeds builds socket seed dicts with function names.'''
    gen = _bare(num_finds=None)
    states = [_FakeSocketState(0x100, b"abc"), _FakeSocketState(0x200, b"xyz")]
    addr_to_name = {0x100: "handle_alpha"}
    seeds = gen._extract_socket_seeds(_fake_simgr(states), addr_to_name)
    assert len(seeds) == 2
    assert seeds[0]["function"] == "handle_alpha"
    assert seeds[0]["target"] == 0x100
    assert seeds[0]["socket_bytes"] == b"abc"
    assert seeds[0]["path_length"] == 10
    # Not in addr_to_name: falls back to the hex address
    assert seeds[1]["function"] == hex(0x200)


def test_extract_socket_seeds_deduplicates() -> None:
    '''Identical socket seeds are deduplicated.'''
    gen = _bare(num_finds=None)
    states = [_FakeSocketState(0x100, b"abc"), _FakeSocketState(0x100, b"abc")]
    seeds = gen._extract_socket_seeds(_fake_simgr(states), {})
    assert len(seeds) == 1


def test_extract_socket_seeds_respects_num_finds() -> None:
    '''num_finds caps the number of socket seeds.'''
    gen = _bare(num_finds=1)
    states = [_FakeSocketState(0x100, b"abc"), _FakeSocketState(0x200, b"xyz")]
    seeds = gen._extract_socket_seeds(_fake_simgr(states), {})
    assert len(seeds) == 1
    assert seeds[0]["target"] == 0x100


# ---------------------------------------------------------------------------
# _write_socket_seeds
# ---------------------------------------------------------------------------

def test_write_socket_seeds(tmp_path: Path) -> None:
    '''_write_socket_seeds writes socket seed files and the manifest.'''
    out = tmp_path / "out"
    gen = _bare(filename="/tmp/prog", output_dir=str(out))
    seeds = [
        {"function": "handle_alpha", "target": 0x401100,
         "socket_bytes": b"abc", "path_length": 12},
    ]
    out_dir, manifest_path = gen._write_socket_seeds(seeds)
    assert out_dir == str(out)
    assert (out / "socket_seed_0000.bin").read_bytes() == b"abc"
    assert seeds[0]["file"] == "socket_seed_0000.bin"

    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["binary"] == "/tmp/prog"
    assert manifest["seeds"] == []
    assert len(manifest["socket_seeds"]) == 1
    assert manifest["socket_seeds"][0]["file"] == "socket_seed_0000.bin"
    assert manifest["socket_seeds"][0]["function"] == "handle_alpha"
    assert manifest["socket_seeds"][0]["target"] == "0x401100"
    assert manifest["socket_seeds"][0]["socket_bytes"] == "616263"
    assert manifest["socket_seeds"][0]["path_length"] == 12


def test_write_socket_seeds_empty(tmp_path: Path) -> None:
    '''An empty socket seed list writes a manifest with no seed files.'''
    out = tmp_path / "out"
    gen = _bare(filename="/tmp/prog", output_dir=str(out))
    out_dir, manifest_path = gen._write_socket_seeds([])
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["seeds"] == []
    assert manifest["socket_seeds"] == []
    assert not any(out.glob("socket_seed_*.bin"))


# ---------------------------------------------------------------------------
# _report_socket_reachability
# ---------------------------------------------------------------------------

def test_report_socket_reachability_without_seeds(caplog: pytest.LogCaptureFixture) -> None:
    '''The reachability report logs entries, reached, and unreachable functions.'''
    gen = _bare()
    entries = [SocketEntryFunction("main", "0x401000", ["0x401050"])]
    reachable = [FunctionRef("handle_alpha", "0x401100")]
    not_reachable = [FunctionRef("not_reachable", "0x401200")]
    with caplog.at_level(logging.INFO, logger="corpus_generator"):
        gen._report_socket_reachability(entries, reachable, not_reachable,
                                        "/out", "/out/socket_report.json")
    text = caplog.text
    assert "=== Socket Reachability Report ===" in text
    assert "Socket entry functions : 1" in text
    assert "[ENTRY] main @ 0x401000" in text
    assert "read call sites: 0x401050" in text
    assert "[REACHED] handle_alpha @ 0x401100" in text
    assert "[UNREACHABLE] not_reachable @ 0x401200" in text
    assert "Total functions        : 2" in text
    assert "Report                : /out/socket_report.json" in text
    assert "Output directory      : /out" in text


def test_report_socket_reachability_with_seeds(caplog: pytest.LogCaptureFixture) -> None:
    '''The reachability report includes seed and manifest lines when seeds exist.'''
    gen = _bare()
    entries = [SocketEntryFunction("main", "0x401000", ["0x401050"])]
    reachable = [FunctionRef("handle_alpha", "0x401100"),
                 FunctionRef("handle_beta", "0x401150")]
    not_reachable: list[FunctionRef] = []
    seeds = [{"target": 0x401100, "file": "socket_seed_0000.bin"}]
    with caplog.at_level(logging.INFO, logger="corpus_generator"):
        gen._report_socket_reachability(entries, reachable, not_reachable,
                                        "/out", "/out/socket_report.json",
                                        seeds=seeds,
                                        manifest_path="/out/manifest.json")
    text = caplog.text
    assert "(seed: socket_seed_0000.bin)" in text
    assert "(no seed)" in text
    assert "Socket seeds written   : 1" in text
    assert "Manifest            : /out/manifest.json" in text


# ---------------------------------------------------------------------------
# _explore_bin / _explore_socket_bin (no-targets branches)
# ---------------------------------------------------------------------------

def test_explore_bin_no_targets(fixture_binary: Path) -> None:
    '''_explore_bin with no targets leaves one active state and no found states.'''
    gen = CorpusGenerator(str(fixture_binary), [], max_offsets=-1,
                          discovery=[], load_libs=False,
                          max_steps=0, timeout=0)
    gen.arg_list = [str(fixture_binary)]
    simgr = gen._explore_bin()
    assert gen._targets == []
    assert len(simgr.stashes.get("active", [])) == 1
    assert len(simgr.stashes.get("found", [])) == 0


def test_explore_socket_bin_no_targets(socket_generator: CorpusGenerator) -> None:
    '''_explore_socket_bin with no targets leaves one active state.'''
    simgr = socket_generator._explore_socket_bin([])
    assert len(simgr.stashes.get("active", [])) == 1
    assert len(simgr.stashes.get("found", [])) == 0


# ---------------------------------------------------------------------------
# _run_socket_reachability (static pass, no symbolic execution)
# ---------------------------------------------------------------------------

def test_run_socket_reachability(socket_generator: CorpusGenerator,
                                 tmp_path: Path) -> None:
    '''The static socket reachability pass writes socket_report.json.'''
    out_dir = tmp_path / "reach_unit"
    socket_generator.output_dir = str(out_dir)
    socket_generator._run_socket_reachability()

    report_path = out_dir / "socket_report.json"
    assert report_path.is_file()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    entry_names = {e["name"] for e in report["socket_entry_functions"]}
    assert "main" in entry_names
    assert report["coverage"]["socket_reachable"] >= 3


# ---------------------------------------------------------------------------
# generate_corpus: full in-process runs
# ---------------------------------------------------------------------------

def test_generate_corpus_non_socket(fixture_binary: Path,
                                    tmp_path: Path) -> None:
    '''
    Full in-process non-socket run: explore, extract seeds, write the
    manifest, and report coverage.
    '''
    out_dir = tmp_path / "corpus"
    gen = CorpusGenerator(
        str(fixture_binary), [ArgumentDetails(4, "arg0")],
        max_offsets=3, discovery="function",
        stdin_size=16, load_libs=False,
        timeout=120, max_steps=20000,
        output_dir=str(out_dir))
    gen.generate_corpus()

    manifest_path = out_dir / "manifest.json"
    assert manifest_path.is_file(), "manifest.json was not written"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["binary"] == str(fixture_binary)
    assert len(manifest["seeds"]) >= 1, "expected at least one seed"
    for entry in manifest["seeds"]:
        assert (out_dir / entry["file"]).is_file()
        assert entry["target"].startswith("0x")
        assert (out_dir / entry["file"]).read_bytes()
    # The generator's internal state was populated by the run
    assert len(gen.arg_list) == 2  # filename + one argument
    assert len(gen._targets) == 3
    # The targets must be the branch functions (path_*), not `main` or the
    # C-runtime startup functions. With max_offsets=3 the first three path_*
    # functions (in CFG order) are kept.
    path_addrs = {
        f.addr for f in gen.cfg.functions.values()
        if f.name in ("path_one", "path_two", "path_three", "path_four")
    }
    assert len(path_addrs) == 4, "expected all four path_* functions in the CFG"
    assert set(gen._targets) <= path_addrs, (
        f"targets {[hex(t) for t in gen._targets]} are not all path_* functions "
        f"(path_* = {sorted(hex(a) for a in path_addrs)})")
    for name in ("main", "__libc_csu_init"):
        addr = next((f.addr for f in gen.cfg.functions.values() if f.name == name), None)
        if addr is not None:
            assert addr not in gen._targets, f"{name} must not be a find target"


def test_generate_corpus_socket_reachability_mode(socket_generator: CorpusGenerator,
                                                  tmp_path: Path) -> None:
    '''
    Full in-process socket run in reachability mode (static only, no
    symbolic exploration).
    '''
    out_dir = tmp_path / "reach_out"
    socket_generator.output_dir = str(out_dir)
    socket_generator.generate_corpus()

    report_path = out_dir / "socket_report.json"
    assert report_path.is_file()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    for key in ("binary", "socket", "socket_entry_functions",
                "reachable_functions", "not_reachable_functions", "coverage"):
        assert key in report
    reachable_names = {f["name"] for f in report["reachable_functions"]}
    for handler in ("handle_alpha", "handle_beta", "handle_gamma"):
        assert handler in reachable_names
    # Reachability mode must not write seeds or a manifest
    assert not (out_dir / "manifest.json").exists()
    assert not any(out_dir.glob("seed_*.bin"))


def test_generate_corpus_socket_symbolic(socket_server: Path,
                                         tmp_path: Path) -> None:
    '''
    Full in-process socket run in symbolic mode: hooked symbolic reads,
    socket-stream seeds, manifest socket_seeds section, report seeds section.
    '''
    out_dir = tmp_path / "sym_out"
    sock_cfg = SocketConfig(mode="symbolic", read_size=16)
    gen = CorpusGenerator(
        str(socket_server), [],
        max_offsets=-1, discovery="function",
        load_libs=False, timeout=120, max_steps=20000,
        output_dir=str(out_dir), socket_config=sock_cfg)
    gen.generate_corpus()

    report = json.loads((out_dir / "socket_report.json").read_text(encoding="utf-8"))
    assert "seeds" in report
    assert len(report["seeds"]) >= 1
    for seed in report["seeds"]:
        assert (out_dir / seed["file"]).is_file()
        assert (out_dir / seed["file"]).read_bytes()

    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert len(manifest["socket_seeds"]) >= 1
    assert manifest["seeds"] == []
    for entry in manifest["socket_seeds"]:
        assert (out_dir / entry["file"]).is_file()

    # Each dispatch handler has a seed starting with its dispatch byte
    seeds_by_function: dict[str, list[Any]] = {}
    for seed in report["seeds"]:
        seeds_by_function.setdefault(seed["function"], []).append(seed)
    for handler, first_byte in (("handle_alpha", "61"),
                                ("handle_beta", "62"),
                                ("handle_gamma", "63")):
        assert handler in seeds_by_function, (
            f"{handler} was not reached; seeds: {sorted(seeds_by_function)}")
        matching = [s for s in seeds_by_function[handler]
                    if s["socket_bytes"].startswith(first_byte)]
        assert matching, (
            f"{handler} seed does not start with dispatch byte {first_byte}: "
            f"{seeds_by_function[handler]!r}")


# ---------------------------------------------------------------------------
# Shared-library mode: _place_args / _setup_stack
# ---------------------------------------------------------------------------

class _FakeRegs:
    '''
    Stand-in for `state.regs`: records register assignments by name.
    '''

    def __init__(self) -> None:
        self._values: dict[str, object] = {}

    def __setattr__(self, name: str, value: object) -> None:
        if name.startswith("_"):
            object.__setattr__(self, name, value)
        else:
            self._values[name] = value

    def __getattr__(self, name: str) -> object:
        if name.startswith("_"):
            raise AttributeError(name)
        return self._values.get(name)

    @property
    def values(self) -> dict[str, object]:
        return dict(self._values)


class _FakeStateForArgs:
    '''
    Minimal state for `_place_args`/`_setup_stack` tests: a named arch, a
    `_FakeRegs`, and a memory store log.
    '''

    memory: _FakeMemory

    def __init__(self, arch_name: str = "AMD64", bits: int = 64) -> None:
        self.arch = SimpleNamespace(name=arch_name, bits=bits, bytes=bits // 8)
        self.regs = _FakeRegs()
        self._stored: list[tuple[int, "claripy.ast.bv.BV"]] = []


class _FakeMemory:
    '''
    Stand-in for `state.memory` that records `store` calls.
    '''

    def __init__(self, owner: _FakeStateForArgs) -> None:
        self._owner = owner

    def store(self, addr: int, value: "claripy.ast.bv.BV",
              size: int | None = None) -> None:
        self._owner._stored.append((addr, value))


def test_place_args_amd64_registers() -> None:
    '''AMD64 arguments go into the calling-convention registers.'''
    gen = _bare()
    state = _FakeStateForArgs("AMD64")
    state.memory = _FakeMemory(state)
    bvs = [f"bv{i}" for i in range(4)]
    gen._place_args(cast("angr.SimState", state),
                    cast("list[claripy.ast.bv.BV]", bvs))
    assert state.regs.values == {
        "rdi": "bv0", "rsi": "bv1", "rdx": "bv2", "rcx": "bv3"}
    assert state._stored == []


def test_place_args_amd64_overflow_uses_stack() -> None:
    '''AMD64 arguments beyond the register window are pushed onto the stack.'''
    gen = _bare()
    state = _FakeStateForArgs("AMD64")
    state.memory = _FakeMemory(state)
    gen._setup_stack(cast("angr.SimState", state), 0x401129)
    sp0 = state.regs.sp
    bvs = [f"bv{i}" for i in range(8)]
    gen._place_args(cast("angr.SimState", state),
                    cast("list[claripy.ast.bv.BV]", bvs))
    regs_values = state.regs.values
    regs_values.pop("sp")  # set by _setup_stack; asserted separately below
    assert regs_values == {
        "rdi": "bv0", "rsi": "bv1", "rdx": "bv2",
        "rcx": "bv3", "r8": "bv4", "r9": "bv5"}
    # The two arguments beyond the register window are placed on the stack
    # just above the dummy return address, in argument order.
    assert state._stored[-2:] == [(sp0, "bv6"), (sp0 + 8, "bv7")]
    assert state.regs.sp == sp0 + 16


def test_place_args_arm64_registers() -> None:
    '''ARM64 arguments go into the x0/x1/x2 registers.'''
    gen = _bare()
    state = _FakeStateForArgs("ARM64", bits=64)
    state.memory = _FakeMemory(state)
    bvs = [f"bv{i}" for i in range(3)]
    gen._place_args(cast("angr.SimState", state),
                    cast("list[claripy.ast.bv.BV]", bvs))
    assert state.regs.values == {"x0": "bv0", "x1": "bv1", "x2": "bv2"}
    assert state._stored == []


def test_setup_stack_points_sp_past_return_addr() -> None:
    '''_setup_stack stores a dummy return address and points sp past it.'''
    gen = _bare()
    state = _FakeStateForArgs("AMD64")
    state.memory = _FakeMemory(state)
    gen._setup_stack(cast("angr.SimState", state), 0x401129)
    assert len(state._stored) == 1
    addr, value = state._stored[0]
    # The stack base is derived from the architecture width (64-bit here).
    stack_base = 0x7f000000 if state.arch.bits == 32 else 0x7f1000000000
    assert addr == stack_base
    # The dummy return address is stored as a concrete 64-bit bit-vector.
    assert value.size() == 64
    assert state.regs.sp == stack_base + (state.arch.bits // 8)


# ---------------------------------------------------------------------------
# Shared-library mode: _sharedlib_find_targets
# ---------------------------------------------------------------------------

def test_sharedlib_find_targets_function_discovery(sharedlib_generator: CorpusGenerator) -> None:
    '''Function discovery targets exclude the export's own entry.'''
    gen = sharedlib_generator
    gen.discovery = "function"
    reachable = [
        FunctionRef("classify", "0x401129"),
        FunctionRef("add", "0x401115"),
        FunctionRef("uses_helper", "0x40118e"),
    ]
    targets = gen._sharedlib_find_targets(reachable, 0x401129)
    # The export's own entry is excluded; the other entries remain.
    assert targets == [0x401115, 0x40118e]


def test_sharedlib_find_targets_basic_block_endpoints(sharedlib_generator: CorpusGenerator) -> None:
    '''Basic-block discovery targets are endpoint blocks, never branch points.'''
    gen = sharedlib_generator
    gen.discovery = "basic_block"
    reachable = [
        FunctionRef("classify", "0x401129"),
        FunctionRef("add", "0x401115"),
    ]
    targets = gen._sharedlib_find_targets(reachable, 0x401129)
    # The export's own entry block is never a target.
    assert 0x401129 not in targets
    # classify's three return blocks are endpoints and must all be present.
    for ret_block in (0x401136, 0x401143, 0x40114a):
        assert ret_block in targets, (
            f"classify return block {hex(ret_block)} missing from {targets}")
    # add's single return block is present.
    assert 0x401136 in targets
    # No target is a branch point (a block with more than one successor).
    for target in targets:
        node = next(n for n in gen.cfg.graph.nodes if n.addr == target)
        assert len(list(gen.cfg.graph.successors(node))) <= 1


def test_sharedlib_find_targets_respects_max_offsets(sharedlib_generator: CorpusGenerator) -> None:
    '''max_offsets caps the sharedlib target list.'''
    gen = sharedlib_generator
    gen.discovery = "basic_block"
    gen.max_offsets = 2
    reachable = [FunctionRef("classify", "0x401129")]
    targets = gen._sharedlib_find_targets(reachable, 0x401129)
    assert len(targets) == 2


# ---------------------------------------------------------------------------
# Shared-library mode: _extract_sharedlib_seeds
# ---------------------------------------------------------------------------

def test_extract_sharedlib_seeds_basic() -> None:
    '''_extract_sharedlib_seeds builds sharedlib seed dicts.'''
    gen = _bare(num_finds=None, show_progress=False)
    arg_bvs = [b"\x00\x00\x00\x01", b"\x00\x00\x00\x02"]
    states = [_FakeSharedlibState(0x401136, block_count=3)]
    seeds = gen._extract_sharedlib_seeds(
        _fake_simgr(states), cast("list[claripy.ast.bv.BV]", arg_bvs),
        "classify", 0x401129)
    assert len(seeds) == 1
    seed = seeds[0]
    assert seed["export"] == "classify"
    assert seed["export_addr"] == 0x401129
    assert seed["target"] == 0x401136
    assert seed["argv"] == [b"\x00\x00\x00\x01", b"\x00\x00\x00\x02"]
    assert seed["seed"] == b"\x00\x00\x00\x01\x00\x00\x00\x02"
    assert seed["path_length"] == 3


def test_extract_sharedlib_seeds_deduplicates() -> None:
    '''Identical sharedlib seeds are deduplicated; different targets are kept.'''
    gen = _bare(num_finds=None, show_progress=False)
    arg_bvs = [b"\x00\x00\x00\x01"]
    # Two states at the same address with the same argument bytes collapse.
    states = [_FakeSharedlibState(0x401136), _FakeSharedlibState(0x401136)]
    seeds = gen._extract_sharedlib_seeds(
        _fake_simgr(states), cast("list[claripy.ast.bv.BV]", arg_bvs),
        "classify", 0x401129)
    assert len(seeds) == 1
    # A different target address is kept even with the same bytes.
    states2 = [_FakeSharedlibState(0x401136), _FakeSharedlibState(0x401143)]
    seeds2 = gen._extract_sharedlib_seeds(
        _fake_simgr(states2), cast("list[claripy.ast.bv.BV]", arg_bvs),
        "classify", 0x401129)
    assert len(seeds2) == 2


def test_extract_sharedlib_seeds_respects_num_finds() -> None:
    '''num_finds caps the number of sharedlib seeds.'''
    gen = _bare(num_finds=1, show_progress=False)
    arg_bvs = [b"\x00\x00\x00\x01"]
    states = [_FakeSharedlibState(0x401136), _FakeSharedlibState(0x401143)]
    seeds = gen._extract_sharedlib_seeds(
        _fake_simgr(states), cast("list[claripy.ast.bv.BV]", arg_bvs),
        "classify", 0x401129)
    assert len(seeds) == 1
    assert seeds[0]["target"] == 0x401136


def test_extract_sharedlib_seeds_empty() -> None:
    '''No found states yield no sharedlib seeds.'''
    gen = _bare(num_finds=None, show_progress=False)
    seeds = gen._extract_sharedlib_seeds(
        _fake_simgr([]), cast("list[claripy.ast.bv.BV]", [b"\x00"]),
        "orphan", 0x4011a8)
    assert seeds == []


# ---------------------------------------------------------------------------
# Shared-library mode: _write_sharedlib_seeds
# ---------------------------------------------------------------------------

def test_write_sharedlib_seeds(tmp_path: Path) -> None:
    '''_write_sharedlib_seeds writes seed files and the manifest.'''
    out = tmp_path / "out"
    gen = _bare(filename="/tmp/lib.so", output_dir=str(out),
                sharedlib_config=SharedLibConfig(arg_count=2))
    seeds = [
        {"export": "classify", "export_addr": 0x401129, "target": 0x401136,
         "argv": [b"\x00\x00\x00\x01"], "seed": b"\x00\x00\x00\x01",
         "path_length": 3},
    ]
    out_dir, manifest_path = gen._write_sharedlib_seeds(seeds)
    assert out_dir == str(out)
    assert (out / "seed_0000.bin").read_bytes() == b"\x00\x00\x00\x01"
    assert seeds[0]["file"] == "seed_0000.bin"

    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["binary"] == "/tmp/lib.so"
    assert manifest["seed_layout"] == "arg0 || arg1"
    assert len(manifest["seeds"]) == 1
    entry = manifest["seeds"][0]
    assert entry["file"] == "seed_0000.bin"
    assert entry["export"] == "classify"
    assert entry["export_addr"] == "0x401129"
    assert entry["target"] == "0x401136"
    assert entry["argv"] == ["00000001"]
    assert entry["seed"] == "00000001"
    assert entry["path_length"] == 3


def test_write_sharedlib_seeds_empty(tmp_path: Path) -> None:
    '''An empty sharedlib seed list writes a manifest with no seed files.'''
    out = tmp_path / "out"
    gen = _bare(filename="/tmp/lib.so", output_dir=str(out),
                sharedlib_config=SharedLibConfig(arg_count=1))
    out_dir, manifest_path = gen._write_sharedlib_seeds([])
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["seeds"] == []
    assert manifest["seed_layout"] == "arg0"
    assert not any(out.glob("seed_*.bin"))


# ---------------------------------------------------------------------------
# Shared-library mode: _report_sharedlib
# ---------------------------------------------------------------------------

def test_report_sharedlib_without_seeds(caplog: pytest.LogCaptureFixture) -> None:
    '''The sharedlib report logs exports, reachability, and the report path.'''
    gen = _bare()
    exports = [ExportFunction("classify", "0x401129")]
    per_export = {0x401129: [FunctionRef("classify", "0x401129")]}
    reachable = [FunctionRef("classify", "0x401129")]
    not_reachable = [FunctionRef("sub_401020", "0x401020")]
    with caplog.at_level(logging.INFO, logger="corpus_generator"):
        gen._report_sharedlib(exports, per_export, reachable, not_reachable,
                              "/out", "/out/sharedlib_report.json")
    text = caplog.text
    assert "=== Shared Library Report ===" in text
    assert "Exports discovered     : 1" in text
    assert "[EXPORT] classify @ 0x401129 (reachable: 1)" in text
    assert "Functions reachable    : 1" in text
    assert "Functions not reachable: 1" in text
    assert "[UNREACHABLE] sub_401020 @ 0x401020" in text
    assert "Total functions        : 2" in text
    assert "Report                : /out/sharedlib_report.json" in text
    assert "Output directory      : /out" in text
    assert "Sharedlib seeds written" not in text


def test_report_sharedlib_with_seeds(caplog: pytest.LogCaptureFixture) -> None:
    '''The sharedlib report includes seed and manifest lines when seeds exist.'''
    gen = _bare()
    exports = [ExportFunction("classify", "0x401129")]
    per_export = {0x401129: [FunctionRef("classify", "0x401129")]}
    reachable = [FunctionRef("classify", "0x401129")]
    not_reachable: list[FunctionRef] = []
    seeds: list[dict[str, object]] = [{"export": "classify", "file": "seed_0000.bin"}]
    with caplog.at_level(logging.INFO, logger="corpus_generator"):
        gen._report_sharedlib(exports, per_export, reachable, not_reachable,
                              "/out", "/out/sharedlib_report.json",
                              seeds=seeds,
                              manifest_path="/out/manifest.json")
    text = caplog.text
    assert "Sharedlib seeds written: 1" in text
    assert "Manifest            : /out/manifest.json" in text


# ---------------------------------------------------------------------------
# Shared-library mode: _run_sharedlib_reachability (static pass)
# ---------------------------------------------------------------------------

def test_run_sharedlib_reachability(sharedlib_generator: CorpusGenerator,
                                    tmp_path: Path) -> None:
    '''The static sharedlib reachability pass writes sharedlib_report.json.'''
    out_dir = tmp_path / "reach_unit"
    sharedlib_generator.output_dir = str(out_dir)
    sharedlib_generator._run_sharedlib_reachability()

    report_path = out_dir / "sharedlib_report.json"
    assert report_path.is_file()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    export_names = {e["name"] for e in report["export_functions"]}
    assert export_names == {"add", "classify", "dispatch", "uses_helper",
                            "orphan"}
    reachable_names = {f["name"] for f in report["reachable_functions"]}
    assert "internal_helper" in reachable_names
    assert "orphan" in reachable_names
    cov = report["coverage"]
    assert cov["total_functions"] == (len(report["reachable_functions"]) +
                                      len(report["not_reachable_functions"]))
    assert "seeds" not in report
    # Reachability mode must not write seeds or a manifest
    assert not (out_dir / "manifest.json").exists()
    assert not any(out_dir.glob("seed_*.bin"))


# ---------------------------------------------------------------------------
# generate_corpus: shared-library dispatch
# ---------------------------------------------------------------------------

def test_generate_corpus_sharedlib_reachability_mode(sharedlib_generator: CorpusGenerator,
                                                     tmp_path: Path) -> None:
    '''
    Full in-process sharedlib run in reachability mode (static only, no
    symbolic exploration).
    '''
    out_dir = tmp_path / "reach_out"
    sharedlib_generator.output_dir = str(out_dir)
    sharedlib_generator.generate_corpus()

    report_path = out_dir / "sharedlib_report.json"
    assert report_path.is_file()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    for key in ("binary", "sharedlib", "export_functions",
                "reachable_functions", "not_reachable_functions", "coverage"):
        assert key in report
    assert report["sharedlib"]["mode"] == "reachability"
    assert "seeds" not in report
    assert not (out_dir / "manifest.json").exists()
    assert not any(out_dir.glob("seed_*.bin"))


def test_generate_corpus_sharedlib_symbolic(libtest_so: Path,
                                            tmp_path: Path) -> None:
    '''
    Full in-process sharedlib run in symbolic mode: per-export exploration,
    argument seeds, manifest seeds section, report seeds section.
    '''
    out_dir = tmp_path / "sym_out"
    gen = CorpusGenerator(
        str(libtest_so), [],
        max_offsets=-1, discovery="basic_block",
        load_libs=False, timeout=120, max_steps=20000,
        output_dir=str(out_dir),
        sharedlib_config=SharedLibConfig(mode="symbolic",
                                         arg_size=4, arg_count=1))
    gen.generate_corpus()

    report = json.loads((out_dir / "sharedlib_report.json").read_text(encoding="utf-8"))
    assert "seeds" in report
    assert len(report["seeds"]) >= 1
    for seed in report["seeds"]:
        assert (out_dir / seed["file"]).is_file()
        assert (out_dir / seed["file"]).read_bytes()

    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["seed_layout"] == "arg0"
    assert len(manifest["seeds"]) >= 1
    for entry in manifest["seeds"]:
        assert (out_dir / entry["file"]).is_file()

    # classify covers all three branches: three distinct found targets.
    classify_seeds = [s for s in report["seeds"] if s["export"] == "classify"]
    distinct_targets = {s["target"] for s in classify_seeds}
    assert len(distinct_targets) >= 3, (
        f"classify seeds cover only {len(distinct_targets)} distinct targets "
        f"(need >= 3): {sorted(distinct_targets)}")
