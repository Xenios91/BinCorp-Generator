'''
In-process unit tests for corpus_generator.CorpusGenerator and its helpers.

The existing end-to-end tests drive the tool via subprocess, which is
invisible to pytest-cov. These tests construct CorpusGenerator in-process
against the compiled fixtures so coverage sees the same (already proven)
code paths, plus targeted unit tests of the individual helper methods.

Skipped when gcc or angr is unavailable.
'''

import json
import logging
import sys
import time
from pathlib import Path
from types import SimpleNamespace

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

from angr.exploration_techniques import ExplorationTechnique  # noqa: E402

from corpus_generator import (  # noqa: E402
    ArgumentDetails,
    CorpusGenerator,
    StepLimiter,
    Timer,
)
from socket_analysis import (  # noqa: E402
    FunctionRef,
    SocketConfig,
    SocketEntryFunction,
)


@pytest.fixture(scope="module")
def branch_generator(fixture_binary, tmp_path_factory):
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
def socket_generator(socket_server, tmp_path_factory):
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


def _bare(**attrs) -> CorpusGenerator:
    '''
    Creates a CorpusGenerator instance without running __init__ (so no angr
    Project is loaded) and sets the given attributes. Used to unit-test the
    pure helper methods in isolation.
    '''
    gen = object.__new__(CorpusGenerator)
    for key, value in attrs.items():
        setattr(gen, key, value)
    return gen


# ---------------------------------------------------------------------------
# Fake state objects for the seed-extraction helpers
# ---------------------------------------------------------------------------

class _FakeStdinFile:
    def __init__(self, pos, data):
        self.pos = pos
        self._data = data

    def read(self, offset, size):
        return self._data, None, None


class _FakeSolver:
    def eval(self, value, cast_to=None):
        return value


class _FakeStateWithStdin:
    def __init__(self, pos, data):
        self.posix = SimpleNamespace(stdin=_FakeStdinFile(pos, data))
        self.solver = _FakeSolver()


class _FakeFoundState:
    def __init__(self, addr, argv_bytes, stdin_bytes, block_count=10):
        self.addr = addr
        self._argv = argv_bytes
        self._stdin = stdin_bytes
        self.history = SimpleNamespace(block_count=block_count)
        self.posix = SimpleNamespace(stdin=_FakeStdinFile(len(stdin_bytes), stdin_bytes))
        self.solver = _FakeSolver()


class _FakeSocketState:
    def __init__(self, addr, socket_bytes, block_count=10):
        self.addr = addr
        self._socket_bytes = socket_bytes
        self.socket_reads = [socket_bytes]
        self.history = SimpleNamespace(block_count=block_count)
        self.solver = _FakeSolver()


def _fake_simgr(states):
    return SimpleNamespace(stashes={"found": list(states)})


# ---------------------------------------------------------------------------
# Timer / StepLimiter exploration techniques
# ---------------------------------------------------------------------------

def test_timer_is_exploration_technique():
    assert isinstance(Timer(1.0), ExplorationTechnique)
    assert isinstance(StepLimiter(1), ExplorationTechnique)


def test_timer_complete_false_before_setup():
    timer = Timer(1.0)
    assert timer.complete(None) is False


def test_timer_not_complete_within_timeout():
    timer = Timer(60.0)
    timer.setup(None)
    assert timer.complete(None) is False


def test_timer_complete_after_timeout():
    timer = Timer(0.01)
    timer.setup(None)
    time.sleep(0.02)
    assert timer.complete(None) is True


def test_step_limiter_counts_steps():
    class _FakeSimgr:
        def __init__(self):
            self.stepped = []

        def step_state(self, state, **kwargs):
            self.stepped.append((state, kwargs))
            return True

    simgr = _FakeSimgr()
    limiter = StepLimiter(2)
    assert limiter.complete(simgr) is False
    limiter.step_state(simgr, "state1")
    assert limiter.complete(simgr) is False
    limiter.step_state(simgr, "state2", extra=1)
    assert limiter.complete(simgr) is True
    assert simgr.stepped == [("state1", {}), ("state2", {"extra": 1})]


# ---------------------------------------------------------------------------
# ArgumentDetails
# ---------------------------------------------------------------------------

def test_argument_details_defaults():
    arg = ArgumentDetails(4)
    assert arg.arg_name == "arg"
    assert arg.argument_size == 4


def test_argument_details_get_arg():
    arg = ArgumentDetails(4, "arg0")
    bv = arg.get_arg()
    assert bv.size() == 32
    # claripy appends a uniqueness suffix to the variable name
    assert bv.args[0].startswith("arg0")


# ---------------------------------------------------------------------------
# CorpusGenerator.__init__
# ---------------------------------------------------------------------------

def test_init_function_discovery(branch_generator):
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


def test_init_basic_block_discovery(fixture_binary):
    gen = CorpusGenerator(str(fixture_binary), [], max_offsets=-1,
                          discovery="basic_block", load_libs=False)
    assert len(gen.offsets) >= 6
    assert all(isinstance(o, int) for o in gen.offsets)


def test_init_offset_list_discovery(fixture_binary):
    gen = CorpusGenerator(str(fixture_binary), [], max_offsets=-1,
                          discovery=[0x401000, 0x401010], load_libs=False)
    assert gen.offsets == [0x401000, 0x401010]


def test_init_invalid_discovery_raises(fixture_binary):
    with pytest.raises(Exception, match="Invalid discovery type"):
        CorpusGenerator(str(fixture_binary), [], max_offsets=-1,
                        discovery=42, load_libs=False)


def test_init_with_arch(fixture_binary):
    gen = CorpusGenerator(str(fixture_binary), [], max_offsets=-1,
                          discovery="function", load_libs=False, arch="x86_64")
    assert gen.arch == "x86_64"
    # angr names the 64-bit x86 architecture "AMD64"
    assert gen.project.arch.name == "AMD64"


def test_init_socket_config_installs_hooks(socket_generator):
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

def test_select_targets_caps_at_max_offsets():
    gen = _bare(offsets=[1, 2, 3, 4, 5], max_offsets=3)
    assert gen._select_targets() == [1, 2, 3]


@pytest.mark.parametrize("max_offsets", [-1, 0, None])
def test_select_targets_unlimited(max_offsets):
    gen = _bare(offsets=[1, 2, 3], max_offsets=max_offsets)
    assert gen._select_targets() == [1, 2, 3]


def test_select_targets_cap_larger_than_offsets():
    gen = _bare(offsets=[1, 2], max_offsets=10)
    assert gen._select_targets() == [1, 2]


# ---------------------------------------------------------------------------
# _consumed_stdin
# ---------------------------------------------------------------------------

def test_consumed_stdin_returns_read_bytes():
    gen = _bare()
    assert gen._consumed_stdin(_FakeStateWithStdin(5, b"hello")) == b"hello"


def test_consumed_stdin_empty_when_pos_zero():
    gen = _bare()
    assert gen._consumed_stdin(_FakeStateWithStdin(0, b"hello")) == b""


def test_consumed_stdin_empty_on_error():
    gen = _bare()

    class _BrokenState:
        solver = _FakeSolver()

    assert gen._consumed_stdin(_BrokenState()) == b""


# ---------------------------------------------------------------------------
# _resolve_output_dir
# ---------------------------------------------------------------------------

def test_resolve_output_dir_uses_configured_dir():
    gen = _bare(output_dir="/custom/out")
    assert gen._resolve_output_dir() == "/custom/out"


def test_resolve_output_dir_defaults_next_to_binary(tmp_path):
    binary = tmp_path / "prog"
    gen = _bare(filename=str(binary), output_dir=None)
    assert gen._resolve_output_dir() == str(tmp_path / "prog_corpus")


# ---------------------------------------------------------------------------
# _write_seeds
# ---------------------------------------------------------------------------

def test_write_seeds(tmp_path):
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


def test_write_seeds_empty(tmp_path):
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

def test_report_coverage(caplog):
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

def test_release_simgr_clears_stashes():
    class _FakeSimgr:
        def __init__(self):
            self.stashes = {"active": [1, 2], "found": [3]}

    simgr = _FakeSimgr()
    _bare()._release_simgr(simgr)
    assert simgr.stashes["active"] == []
    assert simgr.stashes["found"] == []


def test_release_simgr_ignores_errors():
    class _BrokenSimgr:
        @property
        def stashes(self):
            raise RuntimeError("boom")

    _bare()._release_simgr(_BrokenSimgr())  # must not raise


# ---------------------------------------------------------------------------
# _extract_seeds
# ---------------------------------------------------------------------------

def test_extract_seeds_basic():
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


def test_extract_seeds_respects_num_finds():
    gen = _bare(arg_list=["prog", b"aa"], num_finds=1)
    states = [_FakeFoundState(0x100, [b"aa"], b""),
              _FakeFoundState(0x200, [b"aa"], b"")]
    seeds = gen._extract_seeds(_fake_simgr(states))
    assert len(seeds) == 1
    assert seeds[0]["target"] == 0x100


def test_extract_seeds_num_finds_zero():
    gen = _bare(arg_list=["prog", b"aa"], num_finds=0)
    states = [_FakeFoundState(0x100, [b"aa"], b"")]
    assert gen._extract_seeds(_fake_simgr(states)) == []


def test_extract_seeds_deduplicates():
    gen = _bare(arg_list=["prog", b"aa"], num_finds=None)
    states = [_FakeFoundState(0x100, [b"aa"], b""),
              _FakeFoundState(0x200, [b"aa"], b"")]
    seeds = gen._extract_seeds(_fake_simgr(states))
    assert len(seeds) == 1
    assert seeds[0]["target"] == 0x100


# ---------------------------------------------------------------------------
# _extract_socket_seeds
# ---------------------------------------------------------------------------

def test_extract_socket_seeds_basic():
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


def test_extract_socket_seeds_deduplicates():
    gen = _bare(num_finds=None)
    states = [_FakeSocketState(0x100, b"abc"), _FakeSocketState(0x100, b"abc")]
    seeds = gen._extract_socket_seeds(_fake_simgr(states), {})
    assert len(seeds) == 1


def test_extract_socket_seeds_respects_num_finds():
    gen = _bare(num_finds=1)
    states = [_FakeSocketState(0x100, b"abc"), _FakeSocketState(0x200, b"xyz")]
    seeds = gen._extract_socket_seeds(_fake_simgr(states), {})
    assert len(seeds) == 1
    assert seeds[0]["target"] == 0x100


# ---------------------------------------------------------------------------
# _write_socket_seeds
# ---------------------------------------------------------------------------

def test_write_socket_seeds(tmp_path):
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


def test_write_socket_seeds_empty(tmp_path):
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

def test_report_socket_reachability_without_seeds(caplog):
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


def test_report_socket_reachability_with_seeds(caplog):
    gen = _bare()
    entries = [SocketEntryFunction("main", "0x401000", ["0x401050"])]
    reachable = [FunctionRef("handle_alpha", "0x401100"),
                 FunctionRef("handle_beta", "0x401150")]
    not_reachable = []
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

def test_explore_bin_no_targets(fixture_binary):
    gen = CorpusGenerator(str(fixture_binary), [], max_offsets=-1,
                          discovery=[], load_libs=False,
                          max_steps=0, timeout=0)
    gen.arg_list = [str(fixture_binary)]
    simgr = gen._explore_bin()
    assert gen._targets == []
    assert len(simgr.stashes.get("active", [])) == 1
    assert len(simgr.stashes.get("found", [])) == 0


def test_explore_socket_bin_no_targets(socket_generator):
    simgr = socket_generator._explore_socket_bin([])
    assert len(simgr.stashes.get("active", [])) == 1
    assert len(simgr.stashes.get("found", [])) == 0


# ---------------------------------------------------------------------------
# _run_socket_reachability (static pass, no symbolic execution)
# ---------------------------------------------------------------------------

def test_run_socket_reachability(socket_generator, tmp_path):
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

def test_generate_corpus_non_socket(fixture_binary, tmp_path):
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


def test_generate_corpus_socket_reachability_mode(socket_generator, tmp_path):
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


def test_generate_corpus_socket_symbolic(socket_server, tmp_path):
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
    seeds_by_function = {}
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
