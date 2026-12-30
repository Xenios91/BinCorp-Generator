'''
In-process unit tests for the bincorp_generator CLI layer.

The existing end-to-end tests drive the tool via subprocess, which is
invisible to pytest-cov. These tests call get_args / setup_logging /
read_config / _run / start / main in-process, using a fake CorpusGenerator
so the CLI wiring (config precedence, socket resolution, exit codes) is
verified without re-running symbolic exploration (that is covered by
test_corpus_generator.py).

Skipped when angr is unavailable (bincorp_generator imports
corpus_generator, which imports angr at module level).
'''

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml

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

import bincorp_generator  # noqa: E402
from bincorp_generator import (  # noqa: E402
    EXIT_CONFIG_ERROR,
    EXIT_NO_PATH,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    _is_int,
    _print_logo,
    _run,
    get_args,
    main,
    read_config,
    setup_logging,
    start,
)
from corpus_generator import (  # noqa: E402
    ArgumentDetails,
    Discovery,
    PathResult,
    default_cores,
)
from path_analysis import PathConfig  # noqa: E402
from sharedlib_analysis import SharedLibConfig  # noqa: E402
from socket_analysis import SocketConfig  # noqa: E402

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class _FakeCorpusGenerator:
    '''
    Stand-in for CorpusGenerator that records its constructor arguments so
    the CLI wiring can be asserted without loading angr projects.
    '''

    last_instance: _FakeCorpusGenerator | None = None
    raise_on_generate: bool = False
    return_result: PathResult | None = None

    def __init__(self, file: str, arguments: list[ArgumentDetails],
                 max_offsets: int, discovery: Discovery,
                 stdin_size: int = 256, load_libs: bool = True,
                 timeout: int = 300, max_steps: int = 100000,
                 output_dir: str | None = None,
                 arch: str | None = None,
                 num_finds: int | None = None,
                 cores: int | None = None,
                 socket_config: SocketConfig | None = None,
                 sharedlib_config: SharedLibConfig | None = None,
                 path_config: PathConfig | None = None,
                 show_progress: bool = True) -> None:
        '''
        Records every constructor argument (mirroring the real
        `CorpusGenerator` signature) and registers this instance as
        `last_instance` so tests can assert on the CLI wiring.
        '''
        self.file = file
        self.arguments = arguments
        self.max_offsets = max_offsets
        self.discovery = discovery
        self.stdin_size = stdin_size
        self.load_libs = load_libs
        self.timeout = timeout
        self.max_steps = max_steps
        self.output_dir = output_dir
        self.arch = arch
        self.num_finds = num_finds
        self.cores = cores
        self.socket_config = socket_config
        self.sharedlib_config = sharedlib_config
        self.path_config = path_config
        self.show_progress = show_progress
        self.generated = False
        _FakeCorpusGenerator.last_instance = self

    def generate_corpus(self) -> PathResult | None:
        '''
        Returns `return_result` when set (so tests can exercise the
        PathResult exit-code path), raises `RuntimeError` when
        `raise_on_generate` is set (CLI error path), otherwise marks the
        instance as generated and returns `None`.
        '''
        if _FakeCorpusGenerator.raise_on_generate:
            raise RuntimeError("boom")
        self.generated = True
        return _FakeCorpusGenerator.return_result


@pytest.fixture(autouse=True)
def _patch_generator(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    '''
    Installs the fake CorpusGenerator for every test in this module and
    resets its state before and after each test.
    '''
    _FakeCorpusGenerator.last_instance = None
    _FakeCorpusGenerator.raise_on_generate = False
    _FakeCorpusGenerator.return_result = None
    monkeypatch.setattr(bincorp_generator, "CorpusGenerator", _FakeCorpusGenerator)
    yield


@pytest.fixture(autouse=True)
def _restore_logging() -> Iterator[None]:
    '''
    setup_logging replaces the root logger's handlers and changes logger
    levels; restore everything so other test modules are unaffected.
    '''
    root = logging.getLogger()
    saved_handlers = list(root.handlers)
    saved_level = root.level
    saved_tool = logging.getLogger("bincorp_generator").level
    saved_angr = logging.getLogger("angr").level
    saved_cle = logging.getLogger("cle").level
    saved_claripy = logging.getLogger("claripy").level
    yield
    root.handlers = saved_handlers
    root.level = saved_level
    logging.getLogger("bincorp_generator").setLevel(saved_tool)
    logging.getLogger("angr").setLevel(saved_angr)
    logging.getLogger("cle").setLevel(saved_cle)
    logging.getLogger("claripy").setLevel(saved_claripy)


def _args(**overrides: object) -> argparse.Namespace:
    '''
    Builds an argparse.Namespace with the same fields get_args() produces,
    with all optional values at their defaults.
    '''
    base = dict(
        config="/path/config.yml",
        verbose=False,
        output_dir=None,
        timeout=None,
        max_steps=None,
        stdin_size=None,
        arch=None,
        num_finds=None,
        cores=None,
        socket=False,
        socket_mode=None,
        socket_read_size=None,
        sharedlib=False,
        sharedlib_mode=None,
        sharedlib_arg_size=None,
        sharedlib_arg_count=None,
        sharedlib_max_depth=None,
        start_addr=None,
        end_addr=None,
        with_args=False,
        no_progress=False,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _write_config(tmp_path: Path, config: dict[str, object]) -> str:
    '''
    Dumps `config` as YAML to `config.yml` in the temp directory and
    returns the file path.
    '''
    path = tmp_path / "config.yml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    return str(path)


def _valid_config(binary: Path) -> dict[str, object]:
    '''
    Returns a fully valid config mapping for the given fixture binary.
    '''
    return {
        "binaryfile": str(binary),
        "arg_count": 1,
        "args_size": 4,
        "max_offsets": 3,
        "discovery": "function",
        "stdin_size": 16,
        "load_libs": False,
        "timeout": 120,
        "max_steps": 20000,
        "output_dir": None,
    }


# ---------------------------------------------------------------------------
# get_args
# ---------------------------------------------------------------------------

def test_get_args_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    '''get_args() returns the expected defaults when only --config is given.'''
    monkeypatch.setattr(sys, "argv", ["bincorp-generator", "--config", "cfg.yml"])
    args = get_args()
    assert args.config == "cfg.yml"
    assert args.verbose is False
    assert args.output_dir is None
    assert args.timeout is None
    assert args.max_steps is None
    assert args.stdin_size is None
    assert args.arch is None
    assert args.num_finds is None
    assert args.cores is None
    assert args.socket is False
    assert args.socket_mode is None
    assert args.socket_read_size is None
    assert args.sharedlib is False
    assert args.start_addr is None
    assert args.end_addr is None
    assert args.with_args is False


def test_get_args_all_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    '''All CLI flags are parsed into the args namespace.'''
    monkeypatch.setattr(sys, "argv", [
        "bincorp-generator", "--config", "cfg.yml", "--verbose",
        "--output-dir", "/out", "--timeout", "60", "--max-steps", "1000",
        "--stdin-size", "32", "--arch", "x86_64", "--num-finds", "5",
        "--cores", "4",
        "--socket", "--socket-mode", "symbolic", "--socket-read-size", "64",
        "--start-addr", "0x401000", "--end-addr", "0x401100", "--with-args",
        "--no-progress",
    ])
    args = get_args()
    assert args.verbose is True
    assert args.output_dir == "/out"
    assert args.timeout == 60
    assert args.max_steps == 1000
    assert args.stdin_size == 32
    assert args.arch == "x86_64"
    assert args.num_finds == 5
    assert args.cores == 4
    assert args.socket is True
    assert args.socket_mode == "symbolic"
    assert args.socket_read_size == 64
    assert args.start_addr == "0x401000"
    assert args.end_addr == "0x401100"
    assert args.with_args is True
    assert args.no_progress is True


def test_get_args_float_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    '''--timeout accepts float values, matching the YAML config validator.'''
    monkeypatch.setattr(sys, "argv", [
        "bincorp-generator", "--config", "cfg.yml", "--timeout", "1.5",
    ])
    args = get_args()
    assert args.timeout == 1.5


def test_get_args_cores(monkeypatch: pytest.MonkeyPatch) -> None:
    '''--cores is parsed as an int and defaults to None when omitted.'''
    monkeypatch.setattr(sys, "argv", [
        "bincorp-generator", "--config", "cfg.yml", "--cores", "8",
    ])
    args = get_args()
    assert args.cores == 8
    assert isinstance(args.cores, int)

    monkeypatch.setattr(sys, "argv", ["bincorp-generator", "--config", "cfg.yml"])
    assert get_args().cores is None


def test_get_args_missing_config_exits(monkeypatch: pytest.MonkeyPatch) -> None:
    '''A missing --config argument exits via SystemExit.'''
    monkeypatch.setattr(sys, "argv", ["bincorp-generator"])
    with pytest.raises(SystemExit):
        get_args()


def test_get_args_version_exits(monkeypatch: pytest.MonkeyPatch,
                               capsys: pytest.CaptureFixture[str]) -> None:
    '''--version prints the version and exits with code 0.'''
    monkeypatch.setattr(sys, "argv", ["bincorp-generator", "--version"])
    with pytest.raises(SystemExit) as exc:
        get_args()
    assert exc.value.code == 0
    assert bincorp_generator.__version__ in capsys.readouterr().out


def test_get_args_bad_socket_mode_exits(monkeypatch: pytest.MonkeyPatch) -> None:
    '''An invalid --socket-mode value exits via SystemExit.'''
    monkeypatch.setattr(sys, "argv", [
        "bincorp-generator", "--config", "c.yml", "--socket-mode", "bogus"])
    with pytest.raises(SystemExit):
        get_args()


# ---------------------------------------------------------------------------
# setup_logging
# ---------------------------------------------------------------------------

def test_setup_logging_non_verbose() -> None:
    '''Non-verbose logging: root DEBUG, app INFO, angr/cle/claripy WARNING.'''
    setup_logging(False)
    root = logging.getLogger()
    assert root.level == logging.DEBUG
    assert len(root.handlers) == 1
    assert isinstance(root.handlers[0], logging.StreamHandler)
    assert logging.getLogger("bincorp_generator").level == logging.INFO
    assert logging.getLogger("angr").level == logging.WARNING
    assert logging.getLogger("cle").level == logging.WARNING
    assert logging.getLogger("claripy").level == logging.WARNING


def test_setup_logging_verbose() -> None:
    '''Verbose logging sets the app, angr, cle, and claripy loggers to DEBUG.'''
    setup_logging(True)
    assert logging.getLogger("bincorp_generator").level == logging.DEBUG
    assert logging.getLogger("angr").level == logging.DEBUG
    assert logging.getLogger("cle").level == logging.DEBUG
    assert logging.getLogger("claripy").level == logging.DEBUG


# ---------------------------------------------------------------------------
# read_config
# ---------------------------------------------------------------------------

def test_read_config_valid(tmp_path: Path) -> None:
    '''read_config returns the parsed YAML mapping.'''
    path = _write_config(tmp_path, {"a": 1, "b": "x"})
    assert read_config(path) == {"a": 1, "b": "x"}


def test_read_config_non_mapping_raises(tmp_path: Path) -> None:
    '''A YAML list (not a mapping) raises ValueError.'''
    path = tmp_path / "list.yml"
    path.write_text("- 1\n- 2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="did not contain a valid YAML mapping"):
        read_config(str(path))


def test_read_config_empty_file_raises(tmp_path: Path) -> None:
    '''An empty config file raises ValueError.'''
    path = tmp_path / "empty.yml"
    path.write_text("", encoding="utf-8")
    with pytest.raises(ValueError):
        read_config(str(path))


# ---------------------------------------------------------------------------
# _is_int
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value, expected", [
    (0, True),
    (5, True),
    (-1, True),
    (True, False),
    (False, False),
    ("5", False),
    (5.0, False),
    (None, False),
])
def test_is_int(value: object, expected: bool) -> None:
    '''_is_int accepts real ints and rejects bools, strings, floats, and None.'''
    assert _is_int(value) is expected


# ---------------------------------------------------------------------------
# _print_logo
# ---------------------------------------------------------------------------

def test_print_logo(capsys: pytest.CaptureFixture[str]) -> None:
    '''The logo prints non-empty banner text.'''
    _print_logo()
    out = capsys.readouterr().out
    assert out.strip()
    assert "____" in out


# ---------------------------------------------------------------------------
# _run: config loading failures
# ---------------------------------------------------------------------------

def test_run_missing_config_file(tmp_path: Path) -> None:
    '''A missing config file returns EXIT_CONFIG_ERROR.'''
    rc = _run(_args(config=str(tmp_path / "nope.yml")))
    assert rc == EXIT_CONFIG_ERROR


def test_run_invalid_yaml_mapping(tmp_path: Path) -> None:
    '''A config file that is not a YAML mapping returns EXIT_CONFIG_ERROR.'''
    path = tmp_path / "bad.yml"
    path.write_text("- 1\n", encoding="utf-8")
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_CONFIG_ERROR


def test_run_validation_error(tmp_path: Path) -> None:
    '''A config missing required keys returns EXIT_CONFIG_ERROR.'''
    path = _write_config(tmp_path, {"arg_count": 1})
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_CONFIG_ERROR


@pytest.mark.parametrize("bad_cores", [0, -1])
def test_run_cores_zero_or_negative_returns_config_error(tmp_path: Path,
                                                        fixture_binary: Path,
                                                        bad_cores: int) -> None:
    '''--cores must be >= 1; 0 or negative values return EXIT_CONFIG_ERROR.'''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    rc = _run(_args(config=str(path), cores=bad_cores))
    assert rc == EXIT_CONFIG_ERROR


def test_run_cores_non_integer_returns_config_error(tmp_path: Path,
                                                   fixture_binary: Path) -> None:
    '''A non-integer --cores value returns EXIT_CONFIG_ERROR.'''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    rc = _run(_args(config=str(path), cores="four"))
    assert rc == EXIT_CONFIG_ERROR


def test_run_logs_warnings_and_errors(tmp_path: Path,
                                      caplog: pytest.LogCaptureFixture,
                                      fixture_binary: Path) -> None:
    '''Unknown keys warn and invalid values error, both logged before exit.'''
    config = _valid_config(fixture_binary)
    config["unknown_key"] = 1
    config["arg_count"] = -5  # also produces an error
    path = _write_config(tmp_path, config)
    with caplog.at_level(logging.WARNING, logger="bincorp_generator"):
        rc = _run(_args(config=str(path)))
    assert rc == EXIT_CONFIG_ERROR
    assert any("unknown config key" in m for m in caplog.messages)
    assert any("'arg_count' must be an integer >= 0" in m for m in caplog.messages)


# ---------------------------------------------------------------------------
# _run: success path and config precedence
# ---------------------------------------------------------------------------

def test_run_success_uses_config_values(tmp_path: Path,
                                        fixture_binary: Path) -> None:
    '''A valid config runs to success and the generator receives all values.'''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    assert gen.file == str(fixture_binary)
    assert len(gen.arguments) == 1
    assert isinstance(gen.arguments[0], ArgumentDetails)
    assert gen.arguments[0].arg_name == "arg0"
    assert gen.arguments[0].argument_size == 4
    assert gen.max_offsets == 3
    assert gen.discovery == "function"
    assert gen.stdin_size == 16
    assert gen.load_libs is False
    assert gen.timeout == 120
    assert gen.max_steps == 20000
    assert gen.output_dir is None
    assert gen.arch is None
    assert gen.num_finds is None
    assert gen.cores == default_cores()
    assert gen.socket_config is None
    assert gen.generated is True


def test_run_multiple_arguments_builds_named_details(tmp_path: Path,
                                                     fixture_binary: Path) -> None:
    '''arg_count > 1 builds one named ArgumentDetails per argument.'''
    config = _valid_config(fixture_binary)
    config["arg_count"] = 2
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    names = [a.arg_name for a in gen.arguments]
    assert names == ["arg0", "arg1"]


def test_run_cli_flags_override_config(tmp_path: Path,
                                       fixture_binary: Path) -> None:
    '''CLI flags override the corresponding config-file values.'''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    rc = _run(_args(config=str(path), verbose=True, output_dir="/out",
                    timeout=60, max_steps=1000, stdin_size=32,
                    arch="x86_64", num_finds=5))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    assert gen.stdin_size == 32
    assert gen.timeout == 60
    assert gen.max_steps == 1000
    assert gen.output_dir == "/out"
    assert gen.arch == "x86_64"
    assert gen.num_finds == 5


def test_run_cores_flag_propagates_to_generator(tmp_path: Path,
                                                fixture_binary: Path) -> None:
    '''The --cores flag is passed through to the CorpusGenerator.'''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    rc = _run(_args(config=str(path), cores=7))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    assert gen.cores == 7


def test_run_cores_default_when_flag_omitted(tmp_path: Path,
                                             fixture_binary: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    '''Omitting --cores resolves to os.cpu_count() + 1 (mocked).'''
    monkeypatch.setattr("bincorp_generator.default_cores", lambda: 9)
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    assert gen.cores == 9




# ---------------------------------------------------------------------------
# _run: socket config resolution
# ---------------------------------------------------------------------------

def test_run_socket_true_in_config(tmp_path: Path,
                                   fixture_binary: Path) -> None:
    '''socket: true in the config enables socket mode with defaults.'''
    config = _valid_config(fixture_binary)
    config["socket"] = True
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    sc = gen.socket_config
    assert isinstance(sc, SocketConfig)
    assert sc.enabled is True
    assert sc.mode == "reachability"


def test_run_socket_mapping_in_config(tmp_path: Path,
                                      fixture_binary: Path) -> None:
    '''A socket mapping in the config is honored (mode and read_size).'''
    config = _valid_config(fixture_binary)
    config["socket"] = {"enabled": True, "mode": "symbolic", "read_size": 32}
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    sc = gen.socket_config
    assert sc is not None
    assert sc.mode == "symbolic"
    assert sc.read_size == 32


def test_run_socket_false_in_config(tmp_path: Path,
                                    fixture_binary: Path) -> None:
    '''socket: false in the config leaves socket_config None.'''
    config = _valid_config(fixture_binary)
    config["socket"] = False
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    assert gen.socket_config is None


def test_run_socket_enabled_false_in_config(tmp_path: Path,
                                            fixture_binary: Path) -> None:
    '''socket: {enabled: false} in the config leaves socket_config None.'''
    config = _valid_config(fixture_binary)
    config["socket"] = {"enabled": False, "mode": "symbolic"}
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    assert gen.socket_config is None


def test_run_cli_socket_forces_enabled_over_config_false(tmp_path: Path,
                                                        fixture_binary: Path) -> None:
    '''The --socket CLI flag forces socket mode on even when the config says false.'''
    config = _valid_config(fixture_binary)
    config["socket"] = False
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path), socket=True,
                    socket_mode="symbolic", socket_read_size=64))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    sc = gen.socket_config
    assert sc is not None
    assert sc.enabled is True
    assert sc.mode == "symbolic"
    assert sc.read_size == 64


def test_run_cli_socket_mode_overrides_config(tmp_path: Path,
                                              fixture_binary: Path) -> None:
    '''The --socket-mode CLI flag overrides the config-file mode.'''
    config = _valid_config(fixture_binary)
    config["socket"] = True
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path), socket_mode="symbolic"))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    assert gen.socket_config is not None
    assert gen.socket_config.mode == "symbolic"


# ---------------------------------------------------------------------------
# _run: path config resolution
# ---------------------------------------------------------------------------

def test_run_no_path_config_by_default(tmp_path: Path,
                                       fixture_binary: Path) -> None:
    '''No path keys or path flags -> path_config is None.'''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    assert gen.path_config is None


def test_run_path_config_from_config_file(tmp_path: Path,
                                          fixture_binary: Path) -> None:
    '''start/end address keys in the config build a PathConfig.'''
    config = _valid_config(fixture_binary)
    config["start_addr"] = 0x401000
    config["end_addr"] = 0x401100
    config["with_args"] = True
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    pc = gen.path_config
    assert pc is not None
    assert pc.start_addr == 0x401000
    assert pc.end_addr == 0x401100
    assert pc.with_args is True


def test_run_cli_path_flags_override_config(tmp_path: Path,
                                            fixture_binary: Path) -> None:
    '''--start-addr/--end-addr CLI flags override the config-file addresses.'''
    config = _valid_config(fixture_binary)
    config["start_addr"] = 0x1000
    config["end_addr"] = 0x2000
    config["with_args"] = True
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path), start_addr="0x401000",
                    end_addr="0x401100"))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    pc = gen.path_config
    assert pc is not None
    assert pc.start_addr == 0x401000
    assert pc.end_addr == 0x401100
    # with_args comes from the CLI flag (default False), not the config.
    assert pc.with_args is False


def test_run_cli_path_with_args_flag(tmp_path: Path,
                                     fixture_binary: Path) -> None:
    '''The --with-args CLI flag sets PathConfig.with_args.'''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    rc = _run(_args(config=str(path), start_addr="0x1000",
                    end_addr="0x2000", with_args=True))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    pc = gen.path_config
    assert pc is not None
    assert pc.with_args is True


def test_run_cli_path_one_address_returns_config_error(tmp_path: Path,
                                                       fixture_binary: Path) -> None:
    '''A single --start-addr without --end-addr is a config error.'''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    rc = _run(_args(config=str(path), start_addr="0x1000"))
    assert rc == EXIT_CONFIG_ERROR
    assert _FakeCorpusGenerator.last_instance is None


def test_run_cli_path_invalid_address_returns_config_error(tmp_path: Path,
                                                           fixture_binary: Path) -> None:
    '''An unparseable --start-addr is a config error.'''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    rc = _run(_args(config=str(path), start_addr="0xZZZ", end_addr="0x2000"))
    assert rc == EXIT_CONFIG_ERROR
    assert _FakeCorpusGenerator.last_instance is None


def test_run_path_config_only_one_address_returns_config_error(tmp_path: Path,
                                                               fixture_binary: Path) -> None:
    '''A config with only start_addr (no end_addr) is a config error.'''
    config = _valid_config(fixture_binary)
    config["start_addr"] = 0x401000
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_CONFIG_ERROR
    assert _FakeCorpusGenerator.last_instance is None


def test_run_path_and_socket_mutually_exclusive(tmp_path: Path,
                                                fixture_binary: Path) -> None:
    '''Path mode and socket mode together in the config is a config error.'''
    config = _valid_config(fixture_binary)
    config["socket"] = True
    config["start_addr"] = 0x401000
    config["end_addr"] = 0x401100
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_CONFIG_ERROR
    assert _FakeCorpusGenerator.last_instance is None


def test_run_cli_path_and_socket_flags_mutually_exclusive(tmp_path: Path,
                                                         fixture_binary: Path) -> None:
    '''
    The mutual-exclusion check must also fire when both modes are forced on
    via CLI flags (validate_config only sees config-file values, so a
    config-file-only check would miss this).
    '''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    rc = _run(_args(config=str(path), start_addr="0x1000", end_addr="0x2000",
                    socket=True))
    assert rc == EXIT_CONFIG_ERROR
    assert _FakeCorpusGenerator.last_instance is None


def test_run_cli_path_and_sharedlib_flags_mutually_exclusive(tmp_path: Path,
                                                             fixture_binary: Path) -> None:
    '''
    Same as the socket case, but for the sharedlib CLI flag.
    '''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    rc = _run(_args(config=str(path), start_addr="0x1000", end_addr="0x2000",
                    sharedlib=True))
    assert rc == EXIT_CONFIG_ERROR
    assert _FakeCorpusGenerator.last_instance is None


def test_run_path_result_not_reached_returns_no_path(tmp_path: Path,
                                                     fixture_binary: Path) -> None:
    '''A path run that does not reach the end address returns EXIT_NO_PATH.'''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    _FakeCorpusGenerator.return_result = PathResult(reached=False,
                                                    reason="no control-flow path")
    rc = _run(_args(config=str(path), start_addr="0x1000", end_addr="0x2000"))
    assert rc == EXIT_NO_PATH


def test_run_path_result_reached_returns_ok(tmp_path: Path,
                                            fixture_binary: Path) -> None:
    '''A path run that reaches the end address returns EXIT_OK.'''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    _FakeCorpusGenerator.return_result = PathResult(reached=True,
                                                    reason="reachable")
    rc = _run(_args(config=str(path), start_addr="0x1000", end_addr="0x2000"))
    assert rc == EXIT_OK


# ---------------------------------------------------------------------------
# _run: generator failure
# ---------------------------------------------------------------------------

def test_run_generator_error_returns_runtime_error(tmp_path: Path,
                                                   fixture_binary: Path) -> None:
    '''A generator exception returns EXIT_RUNTIME_ERROR.'''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    _FakeCorpusGenerator.raise_on_generate = True
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_RUNTIME_ERROR
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    assert gen.generated is False


def test_run_generator_error_verbose_logs_traceback(tmp_path: Path,
                                                    fixture_binary: Path,
                                                    caplog: pytest.LogCaptureFixture) -> None:
    '''Verbose mode logs the full traceback for a generator failure.'''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    _FakeCorpusGenerator.raise_on_generate = True
    with caplog.at_level(logging.ERROR, logger="bincorp_generator"):
        rc = _run(_args(config=str(path), verbose=True))
    assert rc == EXIT_RUNTIME_ERROR
    assert "failed to analyze binary" in caplog.text
    assert "Traceback" in caplog.text


def test_run_generator_error_non_verbose_no_traceback(tmp_path: Path,
                                                      fixture_binary: Path,
                                                      caplog: pytest.LogCaptureFixture) -> None:
    '''Non-verbose mode logs the error without a traceback.'''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    _FakeCorpusGenerator.raise_on_generate = True
    with caplog.at_level(logging.ERROR, logger="bincorp_generator"):
        rc = _run(_args(config=str(path)))
    assert rc == EXIT_RUNTIME_ERROR
    assert "failed to analyze binary" in caplog.text
    assert "Traceback" not in caplog.text


# ---------------------------------------------------------------------------
# start
# ---------------------------------------------------------------------------

def test_start_full_cli_flow(tmp_path: Path, fixture_binary: Path,
                             monkeypatch: pytest.MonkeyPatch,
                             capsys: pytest.CaptureFixture[str]) -> None:
    '''
    Exercises the whole entry path in-process: get_args -> setup_logging ->
    _print_logo -> _run -> (fake) CorpusGenerator.generate_corpus.
    '''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    monkeypatch.setattr(sys, "argv", ["bincorp-generator", "--config", path])
    rc = start()
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen is not None
    assert gen.generated is True
    out = capsys.readouterr().out
    assert "____" in out  # the logo was printed


def test_start_path_not_reached_returns_no_path(tmp_path: Path,
                                                fixture_binary: Path,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    '''
    The full CLI flow returns EXIT_NO_PATH when the path-mode run reports the
    end address was not reached.
    '''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    _FakeCorpusGenerator.return_result = PathResult(reached=False,
                                                    reason="no control-flow path")
    monkeypatch.setattr(sys, "argv", [
        "bincorp-generator", "--config", path,
        "--start-addr", "0x1000", "--end-addr", "0x2000"])
    assert start() == EXIT_NO_PATH


def test_start_missing_config_returns_config_error(tmp_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    '''start() returns EXIT_CONFIG_ERROR when the config file is missing.'''
    monkeypatch.setattr(sys, "argv", [
        "bincorp-generator", "--config", str(tmp_path / "nope.yml")])
    assert start() == EXIT_CONFIG_ERROR


def test_start_unexpected_error_returns_runtime_error(tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    '''An unexpected exception in _run returns EXIT_RUNTIME_ERROR.'''
    monkeypatch.setattr(sys, "argv", ["bincorp-generator", "--config", "c.yml"])
    monkeypatch.setattr(bincorp_generator, "setup_logging", lambda verbose: None)

    def _boom(args: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(bincorp_generator, "_run", _boom)
    assert start() == EXIT_RUNTIME_ERROR


def test_start_unexpected_error_verbose_logs_traceback(tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch,
                                                       caplog: pytest.LogCaptureFixture) -> None:
    '''Verbose mode logs the traceback for an unexpected start() error.'''
    monkeypatch.setattr(sys, "argv", [
        "bincorp-generator", "--config", "c.yml", "--verbose"])
    monkeypatch.setattr(bincorp_generator, "setup_logging", lambda verbose: None)

    def _boom(args: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(bincorp_generator, "_run", _boom)
    with caplog.at_level(logging.ERROR, logger="bincorp_generator"):
        assert start() == EXIT_RUNTIME_ERROR
    assert "unexpected error" in caplog.text
    assert "Traceback" in caplog.text


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def test_main_exits_with_ok_code(monkeypatch: pytest.MonkeyPatch) -> None:
    '''main() exits with the code returned by start().'''
    monkeypatch.setattr(bincorp_generator, "start", lambda: EXIT_OK)
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == EXIT_OK


def test_main_exits_with_error_code(monkeypatch: pytest.MonkeyPatch) -> None:
    '''main() exits with EXIT_RUNTIME_ERROR when start() fails.'''
    monkeypatch.setattr(bincorp_generator, "start", lambda: EXIT_RUNTIME_ERROR)
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == EXIT_RUNTIME_ERROR


# ---------------------------------------------------------------------------
# version consistency
# ---------------------------------------------------------------------------

def _package_installed() -> bool:
    '''
    True when the bincorp-generator distribution metadata is available; the
    version-consistency test is skipped when the package is not installed.
    '''
    from importlib.metadata import PackageNotFoundError, version
    try:
        version("bincorp-generator")
        return True
    except PackageNotFoundError:
        return False


@pytest.mark.skipif(
    not _package_installed(), reason="bincorp-generator is not installed")
def test_version_matches_installed_package() -> None:
    '''
    The module-level `__version__` must match the version of the installed
    bincorp-generator distribution (from pyproject.toml).
    '''
    from importlib.metadata import version
    assert bincorp_generator.__version__ == version("bincorp-generator")


def test_main_exits_with_no_path_code(monkeypatch: pytest.MonkeyPatch) -> None:
    '''main() exits with EXIT_NO_PATH when the path was not reached.'''
    monkeypatch.setattr(bincorp_generator, "start", lambda: EXIT_NO_PATH)
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == EXIT_NO_PATH
