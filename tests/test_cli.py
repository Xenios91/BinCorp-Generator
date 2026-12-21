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

import logging
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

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

import bincorp_generator  # noqa: E402
from bincorp_generator import (  # noqa: E402
    EXIT_CONFIG_ERROR,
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
from corpus_generator import ArgumentDetails  # noqa: E402
from socket_analysis import SocketConfig  # noqa: E402

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class _FakeCorpusGenerator:
    '''
    Stand-in for CorpusGenerator that records its constructor arguments so
    the CLI wiring can be asserted without loading angr projects.
    '''

    last_instance = None
    raise_on_generate = False

    def __init__(self, file, arguments, max_offsets, discovery,
                 stdin_size=256, load_libs=True, timeout=300, max_steps=100000,
                 output_dir=None, arch=None, num_finds=None,
                 socket_config=None):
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
        self.socket_config = socket_config
        self.generated = False
        _FakeCorpusGenerator.last_instance = self

    def generate_corpus(self):
        if _FakeCorpusGenerator.raise_on_generate:
            raise RuntimeError("boom")
        self.generated = True


@pytest.fixture(autouse=True)
def _patch_generator(monkeypatch):
    '''
    Installs the fake CorpusGenerator for every test in this module and
    resets its state before and after each test.
    '''
    _FakeCorpusGenerator.last_instance = None
    _FakeCorpusGenerator.raise_on_generate = False
    monkeypatch.setattr(bincorp_generator, "CorpusGenerator", _FakeCorpusGenerator)
    yield


@pytest.fixture(autouse=True)
def _restore_logging():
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
    yield
    root.handlers = saved_handlers
    root.level = saved_level
    logging.getLogger("bincorp_generator").setLevel(saved_tool)
    logging.getLogger("angr").setLevel(saved_angr)
    logging.getLogger("cle").setLevel(saved_cle)


def _args(**overrides) -> SimpleNamespace:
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
        socket=False,
        socket_mode=None,
        socket_read_size=None,
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def _write_config(tmp_path: Path, config: dict) -> str:
    path = tmp_path / "config.yml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    return str(path)


def _valid_config(binary: Path) -> dict:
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

def test_get_args_defaults(monkeypatch):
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
    assert args.socket is False
    assert args.socket_mode is None
    assert args.socket_read_size is None


def test_get_args_all_flags(monkeypatch):
    monkeypatch.setattr(sys, "argv", [
        "bincorp-generator", "--config", "cfg.yml", "--verbose",
        "--output-dir", "/out", "--timeout", "60", "--max-steps", "1000",
        "--stdin-size", "32", "--arch", "x86_64", "--num-finds", "5",
        "--socket", "--socket-mode", "symbolic", "--socket-read-size", "64",
    ])
    args = get_args()
    assert args.verbose is True
    assert args.output_dir == "/out"
    assert args.timeout == 60
    assert args.max_steps == 1000
    assert args.stdin_size == 32
    assert args.arch == "x86_64"
    assert args.num_finds == 5
    assert args.socket is True
    assert args.socket_mode == "symbolic"
    assert args.socket_read_size == 64


def test_get_args_missing_config_exits(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["bincorp-generator"])
    with pytest.raises(SystemExit):
        get_args()


def test_get_args_bad_socket_mode_exits(monkeypatch):
    monkeypatch.setattr(sys, "argv", [
        "bincorp-generator", "--config", "c.yml", "--socket-mode", "bogus"])
    with pytest.raises(SystemExit):
        get_args()


# ---------------------------------------------------------------------------
# setup_logging
# ---------------------------------------------------------------------------

def test_setup_logging_non_verbose():
    setup_logging(False)
    root = logging.getLogger()
    assert root.level == logging.DEBUG
    assert len(root.handlers) == 1
    assert isinstance(root.handlers[0], logging.StreamHandler)
    assert logging.getLogger("bincorp_generator").level == logging.INFO
    assert logging.getLogger("angr").level == logging.WARNING
    assert logging.getLogger("cle").level == logging.WARNING


def test_setup_logging_verbose():
    setup_logging(True)
    assert logging.getLogger("bincorp_generator").level == logging.DEBUG
    assert logging.getLogger("angr").level == logging.DEBUG
    assert logging.getLogger("cle").level == logging.DEBUG


# ---------------------------------------------------------------------------
# read_config
# ---------------------------------------------------------------------------

def test_read_config_valid(tmp_path):
    path = _write_config(tmp_path, {"a": 1, "b": "x"})
    assert read_config(path) == {"a": 1, "b": "x"}


def test_read_config_non_mapping_raises(tmp_path):
    path = tmp_path / "list.yml"
    path.write_text("- 1\n- 2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="did not contain a valid YAML mapping"):
        read_config(str(path))


def test_read_config_empty_file_raises(tmp_path):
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
def test_is_int(value, expected):
    assert _is_int(value) is expected


# ---------------------------------------------------------------------------
# _print_logo
# ---------------------------------------------------------------------------

def test_print_logo(capsys):
    _print_logo()
    out = capsys.readouterr().out
    assert out.strip()
    assert "____" in out


# ---------------------------------------------------------------------------
# _run: config loading failures
# ---------------------------------------------------------------------------

def test_run_missing_config_file(tmp_path):
    rc = _run(_args(config=str(tmp_path / "nope.yml")))
    assert rc == EXIT_CONFIG_ERROR


def test_run_invalid_yaml_mapping(tmp_path):
    path = tmp_path / "bad.yml"
    path.write_text("- 1\n", encoding="utf-8")
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_CONFIG_ERROR


def test_run_validation_error(tmp_path):
    # Missing binaryfile/args_size/max_offsets/discovery -> config errors
    path = _write_config(tmp_path, {"arg_count": 1})
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_CONFIG_ERROR


def test_run_logs_warnings_and_errors(tmp_path, caplog, fixture_binary):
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

def test_run_success_uses_config_values(tmp_path, fixture_binary):
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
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
    assert gen.socket_config is None
    assert gen.generated is True


def test_run_multiple_arguments_builds_named_details(tmp_path, fixture_binary):
    config = _valid_config(fixture_binary)
    config["arg_count"] = 2
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    names = [a.arg_name for a in _FakeCorpusGenerator.last_instance.arguments]
    assert names == ["arg0", "arg1"]


def test_run_cli_flags_override_config(tmp_path, fixture_binary):
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    rc = _run(_args(config=str(path), verbose=True, output_dir="/out",
                    timeout=60, max_steps=1000, stdin_size=32,
                    arch="x86_64", num_finds=5))
    assert rc == EXIT_OK
    gen = _FakeCorpusGenerator.last_instance
    assert gen.stdin_size == 32
    assert gen.timeout == 60
    assert gen.max_steps == 1000
    assert gen.output_dir == "/out"
    assert gen.arch == "x86_64"
    assert gen.num_finds == 5




# ---------------------------------------------------------------------------
# _run: socket config resolution
# ---------------------------------------------------------------------------

def test_run_socket_true_in_config(tmp_path, fixture_binary):
    config = _valid_config(fixture_binary)
    config["socket"] = True
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    sc = _FakeCorpusGenerator.last_instance.socket_config
    assert isinstance(sc, SocketConfig)
    assert sc.enabled is True
    assert sc.mode == "reachability"


def test_run_socket_mapping_in_config(tmp_path, fixture_binary):
    config = _valid_config(fixture_binary)
    config["socket"] = {"enabled": True, "mode": "symbolic", "read_size": 32}
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    sc = _FakeCorpusGenerator.last_instance.socket_config
    assert sc.mode == "symbolic"
    assert sc.read_size == 32


def test_run_socket_false_in_config(tmp_path, fixture_binary):
    config = _valid_config(fixture_binary)
    config["socket"] = False
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    assert _FakeCorpusGenerator.last_instance.socket_config is None


def test_run_socket_enabled_false_in_config(tmp_path, fixture_binary):
    config = _valid_config(fixture_binary)
    config["socket"] = {"enabled": False, "mode": "symbolic"}
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_OK
    assert _FakeCorpusGenerator.last_instance.socket_config is None


def test_run_cli_socket_forces_enabled_over_config_false(tmp_path, fixture_binary):
    config = _valid_config(fixture_binary)
    config["socket"] = False
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path), socket=True,
                    socket_mode="symbolic", socket_read_size=64))
    assert rc == EXIT_OK
    sc = _FakeCorpusGenerator.last_instance.socket_config
    assert sc.enabled is True
    assert sc.mode == "symbolic"
    assert sc.read_size == 64


def test_run_cli_socket_mode_overrides_config(tmp_path, fixture_binary):
    config = _valid_config(fixture_binary)
    config["socket"] = True
    path = _write_config(tmp_path, config)
    rc = _run(_args(config=str(path), socket_mode="symbolic"))
    assert rc == EXIT_OK
    assert _FakeCorpusGenerator.last_instance.socket_config.mode == "symbolic"


# ---------------------------------------------------------------------------
# _run: generator failure
# ---------------------------------------------------------------------------

def test_run_generator_error_returns_runtime_error(tmp_path, fixture_binary):
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    _FakeCorpusGenerator.raise_on_generate = True
    rc = _run(_args(config=str(path)))
    assert rc == EXIT_RUNTIME_ERROR
    assert _FakeCorpusGenerator.last_instance.generated is False


def test_run_generator_error_verbose_logs_traceback(tmp_path, fixture_binary, caplog):
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    _FakeCorpusGenerator.raise_on_generate = True
    with caplog.at_level(logging.ERROR, logger="bincorp_generator"):
        rc = _run(_args(config=str(path), verbose=True))
    assert rc == EXIT_RUNTIME_ERROR
    assert "failed to analyze binary" in caplog.text
    assert "Traceback" in caplog.text


def test_run_generator_error_non_verbose_no_traceback(tmp_path, fixture_binary, caplog):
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

def test_start_full_cli_flow(tmp_path, fixture_binary, monkeypatch, capsys):
    '''
    Exercises the whole entry path in-process: get_args -> setup_logging ->
    _print_logo -> _run -> (fake) CorpusGenerator.generate_corpus.
    '''
    path = _write_config(tmp_path, _valid_config(fixture_binary))
    monkeypatch.setattr(sys, "argv", ["bincorp-generator", "--config", path])
    rc = start()
    assert rc == EXIT_OK
    assert _FakeCorpusGenerator.last_instance.generated is True
    out = capsys.readouterr().out
    assert "____" in out  # the logo was printed


def test_start_missing_config_returns_config_error(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "argv", [
        "bincorp-generator", "--config", str(tmp_path / "nope.yml")])
    assert start() == EXIT_CONFIG_ERROR


def test_start_unexpected_error_returns_runtime_error(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["bincorp-generator", "--config", "c.yml"])
    monkeypatch.setattr(bincorp_generator, "setup_logging", lambda verbose: None)

    def _boom(args):
        raise RuntimeError("boom")

    monkeypatch.setattr(bincorp_generator, "_run", _boom)
    assert start() == EXIT_RUNTIME_ERROR


def test_start_unexpected_error_verbose_logs_traceback(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(sys, "argv", [
        "bincorp-generator", "--config", "c.yml", "--verbose"])
    monkeypatch.setattr(bincorp_generator, "setup_logging", lambda verbose: None)

    def _boom(args):
        raise RuntimeError("boom")

    monkeypatch.setattr(bincorp_generator, "_run", _boom)
    with caplog.at_level(logging.ERROR, logger="bincorp_generator"):
        assert start() == EXIT_RUNTIME_ERROR
    assert "unexpected error" in caplog.text
    assert "Traceback" in caplog.text


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def test_main_exits_with_ok_code(monkeypatch):
    monkeypatch.setattr(bincorp_generator, "start", lambda: EXIT_OK)
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == EXIT_OK


def test_main_exits_with_error_code(monkeypatch):
    monkeypatch.setattr(bincorp_generator, "start", lambda: EXIT_RUNTIME_ERROR)
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == EXIT_RUNTIME_ERROR
