'''
Tests for the socket config surface:
  - SocketConfig.from_config_dict normalizer (bool sugar + mapping form)
  - validate_config handling of the `socket` key (errors / warnings)
  - CLI flag interaction (--socket, --socket-mode, --socket-read-size)

These tests import bincorp_generator and socket_analysis, which
transitively import angr, so the whole module is skipped when angr is
unavailable.
'''

from __future__ import annotations

import argparse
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


if not _angr_available():
    pytest.skip("angr is not available", allow_module_level=True)

from bincorp_generator import (  # noqa: E402
    EXIT_CONFIG_ERROR,
    _resolve_socket_config,
    validate_config,
)
from socket_analysis import SocketConfig  # noqa: E402


def _valid_config(tmp_path: Path) -> dict[str, object]:
    '''
    Returns a fully valid config mapping (no socket key). The binaryfile is a
    real file created in tmp_path so the existence check passes.
    '''
    binary = tmp_path / "fake_bin"
    binary.write_bytes(b"\x7fELF-fake")
    return {
        "binaryfile": str(binary),
        "arg_count": 2,
        "args_size": 64,
        "max_offsets": -1,
        "discovery": "function",
    }


def _cli_args(socket: bool = False, socket_mode: str | None = None,
              socket_read_size: int | None = None) -> argparse.Namespace:
    '''
    Minimal CLI namespace matching the socket-related flags from get_args().
    '''
    return argparse.Namespace(
        socket=socket,
        socket_mode=socket_mode,
        socket_read_size=socket_read_size,
    )


# ---------------------------------------------------------------------------
# from_config_dict: boolean sugar
# ---------------------------------------------------------------------------

def test_from_config_dict_true_gives_defaulted_enabled_config() -> None:
    '''socket: true gives a defaulted, enabled SocketConfig.'''
    cfg = SocketConfig.from_config_dict(True)
    assert isinstance(cfg, SocketConfig)
    assert cfg.enabled is True
    assert cfg.type == "tcp"
    assert cfg.port == 0
    assert cfg.read_size == 1024
    assert cfg.max_reads == 8
    assert cfg.mode == "reachability"
    assert cfg.read_syms == ["recv", "recvfrom", "recvmsg"]


def test_from_config_dict_false_and_none_give_none() -> None:
    '''False and None normalize to None.'''
    assert SocketConfig.from_config_dict(False) is None
    assert SocketConfig.from_config_dict(None) is None


def test_from_config_dict_non_bool_non_mapping_raises() -> None:
    '''A non-bool, non-mapping value raises ValueError.'''
    for bad in ("socket", 42, 1.5, ["tcp"]):
        try:
            SocketConfig.from_config_dict(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"{bad!r} should raise ValueError")


# ---------------------------------------------------------------------------
# from_config_dict: mapping form
# ---------------------------------------------------------------------------

def test_from_config_dict_full_mapping() -> None:
    '''A full socket mapping is parsed into the config.'''
    cfg = SocketConfig.from_config_dict({
        "enabled": True,
        "type": "udp",
        "port": 8080,
        "read_size": 512,
        "max_reads": 4,
        "mode": "symbolic",
        "read_syms": ["recv"],
    })
    assert isinstance(cfg, SocketConfig)
    assert cfg.enabled is True
    assert cfg.type == "udp"
    assert cfg.port == 8080
    assert cfg.read_size == 512
    assert cfg.max_reads == 4
    assert cfg.mode == "symbolic"
    assert cfg.read_syms == ["recv"]


def test_from_config_dict_mapping_defaults_enabled_true() -> None:
    '''A mapping without enabled defaults to enabled=True.'''
    cfg = SocketConfig.from_config_dict({"port": 8080})
    assert isinstance(cfg, SocketConfig)
    assert cfg.enabled is True
    assert cfg.port == 8080


def test_from_config_dict_explicit_enabled_false() -> None:
    '''An explicit enabled: False yields a disabled config, not None.'''
    cfg = SocketConfig.from_config_dict({"enabled": False})
    assert cfg is not None
    assert cfg.enabled is False


def test_from_config_dict_read_syms_copied() -> None:
    '''read_syms is copied, not aliased.'''
    syms = ["recv", "recvfrom"]
    cfg = SocketConfig.from_config_dict({"read_syms": syms})
    syms.append("mutated")
    assert cfg is not None
    assert cfg.read_syms == ["recv", "recvfrom"]


def test_from_config_dict_bad_type() -> None:
    '''An invalid socket type raises ValueError.'''
    for bad in ("http", "TCP", 8080, None):
        try:
            SocketConfig.from_config_dict({"type": bad})
        except ValueError:
            pass
        else:
            raise AssertionError(f"type={bad!r} should raise ValueError")


def test_from_config_dict_port_out_of_range() -> None:
    '''A port out of range (or wrong type) raises ValueError.'''
    for bad in (-1, 65536, "8080", True):
        try:
            SocketConfig.from_config_dict({"port": bad})
        except ValueError:
            pass
        else:
            raise AssertionError(f"port={bad!r} should raise ValueError")


def test_from_config_dict_port_bounds_valid() -> None:
    '''Port boundaries 0 and 65535 are valid.'''
    cfg = SocketConfig.from_config_dict({"port": 0})
    assert cfg is not None and cfg.port == 0
    cfg = SocketConfig.from_config_dict({"port": 65535})
    assert cfg is not None and cfg.port == 65535


def test_from_config_dict_read_size_invalid() -> None:
    '''An invalid read_size raises ValueError.'''
    for bad in (0, -1, "1024", True):
        try:
            SocketConfig.from_config_dict({"read_size": bad})
        except ValueError:
            pass
        else:
            raise AssertionError(f"read_size={bad!r} should raise ValueError")


def test_from_config_dict_max_reads_invalid() -> None:
    '''An invalid max_reads raises ValueError.'''
    for bad in (0, -1, "8", True):
        try:
            SocketConfig.from_config_dict({"max_reads": bad})
        except ValueError:
            pass
        else:
            raise AssertionError(f"max_reads={bad!r} should raise ValueError")


def test_from_config_dict_bad_mode() -> None:
    '''An invalid mode raises ValueError.'''
    for bad in ("fuzzy", "REACHABILITY", 1, None):
        try:
            SocketConfig.from_config_dict({"mode": bad})
        except ValueError:
            pass
        else:
            raise AssertionError(f"mode={bad!r} should raise ValueError")


def test_from_config_dict_read_syms_invalid() -> None:
    '''An invalid read_syms value raises ValueError.'''
    bad_values: list[object] = [[], "recv", 42, None]
    for bad in bad_values:
        try:
            SocketConfig.from_config_dict({"read_syms": bad})
        except ValueError:
            pass
        else:
            raise AssertionError(f"read_syms={bad!r} should raise ValueError")


def test_from_config_dict_read_syms_non_string_entry() -> None:
    '''A non-string read_syms entry raises ValueError.'''
    for bad in (["recv", 42], [""], [None], ["  "]):
        try:
            SocketConfig.from_config_dict({"read_syms": bad})
        except ValueError:
            pass
        else:
            raise AssertionError(f"read_syms={bad!r} should raise ValueError")


def test_from_config_dict_bad_enabled() -> None:
    '''A non-bool enabled raises ValueError.'''
    for bad in ("yes", 1, 0):
        try:
            SocketConfig.from_config_dict({"enabled": bad})
        except ValueError:
            pass
        else:
            raise AssertionError(f"enabled={bad!r} should raise ValueError")


# ---------------------------------------------------------------------------
# validate_config: socket key
# ---------------------------------------------------------------------------

def test_socket_key_missing_is_valid(tmp_path: Path) -> None:
    '''No socket key in the config is valid.'''
    errors, warnings = validate_config(_valid_config(tmp_path))
    assert errors == []
    assert warnings == []


def test_socket_true_valid(tmp_path: Path) -> None:
    '''socket: true is valid.'''
    config = _valid_config(tmp_path)
    config["socket"] = True
    errors, warnings = validate_config(config)
    assert errors == []
    assert warnings == []


def test_socket_false_valid(tmp_path: Path) -> None:
    '''socket: false is valid.'''
    config = _valid_config(tmp_path)
    config["socket"] = False
    errors, warnings = validate_config(config)
    assert errors == []
    assert warnings == []


def test_socket_null_valid(tmp_path: Path) -> None:
    '''socket: null is valid.'''
    config = _valid_config(tmp_path)
    config["socket"] = None
    errors, warnings = validate_config(config)
    assert errors == []
    assert warnings == []


def test_socket_full_mapping_valid(tmp_path: Path) -> None:
    '''A full socket mapping with valid values has no errors.'''
    config = _valid_config(tmp_path)
    config["socket"] = {
        "enabled": True,
        "type": "tcp",
        "port": 8080,
        "read_size": 1024,
        "max_reads": 8,
        "mode": "reachability",
        "read_syms": ["recv", "recvfrom", "recvmsg"],
    }
    errors, warnings = validate_config(config)
    assert errors == []
    assert warnings == []


def test_socket_mapping_without_enabled_valid(tmp_path: Path) -> None:
    '''A socket mapping without enabled is valid.'''
    config = _valid_config(tmp_path)
    config["socket"] = {"port": 9000}
    errors, warnings = validate_config(config)
    assert errors == []
    assert warnings == []


def test_socket_not_bool_or_mapping(tmp_path: Path) -> None:
    '''A socket value that is neither bool nor mapping is an error.'''
    for bad in ("true", 42, ["tcp"], 1.5):
        config = _valid_config(tmp_path)
        config["socket"] = bad
        errors, _ = validate_config(config)
        assert any("socket" in e for e in errors), f"socket={bad!r} should be invalid"


def test_socket_invalid_subvalues_are_config_errors(tmp_path: Path) -> None:
    '''Each invalid socket subvalue produces a config error.'''
    cases = {
        "bad type": {"type": "http"},
        "port high": {"port": 65536},
        "port negative": {"port": -1},
        "port non-int": {"port": "8080"},
        "read_size zero": {"read_size": 0},
        "read_size negative": {"read_size": -5},
        "max_reads zero": {"max_reads": 0},
        "max_reads negative": {"max_reads": -1},
        "bad mode": {"mode": "fuzzy"},
        "empty read_syms": {"read_syms": []},
        "non-string read_syms entry": {"read_syms": ["recv", 42]},
        "bad enabled": {"enabled": "yes"},
    }
    for name, socket_value in cases.items():
        config = _valid_config(tmp_path)
        config["socket"] = socket_value
        errors, _ = validate_config(config)
        assert errors, f"{name}: expected a config error, got none"
        assert any("socket" in e for e in errors), f"{name}: error should mention 'socket'"


def test_socket_unknown_subkey_warns_not_errors(tmp_path: Path) -> None:
    '''An unknown socket subkey warns but does not error.'''
    config = _valid_config(tmp_path)
    config["socket"] = {"some_future_key": 1}
    errors, warnings = validate_config(config)
    assert errors == []
    assert any("some_future_key" in w for w in warnings)


def test_socket_error_uses_config_exit_code() -> None:
    '''Config errors use exit code 2, distinct from runtime errors.'''
    # Config errors must use exit code 2, distinct from runtime errors
    assert EXIT_CONFIG_ERROR == 2


# ---------------------------------------------------------------------------
# CLI flag interaction (_resolve_socket_config)
# ---------------------------------------------------------------------------

def test_resolve_no_socket_anywhere_gives_none(tmp_path: Path) -> None:
    '''No socket flags or config keys resolve to None.'''
    config = _valid_config(tmp_path)
    assert _resolve_socket_config(_cli_args(), config) is None


def test_resolve_config_true_enables_defaults(tmp_path: Path) -> None:
    '''socket: true in the config enables socket mode with defaults.'''
    config = _valid_config(tmp_path)
    config["socket"] = True
    cfg = _resolve_socket_config(_cli_args(), config)
    assert isinstance(cfg, SocketConfig)
    assert cfg.enabled is True
    assert cfg.read_size == 1024
    assert cfg.mode == "reachability"


def test_resolve_config_false_gives_none(tmp_path: Path) -> None:
    '''socket: false in the config resolves to None.'''
    config = _valid_config(tmp_path)
    config["socket"] = False
    assert _resolve_socket_config(_cli_args(), config) is None


def test_resolve_config_enabled_false_gives_none(tmp_path: Path) -> None:
    '''socket: {enabled: false} in the config resolves to None.'''
    config = _valid_config(tmp_path)
    config["socket"] = {"enabled": False, "port": 8080}
    assert _resolve_socket_config(_cli_args(), config) is None


def test_resolve_cli_socket_forces_enabled(tmp_path: Path) -> None:
    '''The --socket CLI flag enables socket mode with defaults.'''
    config = _valid_config(tmp_path)
    cfg = _resolve_socket_config(_cli_args(socket=True), config)
    assert isinstance(cfg, SocketConfig)
    assert cfg.enabled is True


def test_resolve_cli_socket_forces_enabled_over_config_false(tmp_path: Path) -> None:
    '''The --socket CLI flag forces socket mode on even when the config says false.'''
    config = _valid_config(tmp_path)
    config["socket"] = False
    cfg = _resolve_socket_config(_cli_args(socket=True), config)
    assert isinstance(cfg, SocketConfig)
    assert cfg.enabled is True


def test_resolve_cli_socket_mode_override(tmp_path: Path) -> None:
    '''The --socket-mode CLI flag overrides the config-file mode.'''
    config = _valid_config(tmp_path)
    config["socket"] = {"mode": "reachability"}
    cfg = _resolve_socket_config(_cli_args(socket_mode="symbolic"), config)
    assert cfg is not None
    assert cfg.mode == "symbolic"


def test_resolve_cli_socket_read_size_override(tmp_path: Path) -> None:
    '''The socket read-size CLI flag overrides the config-file read_size.'''
    config = _valid_config(tmp_path)
    config["socket"] = {"read_size": 1024}
    cfg = _resolve_socket_config(_cli_args(socket_read_size=64), config)
    assert cfg is not None
    assert cfg.read_size == 64


def test_resolve_cli_overrides_apply_to_cli_enabled_socket(tmp_path: Path) -> None:
    '''CLI mode/read-size overrides apply to a CLI-enabled socket.'''
    config = _valid_config(tmp_path)
    cfg = _resolve_socket_config(
        _cli_args(socket=True, socket_mode="symbolic", socket_read_size=32), config)
    assert cfg is not None
    assert cfg.enabled is True
    assert cfg.mode == "symbolic"
    assert cfg.read_size == 32


def test_resolve_cli_flags_without_socket_enabled_do_nothing(tmp_path: Path) -> None:
    '''Socket CLI flags alone (no --socket, no config) resolve to None.'''
    config = _valid_config(tmp_path)
    result = _resolve_socket_config(
        _cli_args(socket_mode="symbolic", socket_read_size=32), config)
    assert result is None
