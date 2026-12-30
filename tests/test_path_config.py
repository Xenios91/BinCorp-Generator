'''
Tests for the start → end address path config surface:
  - PathConfig.from_config_dict normalizer
  - validate_config handling of the start_addr / end_addr / with_args keys
    (errors / warnings)
  - mutual exclusion between path mode and socket / sharedlib modes
  - CLI flag interaction (--start-addr, --end-addr, --with-args)
  - _parse_addr helper

These tests import bincorp_generator, which transitively imports angr, so
the whole module is skipped when angr is unavailable.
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
    _parse_addr,
    _resolve_path_config,
    validate_config,
)
from path_analysis import PathConfig  # noqa: E402


def _valid_config(tmp_path: Path) -> dict[str, object]:
    '''
    Returns a fully valid config mapping (no path keys). The binaryfile is a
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


def _cli_args(start_addr: str | None = None, end_addr: str | None = None,
              with_args: bool = False) -> argparse.Namespace:
    '''
    Minimal CLI namespace matching the path-related flags from get_args().
    '''
    return argparse.Namespace(
        start_addr=start_addr,
        end_addr=end_addr,
        with_args=with_args,
    )


# ---------------------------------------------------------------------------
# PathConfig.from_config_dict
# ---------------------------------------------------------------------------

def test_from_config_dict_none_returns_none() -> None:
    '''None (no path config) normalizes to None.'''
    assert PathConfig.from_config_dict(None) is None


def test_from_config_dict_false_returns_none() -> None:
    '''False normalizes to None.'''
    assert PathConfig.from_config_dict(False) is None


def test_from_config_dict_mapping_without_addrs_returns_none() -> None:
    '''A mapping with no addresses is treated as disabled (None).'''
    # A mapping that carries neither address is treated as "disabled".
    assert PathConfig.from_config_dict({"with_args": True}) is None


def test_from_config_dict_int_addrs() -> None:
    '''Integer addresses are accepted as-is.'''
    cfg = PathConfig.from_config_dict({"start_addr": 0x401000, "end_addr": 0x401100})
    assert isinstance(cfg, PathConfig)
    assert cfg.start_addr == 0x401000
    assert cfg.end_addr == 0x401100
    assert cfg.with_args is False


def test_from_config_dict_hex_string_addrs() -> None:
    '''Hex and bare-hex string addresses are parsed.'''
    cfg = PathConfig.from_config_dict({"start_addr": "0x401000", "end_addr": "4242"})
    assert isinstance(cfg, PathConfig)
    assert cfg.start_addr == 0x401000
    assert cfg.end_addr == 4242


def test_from_config_dict_decimal_string_addrs() -> None:
    '''Decimal string addresses are parsed.'''
    cfg = PathConfig.from_config_dict({"start_addr": "4096", "end_addr": "8192"})
    assert isinstance(cfg, PathConfig)
    assert cfg.start_addr == 4096
    assert cfg.end_addr == 8192


def test_from_config_dict_only_start_raises() -> None:
    '''Only start_addr (no end_addr) raises.'''
    with pytest.raises(ValueError, match="must be provided together"):
        PathConfig.from_config_dict({"start_addr": 0x1000})


def test_from_config_dict_only_end_raises() -> None:
    '''Only end_addr (no start_addr) raises.'''
    with pytest.raises(ValueError, match="must be provided together"):
        PathConfig.from_config_dict({"end_addr": 0x2000})


def test_from_config_dict_negative_addr_raises() -> None:
    '''A negative integer address raises.'''
    with pytest.raises(ValueError, match="non-negative"):
        PathConfig.from_config_dict({"start_addr": -1, "end_addr": 0x1000})


def test_from_config_dict_negative_string_addr_raises() -> None:
    '''A negative string address raises.'''
    with pytest.raises(ValueError, match="non-negative"):
        PathConfig.from_config_dict({"start_addr": 0x1000, "end_addr": "-5"})


def test_from_config_dict_non_numeric_string_raises() -> None:
    '''A non-numeric string address raises.'''
    with pytest.raises(ValueError, match="not a valid address"):
        PathConfig.from_config_dict({"start_addr": "0xZZZ", "end_addr": 0x1000})


def test_from_config_dict_empty_string_raises() -> None:
    '''A blank (whitespace-only) string address raises.'''
    with pytest.raises(ValueError, match="non-empty"):
        PathConfig.from_config_dict({"start_addr": "  ", "end_addr": 0x1000})


def test_from_config_dict_bool_addr_raises() -> None:
    '''A bool address raises (bool is an int subclass).'''
    # bool is a subclass of int; it must be rejected explicitly.
    with pytest.raises(ValueError):
        PathConfig.from_config_dict({"start_addr": True, "end_addr": 0x1000})


def test_from_config_dict_non_mapping_raises() -> None:
    '''A non-mapping value raises.'''
    with pytest.raises(ValueError, match="must be a mapping"):
        PathConfig.from_config_dict("not-a-mapping")


def test_from_config_dict_with_args_defaults_false() -> None:
    '''with_args defaults to False when omitted.'''
    cfg = PathConfig.from_config_dict({"start_addr": 0x1000, "end_addr": 0x2000})
    assert isinstance(cfg, PathConfig)
    assert cfg.with_args is False


def test_from_config_dict_with_args_true_honored() -> None:
    '''with_args: True is honored.'''
    cfg = PathConfig.from_config_dict(
        {"start_addr": 0x1000, "end_addr": 0x2000, "with_args": True})
    assert isinstance(cfg, PathConfig)
    assert cfg.with_args is True


def test_from_config_dict_with_args_non_bool_raises() -> None:
    '''A non-bool with_args raises.'''
    with pytest.raises(ValueError, match="must be a boolean"):
        PathConfig.from_config_dict(
            {"start_addr": 0x1000, "end_addr": 0x2000, "with_args": "yes"})


def test_from_config_dict_unknown_subkey_warns_not_raises() -> None:
    '''An unknown subkey warns but still builds the config.'''
    with pytest.warns(UserWarning, match="unknown path config key"):
        cfg = PathConfig.from_config_dict(
            {"start_addr": 0x1000, "end_addr": 0x2000, "bogus": 1})
    assert isinstance(cfg, PathConfig)
    assert cfg.start_addr == 0x1000


# ---------------------------------------------------------------------------
# validate_config: path keys
# ---------------------------------------------------------------------------

def test_path_keys_missing_is_valid(tmp_path: Path) -> None:
    '''No path keys in the config is valid.'''
    errors, _ = validate_config(_valid_config(tmp_path))
    assert errors == []


def test_path_full_mapping_valid(tmp_path: Path) -> None:
    '''A full path mapping with valid values has no errors.'''
    config = _valid_config(tmp_path)
    config["start_addr"] = 0x401000
    config["end_addr"] = 0x401100
    config["with_args"] = True
    errors, _ = validate_config(config)
    assert errors == []


def test_path_mapping_without_with_args_valid(tmp_path: Path) -> None:
    '''A path mapping without with_args is valid.'''
    config = _valid_config(tmp_path)
    config["start_addr"] = 0x401000
    config["end_addr"] = 0x401100
    errors, _ = validate_config(config)
    assert errors == []


def test_path_only_start_addr_is_error(tmp_path: Path) -> None:
    '''Only start_addr (no end_addr) is a config error.'''
    config = _valid_config(tmp_path)
    config["start_addr"] = 0x401000
    errors, _ = validate_config(config)
    assert any("must be provided together" in e for e in errors)


def test_path_only_end_addr_is_error(tmp_path: Path) -> None:
    '''Only end_addr (no start_addr) is a config error.'''
    config = _valid_config(tmp_path)
    config["end_addr"] = 0x401100
    errors, _ = validate_config(config)
    assert any("must be provided together" in e for e in errors)


def test_path_invalid_addr_syntax_is_error(tmp_path: Path) -> None:
    '''An unparseable address is a config error.'''
    config = _valid_config(tmp_path)
    config["start_addr"] = "0xZZZ"
    config["end_addr"] = 0x401100
    errors, _ = validate_config(config)
    assert any("not a valid address" in e for e in errors)


def test_path_negative_addr_is_error(tmp_path: Path) -> None:
    '''A negative address is a config error.'''
    config = _valid_config(tmp_path)
    config["start_addr"] = -1
    config["end_addr"] = 0x401100
    errors, _ = validate_config(config)
    assert any("non-negative" in e for e in errors)


def test_path_with_args_non_bool_is_error(tmp_path: Path) -> None:
    '''A non-bool with_args is a config error.'''
    config = _valid_config(tmp_path)
    config["start_addr"] = 0x401000
    config["end_addr"] = 0x401100
    config["with_args"] = "yes"
    errors, _ = validate_config(config)
    assert any("must be a boolean" in e for e in errors)


def test_path_with_args_alone_non_bool_is_error(tmp_path: Path) -> None:
    '''A non-bool with_args without addresses is still a config error.'''
    # with_args present but no addresses: meaningless on its own.
    config = _valid_config(tmp_path)
    config["with_args"] = "yes"
    errors, _ = validate_config(config)
    assert any("must be a boolean" in e for e in errors)


def test_path_with_args_alone_bool_is_valid(tmp_path: Path) -> None:
    '''A bool with_args without addresses is valid.'''
    config = _valid_config(tmp_path)
    config["with_args"] = True
    errors, _ = validate_config(config)
    assert errors == []


def test_path_unknown_subkey_warns_not_errors(tmp_path: Path) -> None:
    '''An unknown top-level key warns but does not error.'''
    # Unknown top-level keys are warnings, not errors.
    config = _valid_config(tmp_path)
    config["start_addr"] = 0x401000
    config["end_addr"] = 0x401100
    config["totally_unknown_key"] = 1
    errors, warnings_list = validate_config(config)
    assert errors == []
    assert any("unknown config key" in w for w in warnings_list)


# ---------------------------------------------------------------------------
# validate_config: mutual exclusion
# ---------------------------------------------------------------------------

def test_path_and_socket_both_enabled_is_error(tmp_path: Path) -> None:
    '''Path and socket modes together are mutually exclusive.'''
    config = _valid_config(tmp_path)
    config["start_addr"] = 0x401000
    config["end_addr"] = 0x401100
    config["socket"] = True
    errors, _ = validate_config(config)
    assert any("mutually exclusive" in e for e in errors)


def test_path_and_socket_mapping_enabled_is_error(tmp_path: Path) -> None:
    '''Path mode and an enabled socket mapping are mutually exclusive.'''
    config = _valid_config(tmp_path)
    config["start_addr"] = 0x401000
    config["end_addr"] = 0x401100
    config["socket"] = {"enabled": True}
    errors, _ = validate_config(config)
    assert any("mutually exclusive" in e for e in errors)


def test_path_and_sharedlib_both_enabled_is_error(tmp_path: Path) -> None:
    '''Path and sharedlib modes together are mutually exclusive.'''
    config = _valid_config(tmp_path)
    config["start_addr"] = 0x401000
    config["end_addr"] = 0x401100
    config["sharedlib"] = True
    errors, _ = validate_config(config)
    assert any("mutually exclusive" in e for e in errors)


def test_path_and_socket_disabled_is_valid(tmp_path: Path) -> None:
    '''Path mode with socket and sharedlib disabled is valid.'''
    config = _valid_config(tmp_path)
    config["start_addr"] = 0x401000
    config["end_addr"] = 0x401100
    config["socket"] = False
    config["sharedlib"] = False
    errors, _ = validate_config(config)
    assert errors == []


def test_socket_only_enabled_is_valid(tmp_path: Path) -> None:
    '''Socket mode without path mode is valid.'''
    config = _valid_config(tmp_path)
    config["socket"] = True
    errors, _ = validate_config(config)
    assert errors == []


def test_sharedlib_only_enabled_is_valid(tmp_path: Path) -> None:
    '''Sharedlib mode without path mode is valid.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = True
    errors, _ = validate_config(config)
    assert errors == []


# ---------------------------------------------------------------------------
# _resolve_path_config
# ---------------------------------------------------------------------------

def test_resolve_no_cli_no_config_returns_none(tmp_path: Path) -> None:
    '''No path flags and no config path keys resolve to None.'''
    config = _valid_config(tmp_path)
    assert _resolve_path_config(_cli_args(), config) is None


def test_resolve_config_only_returns_path_config(tmp_path: Path) -> None:
    '''Config-file path keys build the PathConfig when no CLI flags are given.'''
    config = _valid_config(tmp_path)
    config["start_addr"] = 0x401000
    config["end_addr"] = 0x401100
    config["with_args"] = True
    cfg = _resolve_path_config(_cli_args(), config)
    assert isinstance(cfg, PathConfig)
    assert cfg.start_addr == 0x401000
    assert cfg.end_addr == 0x401100
    assert cfg.with_args is True


def test_resolve_cli_wins_over_config(tmp_path: Path) -> None:
    '''CLI path flags override the config-file addresses.'''
    config = _valid_config(tmp_path)
    config["start_addr"] = 0x1111
    config["end_addr"] = 0x2222
    cfg = _resolve_path_config(
        _cli_args(start_addr="0x401000", end_addr="0x401100"), config)
    assert isinstance(cfg, PathConfig)
    assert cfg.start_addr == 0x401000
    assert cfg.end_addr == 0x401100
    # with_args comes from the CLI flag (default False) in CLI mode
    assert cfg.with_args is False


def test_resolve_cli_with_args_honored(tmp_path: Path) -> None:
    '''The --with-args CLI flag sets PathConfig.with_args.'''
    config = _valid_config(tmp_path)
    cfg = _resolve_path_config(
        _cli_args(start_addr="0x1000", end_addr="0x2000", with_args=True), config)
    assert cfg is not None
    assert cfg.with_args is True


def test_resolve_cli_only_start_raises(tmp_path: Path) -> None:
    '''A CLI --start-addr without --end-addr raises.'''
    config = _valid_config(tmp_path)
    with pytest.raises(ValueError, match="missing --end-addr"):
        _resolve_path_config(_cli_args(start_addr="0x1000"), config)


def test_resolve_cli_only_end_raises(tmp_path: Path) -> None:
    '''A CLI --end-addr without --start-addr raises.'''
    config = _valid_config(tmp_path)
    with pytest.raises(ValueError, match="missing --start-addr"):
        _resolve_path_config(_cli_args(end_addr="0x2000"), config)


def test_resolve_cli_invalid_addr_raises(tmp_path: Path) -> None:
    '''An unparseable CLI address raises.'''
    config = _valid_config(tmp_path)
    with pytest.raises(ValueError, match="invalid address"):
        _resolve_path_config(
            _cli_args(start_addr="0xZZZ", end_addr="0x2000"), config)


def test_resolve_config_invalid_addr_raises(tmp_path: Path) -> None:
    '''An unparseable config-file address raises.'''
    config = _valid_config(tmp_path)
    config["start_addr"] = 0x1000
    config["end_addr"] = "0xZZZ"
    with pytest.raises(ValueError, match="not a valid address"):
        _resolve_path_config(_cli_args(), config)


# ---------------------------------------------------------------------------
# _parse_addr
# ---------------------------------------------------------------------------

def test_parse_addr_hex() -> None:
    '''A hex string parses to its integer value.'''
    assert _parse_addr("0x10") == 16


def test_parse_addr_hex_uppercase() -> None:
    '''An uppercase 0X prefix is accepted.'''
    assert _parse_addr("0XAB") == 0xAB


def test_parse_addr_decimal() -> None:
    '''A decimal string parses to its integer value.'''
    assert _parse_addr("4096") == 4096


def test_parse_addr_surrounding_whitespace() -> None:
    '''Surrounding whitespace is stripped before parsing.'''
    assert _parse_addr("  0x20  ") == 0x20


def test_parse_addr_negative_raises() -> None:
    '''A negative address raises.'''
    with pytest.raises(ValueError, match="non-negative"):
        _parse_addr("-5")


def test_parse_addr_non_numeric_raises() -> None:
    '''A non-numeric string raises.'''
    with pytest.raises(ValueError, match="invalid address"):
        _parse_addr("0xZZZ")


def test_parse_addr_empty_raises() -> None:
    '''A blank string raises.'''
    with pytest.raises(ValueError, match="non-empty"):
        _parse_addr("   ")


def test_parse_addr_non_string_raises() -> None:
    '''A non-string value raises.'''
    with pytest.raises(ValueError, match="must be a string"):
        _parse_addr(0x1000)  # type: ignore[arg-type]
