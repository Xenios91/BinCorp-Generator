'''
Tests for the config schema validation in bincorp_generator.validate_config.

These tests import bincorp_generator, which transitively imports angr, so
the whole module is skipped when angr is unavailable.
'''

from __future__ import annotations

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
    validate_config,
)


def _valid_config(tmp_path: Path) -> dict[str, object]:
    '''
    Returns a fully valid config mapping. The binaryfile is a real file
    created in tmp_path so the existence check passes.
    '''
    binary = tmp_path / "fake_bin"
    binary.write_bytes(b"\x7fELF-fake")
    return {
        "binaryfile": str(binary),
        "arg_count": 2,
        "args_size": 64,
        "max_offsets": -1,
        "discovery": "function",
        "stdin_size": 256,
        "load_libs": True,
        "timeout": 300,
        "max_steps": 100000,
        "output_dir": None,
    }


def test_valid_config_has_no_errors(tmp_path: Path) -> None:
    '''A fully valid config produces no errors and no warnings.'''
    errors, warnings = validate_config(_valid_config(tmp_path))
    assert errors == []
    assert warnings == []


def test_valid_config_with_offset_list(tmp_path: Path) -> None:
    '''A discovery value given as a list of offsets is valid.'''
    config = _valid_config(tmp_path)
    config["discovery"] = [0x401000, 0x401050]
    errors, _ = validate_config(config)
    assert errors == []


def test_missing_binaryfile(tmp_path: Path) -> None:
    '''A missing binaryfile key is a config error.'''
    config = _valid_config(tmp_path)
    del config["binaryfile"]
    errors, _ = validate_config(config)
    assert any("binaryfile" in e for e in errors)


def test_binaryfile_empty_string(tmp_path: Path) -> None:
    '''A whitespace-only binaryfile is a config error.'''
    config = _valid_config(tmp_path)
    config["binaryfile"] = "   "
    errors, _ = validate_config(config)
    assert any("binaryfile" in e for e in errors)


def test_binaryfile_not_a_string(tmp_path: Path) -> None:
    '''A non-string binaryfile is a config error.'''
    config = _valid_config(tmp_path)
    config["binaryfile"] = 12345
    errors, _ = validate_config(config)
    assert any("binaryfile" in e for e in errors)


def test_binaryfile_missing_file(tmp_path: Path) -> None:
    '''A binaryfile path that does not exist on disk is a config error.'''
    config = _valid_config(tmp_path)
    config["binaryfile"] = str(tmp_path / "does_not_exist")
    errors, _ = validate_config(config)
    assert any("does not exist" in e for e in errors)


def test_missing_arg_count(tmp_path: Path) -> None:
    '''A missing arg_count key is a config error.'''
    config = _valid_config(tmp_path)
    del config["arg_count"]
    errors, _ = validate_config(config)
    assert any("arg_count" in e for e in errors)


def test_arg_count_negative(tmp_path: Path) -> None:
    '''A negative arg_count is a config error.'''
    config = _valid_config(tmp_path)
    config["arg_count"] = -1
    errors, _ = validate_config(config)
    assert any("arg_count" in e for e in errors)


def test_arg_count_zero_is_valid(tmp_path: Path) -> None:
    '''arg_count of 0 (no arguments) is valid.'''
    config = _valid_config(tmp_path)
    config["arg_count"] = 0
    errors, _ = validate_config(config)
    assert errors == []


def test_arg_count_bool_rejected(tmp_path: Path) -> None:
    '''A bool arg_count is rejected even though bool is a subclass of int.'''
    config = _valid_config(tmp_path)
    config["arg_count"] = True
    errors, _ = validate_config(config)
    assert any("arg_count" in e for e in errors)


def test_args_size_missing(tmp_path: Path) -> None:
    '''A missing args_size key is a config error.'''
    config = _valid_config(tmp_path)
    del config["args_size"]
    errors, _ = validate_config(config)
    assert any("args_size" in e for e in errors)


def test_args_size_zero_rejected(tmp_path: Path) -> None:
    '''An args_size of 0 is a config error.'''
    config = _valid_config(tmp_path)
    config["args_size"] = 0
    errors, _ = validate_config(config)
    assert any("args_size" in e for e in errors)


def test_args_size_non_integer(tmp_path: Path) -> None:
    '''A non-integer args_size is a config error.'''
    config = _valid_config(tmp_path)
    config["args_size"] = "64"
    errors, _ = validate_config(config)
    assert any("args_size" in e for e in errors)


def test_max_offsets_missing(tmp_path: Path) -> None:
    '''A missing max_offsets key is a config error.'''
    config = _valid_config(tmp_path)
    del config["max_offsets"]
    errors, _ = validate_config(config)
    assert any("max_offsets" in e for e in errors)


def test_max_offsets_unlimited_values_valid(tmp_path: Path) -> None:
    '''max_offsets of -1 or 0 (unlimited) is valid.'''
    for value in (-1, 0):
        config = _valid_config(tmp_path)
        config["max_offsets"] = value
        errors, _ = validate_config(config)
        assert errors == [], f"max_offsets={value} should be valid"


def test_max_offsets_positive_valid(tmp_path: Path) -> None:
    '''A positive max_offsets is valid.'''
    config = _valid_config(tmp_path)
    config["max_offsets"] = 5
    errors, _ = validate_config(config)
    assert errors == []


def test_max_offsets_below_minus_one_rejected(tmp_path: Path) -> None:
    '''A max_offsets below -1 is a config error.'''
    config = _valid_config(tmp_path)
    config["max_offsets"] = -2
    errors, _ = validate_config(config)
    assert any("max_offsets" in e for e in errors)


def test_max_offsets_non_integer(tmp_path: Path) -> None:
    '''A non-integer max_offsets is a config error.'''
    config = _valid_config(tmp_path)
    config["max_offsets"] = "unlimited"
    errors, _ = validate_config(config)
    assert any("max_offsets" in e for e in errors)


def test_discovery_missing(tmp_path: Path) -> None:
    '''A missing discovery key is a config error.'''
    config = _valid_config(tmp_path)
    del config["discovery"]
    errors, _ = validate_config(config)
    assert any("discovery" in e for e in errors)


def test_discovery_valid_strings(tmp_path: Path) -> None:
    '''"function" and "basic_block" are valid discovery strings.'''
    for value in ("function", "basic_block"):
        config = _valid_config(tmp_path)
        config["discovery"] = value
        errors, _ = validate_config(config)
        assert errors == [], f"discovery={value!r} should be valid"


def test_discovery_invalid_string(tmp_path: Path) -> None:
    '''An unknown discovery string is a config error.'''
    config = _valid_config(tmp_path)
    config["discovery"] = "offsets"
    errors, _ = validate_config(config)
    assert any("discovery" in e for e in errors)


def test_discovery_list_with_bad_entry(tmp_path: Path) -> None:
    '''A discovery list containing a non-integer entry is a config error.'''
    config = _valid_config(tmp_path)
    config["discovery"] = [0x401000, "not_an_int"]
    errors, _ = validate_config(config)
    assert any("discovery" in e for e in errors)


def test_discovery_list_with_negative_entry(tmp_path: Path) -> None:
    '''A discovery list containing a negative entry is a config error.'''
    config = _valid_config(tmp_path)
    config["discovery"] = [0x401000, -5]
    errors, _ = validate_config(config)
    assert any("discovery" in e for e in errors)


def test_discovery_non_string_non_list(tmp_path: Path) -> None:
    '''A discovery value that is neither a string nor a list is a config error.'''
    config = _valid_config(tmp_path)
    config["discovery"] = 42
    errors, _ = validate_config(config)
    assert any("discovery" in e for e in errors)


def test_stdin_size_invalid(tmp_path: Path) -> None:
    '''A stdin_size of 0 is a config error.'''
    config = _valid_config(tmp_path)
    config["stdin_size"] = 0
    errors, _ = validate_config(config)
    assert any("stdin_size" in e for e in errors)


def test_stdin_size_optional(tmp_path: Path) -> None:
    '''stdin_size is optional; omitting it is valid.'''
    config = _valid_config(tmp_path)
    del config["stdin_size"]
    errors, _ = validate_config(config)
    assert errors == []


def test_load_libs_invalid(tmp_path: Path) -> None:
    '''A non-bool load_libs is a config error.'''
    config = _valid_config(tmp_path)
    config["load_libs"] = "yes"
    errors, _ = validate_config(config)
    assert any("load_libs" in e for e in errors)


def test_timeout_invalid(tmp_path: Path) -> None:
    '''Zero, negative, string, and bool timeouts are config errors.'''
    for bad in (0, -5, "300", True):
        config = _valid_config(tmp_path)
        config["timeout"] = bad
        errors, _ = validate_config(config)
        assert any("timeout" in e for e in errors), f"timeout={bad!r} should be invalid"


def test_timeout_float_valid(tmp_path: Path) -> None:
    '''A positive float timeout is valid.'''
    config = _valid_config(tmp_path)
    config["timeout"] = 12.5
    errors, _ = validate_config(config)
    assert errors == []


def test_max_steps_invalid(tmp_path: Path) -> None:
    '''A max_steps of 0 is a config error.'''
    config = _valid_config(tmp_path)
    config["max_steps"] = 0
    errors, _ = validate_config(config)
    assert any("max_steps" in e for e in errors)


def test_output_dir_invalid(tmp_path: Path) -> None:
    '''A non-string output_dir is a config error.'''
    config = _valid_config(tmp_path)
    config["output_dir"] = 123
    errors, _ = validate_config(config)
    assert any("output_dir" in e for e in errors)


def test_unknown_key_warns_not_errors(tmp_path: Path) -> None:
    '''An unknown config key produces a warning, not an error.'''
    config = _valid_config(tmp_path)
    config["some_future_key"] = 1
    errors, warnings = validate_config(config)
    assert errors == []
    assert any("some_future_key" in w for w in warnings)


def test_multiple_errors_accumulate(tmp_path: Path) -> None:
    '''Multiple invalid values yield multiple accumulated errors.'''
    config = _valid_config(tmp_path)
    del config["binaryfile"]
    config["arg_count"] = -3
    config["args_size"] = 0
    errors, _ = validate_config(config)
    assert len(errors) >= 3


def test_exit_code_for_config_errors() -> None:
    '''Config errors use exit code 2, distinct from runtime errors.'''
    assert EXIT_CONFIG_ERROR == 2
