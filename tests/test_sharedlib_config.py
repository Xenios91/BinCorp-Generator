'''
Tests for the shared-library config surface:
  - SharedLibConfig.from_config_dict normalizer (bool sugar + mapping form)
  - validate_config handling of the `sharedlib` key (errors / warnings)
  - mutual exclusion between `socket` and `sharedlib` modes
  - CLI flag interaction (--sharedlib, --sharedlib-mode, --sharedlib-arg-size,
    --sharedlib-arg-count, --sharedlib-max-depth)

These tests import bincorp_generator and sharedlib_analysis, which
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
    _resolve_sharedlib_config,
    validate_config,
)
from sharedlib_analysis import SharedLibConfig  # noqa: E402


def _valid_config(tmp_path: Path) -> dict[str, object]:
    '''
    Returns a fully valid config mapping (no socket/sharedlib key). The
    binaryfile is a real file created in tmp_path so the existence check
    passes.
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


def _cli_args(sharedlib: bool = False, sharedlib_mode: str | None = None,
              sharedlib_arg_size: int | None = None,
              sharedlib_arg_count: int | None = None,
              sharedlib_max_depth: int | None = None) -> argparse.Namespace:
    '''
    Minimal CLI namespace matching the sharedlib-related flags from get_args().
    '''
    return argparse.Namespace(
        sharedlib=sharedlib,
        sharedlib_mode=sharedlib_mode,
        sharedlib_arg_size=sharedlib_arg_size,
        sharedlib_arg_count=sharedlib_arg_count,
        sharedlib_max_depth=sharedlib_max_depth,
    )


# ---------------------------------------------------------------------------
# from_config_dict: boolean sugar
# ---------------------------------------------------------------------------

def test_from_config_dict_true_gives_defaulted_enabled_config() -> None:
    '''sharedlib: true gives a defaulted, enabled SharedLibConfig.'''
    cfg = SharedLibConfig.from_config_dict(True)
    assert isinstance(cfg, SharedLibConfig)
    assert cfg.enabled is True
    assert cfg.mode == "symbolic"
    assert cfg.arg_size == 8
    assert cfg.arg_count == 6
    assert cfg.max_depth == -1


def test_from_config_dict_false_and_none_give_none() -> None:
    '''False and None normalize to None.'''
    assert SharedLibConfig.from_config_dict(False) is None
    assert SharedLibConfig.from_config_dict(None) is None


def test_from_config_dict_non_bool_non_mapping_raises() -> None:
    '''A non-bool, non-mapping value raises ValueError.'''
    for bad in ("sharedlib", 42, 1.5, ["symbolic"]):
        try:
            SharedLibConfig.from_config_dict(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"{bad!r} should raise ValueError")


# ---------------------------------------------------------------------------
# from_config_dict: mapping form
# ---------------------------------------------------------------------------

def test_from_config_dict_full_mapping() -> None:
    '''A full sharedlib mapping is parsed into the config.'''
    cfg = SharedLibConfig.from_config_dict({
        "enabled": True,
        "mode": "reachability",
        "arg_size": 16,
        "arg_count": 4,
        "max_depth": 3,
    })
    assert isinstance(cfg, SharedLibConfig)
    assert cfg.enabled is True
    assert cfg.mode == "reachability"
    assert cfg.arg_size == 16
    assert cfg.arg_count == 4
    assert cfg.max_depth == 3


def test_from_config_dict_mapping_defaults_enabled_true() -> None:
    '''A mapping without enabled defaults to enabled=True.'''
    cfg = SharedLibConfig.from_config_dict({"arg_size": 16})
    assert isinstance(cfg, SharedLibConfig)
    assert cfg.enabled is True
    assert cfg.arg_size == 16


def test_from_config_dict_explicit_enabled_false() -> None:
    '''An explicit enabled: False yields a disabled config, not None.'''
    cfg = SharedLibConfig.from_config_dict({"enabled": False})
    assert cfg is not None
    assert cfg.enabled is False


def test_from_config_dict_bad_mode() -> None:
    '''An invalid mode raises ValueError.'''
    for bad in ("fuzzy", "SYMBOLIC", 1, None):
        try:
            SharedLibConfig.from_config_dict({"mode": bad})
        except ValueError:
            pass
        else:
            raise AssertionError(f"mode={bad!r} should raise ValueError")


def test_from_config_dict_bad_arg_size() -> None:
    '''An invalid arg_size raises ValueError.'''
    for bad in (0, -1, "8", True):
        try:
            SharedLibConfig.from_config_dict({"arg_size": bad})
        except ValueError:
            pass
        else:
            raise AssertionError(f"arg_size={bad!r} should raise ValueError")


def test_from_config_dict_bad_arg_count() -> None:
    '''An invalid arg_count raises ValueError.'''
    for bad in (0, -1, "6", True):
        try:
            SharedLibConfig.from_config_dict({"arg_count": bad})
        except ValueError:
            pass
        else:
            raise AssertionError(f"arg_count={bad!r} should raise ValueError")


def test_from_config_dict_bad_max_depth() -> None:
    '''An invalid max_depth raises ValueError.'''
    for bad in (-2, "3", True):
        try:
            SharedLibConfig.from_config_dict({"max_depth": bad})
        except ValueError:
            pass
        else:
            raise AssertionError(f"max_depth={bad!r} should raise ValueError")


def test_from_config_dict_max_depth_bounds_valid() -> None:
    '''max_depth values -1 (unlimited), 0, and positive are valid.'''
    cfg = SharedLibConfig.from_config_dict({"max_depth": -1})
    assert cfg is not None and cfg.max_depth == -1
    cfg = SharedLibConfig.from_config_dict({"max_depth": 0})
    assert cfg is not None and cfg.max_depth == 0
    cfg = SharedLibConfig.from_config_dict({"max_depth": 5})
    assert cfg is not None and cfg.max_depth == 5


def test_from_config_dict_bad_enabled() -> None:
    '''A non-bool enabled raises ValueError.'''
    for bad in ("yes", 1, 0):
        try:
            SharedLibConfig.from_config_dict({"enabled": bad})
        except ValueError:
            pass
        else:
            raise AssertionError(f"enabled={bad!r} should raise ValueError")


def test_from_config_dict_unknown_subkey_warns_not_raises() -> None:
    '''An unknown subkey warns but still builds the config.'''
    import warnings
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        cfg = SharedLibConfig.from_config_dict({"some_future_key": 1})
    assert cfg is not None
    assert any("some_future_key" in str(w.message) for w in caught)


# ---------------------------------------------------------------------------
# validate_config: sharedlib key
# ---------------------------------------------------------------------------

def test_sharedlib_key_missing_is_valid(tmp_path: Path) -> None:
    '''No sharedlib key in the config is valid.'''
    errors, warnings = validate_config(_valid_config(tmp_path))
    assert errors == []
    assert warnings == []


def test_sharedlib_true_valid(tmp_path: Path) -> None:
    '''sharedlib: true is valid.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = True
    errors, warnings = validate_config(config)
    assert errors == []
    assert warnings == []


def test_sharedlib_false_valid(tmp_path: Path) -> None:
    '''sharedlib: false is valid.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = False
    errors, warnings = validate_config(config)
    assert errors == []
    assert warnings == []


def test_sharedlib_null_valid(tmp_path: Path) -> None:
    '''sharedlib: null is valid.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = None
    errors, warnings = validate_config(config)
    assert errors == []
    assert warnings == []


def test_sharedlib_full_mapping_valid(tmp_path: Path) -> None:
    '''A full sharedlib mapping with valid values has no errors.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = {
        "enabled": True,
        "mode": "symbolic",
        "arg_size": 8,
        "arg_count": 6,
        "max_depth": -1,
    }
    errors, warnings = validate_config(config)
    assert errors == []
    assert warnings == []


def test_sharedlib_mapping_without_enabled_valid(tmp_path: Path) -> None:
    '''A sharedlib mapping without enabled is valid.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = {"arg_size": 16}
    errors, warnings = validate_config(config)
    assert errors == []
    assert warnings == []


def test_sharedlib_not_bool_or_mapping(tmp_path: Path) -> None:
    '''A sharedlib value that is neither bool nor mapping is an error.'''
    for bad in ("true", 42, ["symbolic"], 1.5):
        config = _valid_config(tmp_path)
        config["sharedlib"] = bad
        errors, _ = validate_config(config)
        assert any("sharedlib" in e for e in errors), f"sharedlib={bad!r} should be invalid"


def test_sharedlib_invalid_subvalues_are_config_errors(tmp_path: Path) -> None:
    '''Each invalid sharedlib subvalue produces a config error.'''
    cases = {
        "bad mode": {"mode": "fuzzy"},
        "arg_size zero": {"arg_size": 0},
        "arg_size negative": {"arg_size": -5},
        "arg_size non-int": {"arg_size": "8"},
        "arg_count zero": {"arg_count": 0},
        "arg_count negative": {"arg_count": -1},
        "arg_count non-int": {"arg_count": "6"},
        "max_depth below -1": {"max_depth": -2},
        "max_depth non-int": {"max_depth": "3"},
        "bad enabled": {"enabled": "yes"},
    }
    for name, sharedlib_value in cases.items():
        config = _valid_config(tmp_path)
        config["sharedlib"] = sharedlib_value
        errors, _ = validate_config(config)
        assert errors, f"{name}: expected a config error, got none"
        assert any("sharedlib" in e for e in errors), f"{name}: error should mention 'sharedlib'"


def test_sharedlib_unknown_subkey_warns_not_errors(tmp_path: Path) -> None:
    '''An unknown sharedlib subkey warns but does not error.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = {"some_future_key": 1}
    errors, warnings = validate_config(config)
    assert errors == []
    assert any("some_future_key" in w for w in warnings)


def test_sharedlib_error_uses_config_exit_code() -> None:
    '''Config errors use exit code 2, distinct from runtime errors.'''
    # Config errors must use exit code 2, distinct from runtime errors
    assert EXIT_CONFIG_ERROR == 2


# ---------------------------------------------------------------------------
# mutual exclusion: socket and sharedlib cannot both be enabled
# ---------------------------------------------------------------------------

def test_socket_and_sharedlib_both_enabled_is_error(tmp_path: Path) -> None:
    '''Socket and sharedlib modes together are mutually exclusive.'''
    config = _valid_config(tmp_path)
    config["socket"] = True
    config["sharedlib"] = True
    errors, _ = validate_config(config)
    assert any("socket and sharedlib modes are mutually exclusive" in e for e in errors)


def test_socket_enabled_and_sharedlib_mapping_enabled_is_error(tmp_path: Path) -> None:
    '''An enabled socket mapping and an enabled sharedlib mapping are mutually exclusive.'''
    config = _valid_config(tmp_path)
    config["socket"] = {"enabled": True}
    config["sharedlib"] = {"enabled": True}
    errors, _ = validate_config(config)
    assert any("mutually exclusive" in e for e in errors)


def test_socket_true_and_sharedlib_false_is_valid(tmp_path: Path) -> None:
    '''socket: true with sharedlib: false is valid.'''
    config = _valid_config(tmp_path)
    config["socket"] = True
    config["sharedlib"] = False
    errors, _ = validate_config(config)
    assert errors == []


def test_socket_false_and_sharedlib_true_is_valid(tmp_path: Path) -> None:
    '''socket: false with sharedlib: true is valid.'''
    config = _valid_config(tmp_path)
    config["socket"] = False
    config["sharedlib"] = True
    errors, _ = validate_config(config)
    assert errors == []


def test_socket_enabled_false_and_sharedlib_enabled_false_is_valid(tmp_path: Path) -> None:
    '''Both modes explicitly disabled is valid.'''
    config = _valid_config(tmp_path)
    config["socket"] = {"enabled": False}
    config["sharedlib"] = {"enabled": False}
    errors, _ = validate_config(config)
    assert errors == []


def test_socket_only_enabled_is_valid(tmp_path: Path) -> None:
    '''Socket mode without sharedlib mode is valid.'''
    config = _valid_config(tmp_path)
    config["socket"] = True
    errors, _ = validate_config(config)
    assert errors == []


def test_sharedlib_only_enabled_is_valid(tmp_path: Path) -> None:
    '''Sharedlib mode without socket mode is valid.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = True
    errors, _ = validate_config(config)
    assert errors == []


# ---------------------------------------------------------------------------
# CLI flag interaction (_resolve_sharedlib_config)
# ---------------------------------------------------------------------------

def test_resolve_no_sharedlib_anywhere_gives_none(tmp_path: Path) -> None:
    '''No sharedlib flags or config keys resolve to None.'''
    config = _valid_config(tmp_path)
    assert _resolve_sharedlib_config(_cli_args(), config) is None


def test_resolve_config_true_enables_defaults(tmp_path: Path) -> None:
    '''sharedlib: true in the config enables sharedlib mode with defaults.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = True
    cfg = _resolve_sharedlib_config(_cli_args(), config)
    assert isinstance(cfg, SharedLibConfig)
    assert cfg.enabled is True
    assert cfg.arg_size == 8
    assert cfg.arg_count == 6
    assert cfg.max_depth == -1
    assert cfg.mode == "symbolic"


def test_resolve_config_false_gives_none(tmp_path: Path) -> None:
    '''sharedlib: false in the config resolves to None.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = False
    assert _resolve_sharedlib_config(_cli_args(), config) is None


def test_resolve_config_enabled_false_gives_none(tmp_path: Path) -> None:
    '''sharedlib: {enabled: false} in the config resolves to None.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = {"enabled": False, "arg_size": 16}
    assert _resolve_sharedlib_config(_cli_args(), config) is None


def test_resolve_cli_sharedlib_forces_enabled(tmp_path: Path) -> None:
    '''The --sharedlib CLI flag enables sharedlib mode with defaults.'''
    config = _valid_config(tmp_path)
    cfg = _resolve_sharedlib_config(_cli_args(sharedlib=True), config)
    assert isinstance(cfg, SharedLibConfig)
    assert cfg.enabled is True


def test_resolve_cli_sharedlib_forces_enabled_over_config_false(tmp_path: Path) -> None:
    '''The --sharedlib CLI flag forces sharedlib mode on even when the config says false.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = False
    cfg = _resolve_sharedlib_config(_cli_args(sharedlib=True), config)
    assert isinstance(cfg, SharedLibConfig)
    assert cfg.enabled is True


def test_resolve_cli_sharedlib_mode_override(tmp_path: Path) -> None:
    '''The --sharedlib-mode CLI flag overrides the config-file mode.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = {"mode": "symbolic"}
    cfg = _resolve_sharedlib_config(_cli_args(sharedlib_mode="reachability"), config)
    assert cfg is not None
    assert cfg.mode == "reachability"


def test_resolve_cli_sharedlib_arg_size_override(tmp_path: Path) -> None:
    '''The sharedlib arg-size CLI flag overrides the config-file arg_size.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = {"arg_size": 8}
    cfg = _resolve_sharedlib_config(_cli_args(sharedlib_arg_size=16), config)
    assert cfg is not None
    assert cfg.arg_size == 16


def test_resolve_cli_sharedlib_arg_count_override(tmp_path: Path) -> None:
    '''The sharedlib arg-count CLI flag overrides the config-file arg_count.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = {"arg_count": 6}
    cfg = _resolve_sharedlib_config(_cli_args(sharedlib_arg_count=4), config)
    assert cfg is not None
    assert cfg.arg_count == 4


def test_resolve_cli_sharedlib_max_depth_override(tmp_path: Path) -> None:
    '''The sharedlib max-depth CLI flag overrides the config-file max_depth.'''
    config = _valid_config(tmp_path)
    config["sharedlib"] = {"max_depth": -1}
    cfg = _resolve_sharedlib_config(_cli_args(sharedlib_max_depth=3), config)
    assert cfg is not None
    assert cfg.max_depth == 3


def test_resolve_cli_overrides_apply_to_cli_enabled_sharedlib(tmp_path: Path) -> None:
    '''All CLI overrides apply to a CLI-enabled sharedlib.'''
    config = _valid_config(tmp_path)
    cfg = _resolve_sharedlib_config(
        _cli_args(sharedlib=True, sharedlib_mode="reachability",
                  sharedlib_arg_size=16, sharedlib_arg_count=4,
                  sharedlib_max_depth=2), config)
    assert cfg is not None
    assert cfg.enabled is True
    assert cfg.mode == "reachability"
    assert cfg.arg_size == 16
    assert cfg.arg_count == 4
    assert cfg.max_depth == 2


def test_resolve_cli_flags_without_sharedlib_enabled_do_nothing(tmp_path: Path) -> None:
    '''Sharedlib CLI flags alone (no --sharedlib, no config) resolve to None.'''
    config = _valid_config(tmp_path)
    result = _resolve_sharedlib_config(
        _cli_args(sharedlib_mode="reachability", sharedlib_arg_size=16), config)
    assert result is None
