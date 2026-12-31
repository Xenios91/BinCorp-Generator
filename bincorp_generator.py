'''
Tool for generating binary executables corpus for dynamic analysis
'''

from __future__ import annotations

__version__ = "0.2.0"

import argparse
import logging
import os
import sys
import warnings as _warnings
from typing import TypeGuard, TypeVar, cast

import yaml

from corpus_generator import ArgumentDetails, CorpusGenerator, Discovery, default_cores
from path_analysis import PathConfig
from sharedlib_analysis import SharedLibConfig
from socket_analysis import SocketConfig

# Process exit codes
EXIT_OK = 0
EXIT_RUNTIME_ERROR = 1
EXIT_CONFIG_ERROR = 2
EXIT_NO_PATH = 3

# Config keys that must be present in the config file
_REQUIRED_KEYS = ("binaryfile", "arg_count", "args_size", "max_offsets", "discovery")
# Every key the tool currently understands (required + optional)
_KNOWN_KEYS = _REQUIRED_KEYS + ("stdin_size", "load_libs", "timeout", "max_steps", "output_dir",
                                "socket", "sharedlib",
                                "start_addr", "end_addr", "with_args")


def get_args() -> argparse.Namespace:
    '''
    Gets cli args for this tool. Returns the parsed `argparse.Namespace`.
    '''

    parser: argparse.ArgumentParser = argparse.ArgumentParser(
        description='Generate a test corpus for binary analysis tools')
    parser.add_argument(
        '--config', type=str, required=True, help='The config yaml file to use for argument configuration')
    parser.add_argument(
        '--verbose', required=False, action='store_true',
        help='If set the tool logs at DEBUG level (angr/cle also at DEBUG); '
             'otherwise the tool logs at INFO and angr/cle at WARNING')
    parser.add_argument(
        '--output-dir', required=False, type=str, default=None,
        help='Directory to write seed files and the manifest into (default: <binary_name>_corpus next to the binary)')
    parser.add_argument(
        '--timeout', required=False, type=float, default=None,
        help='Wall-clock timeout in seconds for the symbolic exploration (default: 300)')
    parser.add_argument(
        '--max-steps', required=False, type=float, default=None,
        help='Maximum number of state steps for the symbolic exploration (default: 100000)')
    parser.add_argument(
        '--stdin-size', required=False, type=int, default=None,
        help='Size in bytes of the symbolic stdin buffer (default: 256)')
    parser.add_argument(
        '--arch', required=False, type=str, default=None,
        help="CPU architecture hint for angr (e.g. x86_64, i386, arm, armel, mipsel). "
             'Useful for raw/bare binaries where angr cannot auto-detect the architecture')
    parser.add_argument(
        '--num-finds', required=False, type=int, default=None,
        help='Cap on how many found paths to extract seeds from (default: all found paths)')
    parser.add_argument(
        '--cores', required=False, type=int, default=None,
        help='Number of CPU cores/workers to use for parallel seed extraction '
             '(default: os.cpu_count() + 1, or 2 when os.cpu_count() is unavailable)')
    parser.add_argument(
        '--socket', required=False, action='store_true',
        help='Enable socket-based analysis (equivalent to `socket: true` in the config)')
    parser.add_argument(
        '--socket-mode', required=False, type=str, default=None,
        choices=('reachability', 'symbolic'),
        help='Socket analysis mode (default: reachability)')
    parser.add_argument(
        '--socket-read-size', required=False, type=int, default=None,
        help='Size in bytes of the symbolic buffer per socket read (default: 1024)')
    parser.add_argument(
        '--sharedlib', required=False, action='store_true',
        help='Enable shared-library-based analysis (equivalent to `sharedlib: true` in the config)')
    parser.add_argument(
        '--sharedlib-mode', required=False, type=str, default=None,
        choices=('reachability', 'symbolic'),
        help='Shared-library analysis mode (default: symbolic)')
    parser.add_argument(
        '--sharedlib-arg-size', required=False, type=int, default=None,
        help='Size in bytes of the symbolic buffer per shared-library argument (default: 8)')
    parser.add_argument(
        '--sharedlib-arg-count', required=False, type=int, default=None,
        help='Number of symbolic arguments for shared-library exports (default: 6)')
    parser.add_argument(
        '--sharedlib-max-depth', required=False, type=int, default=None,
        help='Call-graph BFS depth cap for shared-library reachability (default: -1, unlimited)')
    parser.add_argument(
        '--start-addr', required=False, type=str, default=None,
        help='Starting address for path generation (hex 0x... or decimal). '
             'Must be provided together with --end-addr')
    parser.add_argument(
        '--end-addr', required=False, type=str, default=None,
        help='Ending address for path generation (hex 0x... or decimal). '
             'Must be provided together with --start-addr')
    parser.add_argument(
        '--with-args', required=False, action='store_true',
        help='Seed the start state with symbolic arguments for a non-entry start '
             'address (path mode only)')
    parser.add_argument(
        '--no-progress', required=False, action='store_true',
        help='Disable all progress bars (tqdm and angr\'s built-in exploration '
             'progress bar); milestone log lines are still printed')
    parser.add_argument(
        '--version', action='version', version=f"%(prog)s {__version__}")

    args: argparse.Namespace = parser.parse_args()
    return args


def setup_logging(verbose: bool) -> None:
    '''
    Configures the root logger (StreamHandler to stdout) and the tool/angr/cle/
    claripy loggers symmetrically:

    verbose     -> tool logger DEBUG, angr DEBUG, cle DEBUG, claripy DEBUG
    non-verbose -> tool logger INFO,  angr WARNING, cle WARNING, claripy WARNING
    '''
    root = logging.getLogger()
    root.setLevel(logging.DEBUG)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(levelname)-8s %(name)s: %(message)s"))
    root.handlers = [handler]

    logging.getLogger(__name__).setLevel(logging.DEBUG if verbose else logging.INFO)

    angr_level = logging.DEBUG if verbose else logging.WARNING
    logging.getLogger("angr").setLevel(angr_level)
    logging.getLogger("cle").setLevel(angr_level)
    # claripy is angr's solver backend and logs under its own top-level name;
    # without this it inherits the root DEBUG level and floods non-verbose runs.
    logging.getLogger("claripy").setLevel(angr_level)


def read_config(config_file_name: str) -> dict[str, object]:
    '''
    Opens the binary objects config file to read in details on how to parse it.
    Returns the parsed YAML as a dict. Raises `ValueError` when the file
    does not contain a YAML mapping.
    '''
    with open(config_file_name, encoding='utf-8') as config_file:
        yaml_contents = yaml.safe_load(config_file)
        if not isinstance(yaml_contents, dict):
            raise ValueError(f"Config file {config_file_name} did not contain a valid YAML mapping")
        return yaml_contents


def _is_int(value: object) -> TypeGuard[int]:
    '''
    True for real ints. bool is excluded even though it subclasses int, so
    that e.g. `arg_count: true` is rejected.
    '''
    return isinstance(value, int) and not isinstance(value, bool)


def validate_config(config: dict[str, object]) -> tuple[list[str], list[str]]:
    '''
    Validates the parsed config mapping.

    Returns a tuple of (errors, warnings). A non-empty errors list means the
    config is invalid and the tool must exit with the config error code (2).
    Warnings (e.g. unknown keys) are non-fatal so the tool stays
    forward-compatible with future config keys.
    '''
    errors: list[str] = []
    warnings: list[str] = []

    for key in config:
        if key not in _KNOWN_KEYS:
            warnings.append(f"unknown config key '{key}' (ignored)")

    # -- required keys ------------------------------------------------------
    if "binaryfile" not in config:
        errors.append("config is missing the required key 'binaryfile'")
    else:
        binaryfile = config["binaryfile"]
        if not isinstance(binaryfile, str) or not binaryfile.strip():
            errors.append("'binaryfile' must be a non-empty string")
        elif not os.path.isfile(binaryfile):
            errors.append(
                f"'binaryfile' does not exist: {binaryfile} (check the path; "
                f"relative paths are resolved from the current working directory)")

    if "arg_count" not in config:
        errors.append("config is missing the required key 'arg_count'")
    elif not _is_int(config["arg_count"]) or config["arg_count"] < 0:
        errors.append("'arg_count' must be an integer >= 0")

    if "args_size" not in config:
        errors.append("config is missing the required key 'args_size'")
    elif not _is_int(config["args_size"]) or config["args_size"] <= 0:
        errors.append("'args_size' must be an integer > 0 (bytes)")

    if "max_offsets" not in config:
        errors.append("config is missing the required key 'max_offsets'")
    elif not _is_int(config["max_offsets"]) or config["max_offsets"] < -1:
        errors.append("'max_offsets' must be an integer >= -1 "
                      "(-1 or 0 mean unlimited, otherwise a cap >= 1)")

    if "discovery" not in config:
        errors.append("config is missing the required key 'discovery'")
    else:
        discovery = config["discovery"]
        if isinstance(discovery, str):
            if discovery not in ("function", "basic_block"):
                errors.append("'discovery' must be 'function', 'basic_block', or a list of integer offsets")
        elif isinstance(discovery, list):
            for index, entry in enumerate(discovery):
                if not _is_int(entry) or entry < 0:
                    errors.append(f"'discovery' list entry {index} must be an integer >= 0 (got {entry!r})")
        else:
            errors.append("'discovery' must be 'function', 'basic_block', or a list of integer offsets")

    # -- optional keys ------------------------------------------------------
    if "stdin_size" in config:
        value = config["stdin_size"]
        if not _is_int(value) or value <= 0:
            errors.append("'stdin_size' must be an integer > 0 (bytes)")

    if "load_libs" in config:
        if not isinstance(config["load_libs"], bool):
            errors.append("'load_libs' must be a boolean")

    if "timeout" in config:
        value = config["timeout"]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            errors.append("'timeout' must be a number > 0 (seconds)")

    if "max_steps" in config:
        value = config["max_steps"]
        if not _is_int(value) or value <= 0:
            errors.append("'max_steps' must be an integer > 0")

    if "output_dir" in config:
        value = config["output_dir"]
        if value is not None and not isinstance(value, str):
            errors.append("'output_dir' must be a string or null")

    if "socket" in config:
        socket_value = config["socket"]
        if socket_value is not None and not isinstance(socket_value, (bool, dict)):
            errors.append("'socket' must be a boolean or a mapping")
        else:
            with _warnings.catch_warnings(record=True) as caught_warnings:
                _warnings.simplefilter("always")
                try:
                    SocketConfig.from_config_dict(socket_value)
                except ValueError as e:
                    errors.append(str(e))
            for caught in caught_warnings:
                warnings.append(str(caught.message))

    if "sharedlib" in config:
        sharedlib_value = config["sharedlib"]
        if sharedlib_value is not None and not isinstance(sharedlib_value, (bool, dict)):
            errors.append("'sharedlib' must be a boolean or a mapping")
        else:
            with _warnings.catch_warnings(record=True) as caught_warnings:
                _warnings.simplefilter("always")
                try:
                    SharedLibConfig.from_config_dict(sharedlib_value)
                except ValueError as e:
                    errors.append(str(e))
            for caught in caught_warnings:
                warnings.append(str(caught.message))

    # -- path mode (start_addr / end_addr / with_args) -----------------------
    # These are top-level config keys (not nested under a mapping). Build a
    # sub-dict from whichever are present and normalize it via PathConfig.
    path_subdict: dict[str, object] = {}
    for key in ("start_addr", "end_addr", "with_args"):
        if key in config and config[key] is not None:
            path_subdict[key] = config[key]
    if "with_args" in path_subdict and not isinstance(path_subdict["with_args"], bool):
        # Report the type error up front so a lone non-bool with_args (with no
        # addresses) is caught; drop it so PathConfig does not double-report.
        errors.append("'with_args' must be a boolean")
        del path_subdict["with_args"]
    if path_subdict:
        with _warnings.catch_warnings(record=True) as caught_warnings:
            _warnings.simplefilter("always")
            try:
                PathConfig.from_config_dict(path_subdict)
            except ValueError as e:
                errors.append(str(e))
        for caught in caught_warnings:
            warnings.append(str(caught.message))

    # path mode is mutually exclusive with socket and sharedlib modes: at most
    # one mode may be enabled in a single run.
    path_enabled = "start_addr" in config and "end_addr" in config
    if path_enabled and _mode_enabled(config.get("socket")):
        errors.append("path mode (start_addr/end_addr) and socket mode are mutually exclusive")
    if path_enabled and _mode_enabled(config.get("sharedlib")):
        errors.append("path mode (start_addr/end_addr) and sharedlib mode are mutually exclusive")

    # socket and sharedlib modes are mutually exclusive with each other: at most
    # one may be enabled in a single run.
    if _mode_enabled(config.get("socket")) and _mode_enabled(config.get("sharedlib")):
        errors.append("socket and sharedlib modes are mutually exclusive")

    return errors, warnings


def _mode_enabled(value: object) -> bool:
    '''
    True when a `socket`/`sharedlib` config value resolves to an enabled mode.

    `None` / `False` / a mapping with `enabled: False` are disabled; `True`
    and any mapping without an explicit `enabled: False` are enabled. Invalid
    values are treated as disabled here (they are reported as errors by
    `validate_config` independently).
    '''
    if value is None or value is False:
        return False
    if value is True:
        return True
    if isinstance(value, dict):
        return value.get("enabled", True) is True
    return False


def _resolve_socket_config(args: argparse.Namespace, config: dict[str, object]) -> SocketConfig | None:
    '''
    Resolves the effective socket config using CLI > config > default
    precedence:
      - `--socket` forces socket mode on with fully-defaulted settings
      - otherwise the config `socket` value (bool or mapping) is normalized
      - `--socket-mode` / `--socket-read-size` override the corresponding
        fields when provided

    Returns a `SocketConfig`, or `None` when socket mode is disabled.
    '''
    socket_config: SocketConfig | None = None
    if args.socket:
        socket_config = SocketConfig()
    else:
        socket_value = config.get("socket")
        if socket_value is not None:
            # Warnings were already surfaced by validate_config; don't repeat them
            with _warnings.catch_warnings():
                _warnings.simplefilter("ignore")
                socket_config = SocketConfig.from_config_dict(socket_value)

    if socket_config is None or not socket_config.enabled:
        return None

    if args.socket_mode is not None:
        socket_config.mode = args.socket_mode
    if args.socket_read_size is not None:
        socket_config.read_size = args.socket_read_size
    return socket_config


def _resolve_sharedlib_config(args: argparse.Namespace, config: dict[str, object]) -> SharedLibConfig | None:
    '''
    Resolves the effective shared-library config using CLI > config > default
    precedence:
      - `--sharedlib` forces sharedlib mode on with fully-defaulted settings
      - otherwise the config `sharedlib` value (bool or mapping) is normalized
      - `--sharedlib-mode` / `--sharedlib-arg-size` / `--sharedlib-arg-count` /
        `--sharedlib-max-depth` override the corresponding fields when provided

    Returns a `SharedLibConfig`, or `None` when sharedlib mode is disabled.
    '''
    sharedlib_config: SharedLibConfig | None = None
    if args.sharedlib:
        sharedlib_config = SharedLibConfig()
    else:
        sharedlib_value = config.get("sharedlib")
        if sharedlib_value is not None:
            # Warnings were already surfaced by validate_config; don't repeat them
            with _warnings.catch_warnings():
                _warnings.simplefilter("ignore")
                sharedlib_config = SharedLibConfig.from_config_dict(sharedlib_value)

    if sharedlib_config is None or not sharedlib_config.enabled:
        return None

    if args.sharedlib_mode is not None:
        sharedlib_config.mode = args.sharedlib_mode
    if args.sharedlib_arg_size is not None:
        sharedlib_config.arg_size = args.sharedlib_arg_size
    if args.sharedlib_arg_count is not None:
        sharedlib_config.arg_count = args.sharedlib_arg_count
    if args.sharedlib_max_depth is not None:
        sharedlib_config.max_depth = args.sharedlib_max_depth
    return sharedlib_config


def _parse_addr(value: str) -> int:
    '''
    Parses a CLI-provided address string (hex 0x... or decimal) into a
    non-negative int. Raises `ValueError` for invalid input.
    '''
    if not isinstance(value, str):
        raise ValueError(f"address must be a string, got {type(value).__name__}")
    text = value.strip()
    if not text:
        raise ValueError("address must be a non-empty string")
    try:
        addr = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
    except ValueError:
        raise ValueError(f"invalid address: {value!r} (expected hex 0x... or decimal)") from None
    if addr < 0:
        raise ValueError(f"address must be non-negative, got {value!r}")
    return addr


def _resolve_path_config(args: argparse.Namespace, config: dict[str, object]) -> PathConfig | None:
    '''
    Resolves the effective path config using CLI > config > default precedence:
      - if either `--start-addr` or `--end-addr` is provided, both must be and
        the CLI values win (config addresses are ignored)
      - otherwise the config `start_addr` / `end_addr` / `with_args` keys are
        normalized via `PathConfig.from_config_dict`

    Returns a `PathConfig`, or `None` when path mode is disabled. Raises
    `ValueError` when only one CLI address is provided.
    '''
    cli_start = getattr(args, "start_addr", None)
    cli_end = getattr(args, "end_addr", None)
    cli_with_args = getattr(args, "with_args", False)

    if cli_start is not None or cli_end is not None:
        if cli_start is None or cli_end is None:
            missing = "end-addr" if cli_start is not None else "start-addr"
            raise ValueError(
                f"--start-addr and --end-addr must be provided together "
                f"(missing --{missing})")
        return PathConfig(
            start_addr=_parse_addr(cli_start),
            end_addr=_parse_addr(cli_end),
            with_args=cli_with_args)

    path_subdict: dict[str, object] = {}
    for key in ("start_addr", "end_addr", "with_args"):
        if key in config and config[key] is not None:
            path_subdict[key] = config[key]
    if not path_subdict:
        return None
    # Warnings were already surfaced by validate_config; don't repeat them
    with _warnings.catch_warnings():
        _warnings.simplefilter("ignore")
        return PathConfig.from_config_dict(path_subdict)


def _print_logo() -> None:
    '''
    Prints the ASCII-art banner for the tool.
    '''
    logo = """  ____  _        _____                        _____                           _
  |  _ \\(_)      / ____|                      / ____|                         | |
  | |_) |_ _ __ | |     ___  _ __ _ __ ______| |  __  ___ _ __   ___ _ __ __ _| |_ ___  _ __
  |  _ <| | '_ \\| |    / _ \\| '__| '_ \\______| | |_ |/ _ \\ '_ \\ / _ \\ '__/ _` | __/ _ \\| '__|
  | |_) | | | | | |___| (_) | |  | |_) |     | |__| |  __/ | | |  __/ | | (_| | || (_) | |
  |____/|_|_| |_|\\_____\\___/|_|  | .__/       \\_____|\\___|_| |_|\\___|_|  \\__,_|\\__\\___/|_|
                                  | |
                                  |_|
"""
    print(logo)


def _run(args: argparse.Namespace) -> int:
    '''
    Loads and validates the config, then runs the corpus generator.
    Returns the process exit code.
    '''
    logger = logging.getLogger(__name__)

    config_file_name: str = args.config
    logger.info("Loading config from %s...", config_file_name)
    try:
        config: dict[str, object] = read_config(config_file_name)
    except FileNotFoundError:
        logger.error(
            "config file not found: %s (check the path; relative paths are "
            "resolved from the current working directory)", config_file_name)
        return EXIT_CONFIG_ERROR
    except (OSError, yaml.YAMLError, ValueError) as e:
        logger.error("could not read config file %s: %s", config_file_name, e)
        return EXIT_CONFIG_ERROR

    errors, warnings = validate_config(config)
    for warning in warnings:
        logger.warning(warning)
    if errors:
        for error in errors:
            logger.error(error)
        return EXIT_CONFIG_ERROR

    # CLI flags override config values when provided
    _T = TypeVar("_T")

    def _opt(cli_value: _T | None, config_key: str, default: _T) -> _T:
        if cli_value is not None:
            return cli_value
        if config_key in config and config[config_key] is not None:
            return cast(_T, config[config_key])
        return default

    arg_count: int = cast(int, config["arg_count"])
    args_size: int = cast(int, config["args_size"])
    args_list: list[ArgumentDetails] = [
        # Unique names so each argument is a distinct symbolic variable
        ArgumentDetails(args_size, f"arg{i}") for i in range(arg_count)
    ]

    filename: str = cast(str, config["binaryfile"])
    discovery: Discovery = cast("Discovery", config["discovery"])
    max_offsets: int = cast(int, config["max_offsets"])
    stdin_size: int = _opt(args.stdin_size, "stdin_size", 256)
    load_libs: bool = _opt(None, "load_libs", True)
    timeout: int | float = _opt(args.timeout, "timeout", 300)
    max_steps: int | float = _opt(args.max_steps, "max_steps", 100000)
    output_dir: str | None = _opt(args.output_dir, "output_dir", None)
    socket_config = _resolve_socket_config(args, config)
    sharedlib_config = _resolve_sharedlib_config(args, config)

    # socket and sharedlib modes are mutually exclusive; the check here also
    # covers the case where both are forced on via CLI flags.
    if socket_config is not None and sharedlib_config is not None:
        logger.error("socket and sharedlib modes are mutually exclusive")
        return EXIT_CONFIG_ERROR

    try:
        path_config = _resolve_path_config(args, config)
    except ValueError as e:
        logger.error("invalid path config: %s", e)
        return EXIT_CONFIG_ERROR

    # Path mode is mutually exclusive with socket and sharedlib modes. This
    # check also covers the case where the modes are forced on via CLI flags,
    # which validate_config cannot see (it only inspects config-file values).
    if path_config is not None and socket_config is not None:
        logger.error("path mode (start_addr/end_addr) and socket mode are mutually exclusive")
        return EXIT_CONFIG_ERROR
    if path_config is not None and sharedlib_config is not None:
        logger.error("path mode (start_addr/end_addr) and sharedlib mode are mutually exclusive")
        return EXIT_CONFIG_ERROR

    # Validate the effective CLI overrides before constructing the generator.
    # The config-file equivalents are validated by validate_config, but the CLI
    # values bypass that path, so they are checked here with the same rules.
    for flag, value in (
        ("--stdin-size", stdin_size),
        ("--socket-read-size",
         socket_config.read_size if socket_config is not None else None),
        ("--sharedlib-arg-size",
         sharedlib_config.arg_size if sharedlib_config is not None else None),
    ):
        if value is not None and (not _is_int(value) or value <= 0):
            logger.error("%s must be a positive integer, got %r", flag, value)
            return EXIT_CONFIG_ERROR

    for flag, value in (
        ("--num-finds", args.num_finds),
        ("--sharedlib-max-depth",
         sharedlib_config.max_depth if sharedlib_config is not None else None),
    ):
        if value is not None and (not _is_int(value) or value < -1):
            logger.error("%s must be an integer >= -1 (-1 or 0 mean unlimited), "
                         "got %r", flag, value)
            return EXIT_CONFIG_ERROR

    if args.cores is not None and (not _is_int(args.cores) or args.cores < 1):
        logger.error("--cores must be an integer >= 1, got %r", args.cores)
        return EXIT_CONFIG_ERROR

    # Number of workers for the parallel seed-extraction phase. Falls back to
    # the platform default (os.cpu_count() + 1, or 2 when unavailable) when
    # the flag is not given.
    cores = args.cores if args.cores is not None else default_cores()

    for flag, num in (
        ("--timeout", timeout),
        ("--max-steps", max_steps),
    ):
        if num is not None and (isinstance(num, bool)
                                or not isinstance(num, (int, float))
                                or num <= 0):
            logger.error("%s must be a number > 0, got %r", flag, num)
            return EXIT_CONFIG_ERROR

    if path_config is not None:
        mode_name = "path"
    elif socket_config is not None:
        mode_name = f"socket:{socket_config.mode}"
    elif sharedlib_config is not None:
        mode_name = f"sharedlib:{sharedlib_config.mode}"
    else:
        mode_name = "standard"
    logger.info(
        "Config loaded: binary=%s, mode=%s, discovery=%r, max_offsets=%d, "
        "timeout=%ss, max_steps=%d, output_dir=%s",
        filename, mode_name, discovery, max_offsets, timeout, max_steps,
        output_dir)

    try:
        generator: CorpusGenerator = CorpusGenerator(
            filename, args_list, max_offsets, discovery,
            stdin_size=stdin_size, load_libs=load_libs,
            timeout=cast(int, timeout), max_steps=cast(int, max_steps),
            output_dir=output_dir,
            arch=args.arch, num_finds=args.num_finds,
            cores=cores,
            socket_config=socket_config,
            sharedlib_config=sharedlib_config,
            path_config=path_config,
            show_progress=not getattr(args, "no_progress", False))
        result = generator.generate_corpus()
    except Exception as e:
        if args.verbose:
            logger.error("failed to analyze binary %s: %s", filename, e, exc_info=True)
        else:
            logger.error("failed to analyze binary %s: %s "
                         "(re-run with --verbose for the full traceback)",
                         filename, e)
        return EXIT_RUNTIME_ERROR

    if result is not None and not result.reached:
        logger.warning(
            "no path found between the configured start and end addresses "
            "(exit code %d)", EXIT_NO_PATH)
        return EXIT_NO_PATH

    return EXIT_OK


def start() -> int:
    '''
    Initiates the program. Returns the process exit code.
    '''
    args: argparse.Namespace = get_args()
    setup_logging(args.verbose)
    logger = logging.getLogger(__name__)
    _print_logo()

    try:
        return _run(args)
    except Exception as e:
        # Last-resort guard: never leak a raw traceback unless asked for
        if args.verbose:
            logger.error("unexpected error: %s", e, exc_info=True)
        else:
            logger.error("unexpected error: %s", e)
        return EXIT_RUNTIME_ERROR


def main() -> None:
    '''
    Console entry point (used by the bincorp-generator script).
    '''
    sys.exit(start())


if __name__ == "__main__":
    main()
