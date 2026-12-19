'''
Tool for generating binary executables corpus for dynamic analysis
'''

import argparse
import logging
import os
import sys
import warnings as _warnings
from typing import Optional

import yaml

from corpus_generator import ArgumentDetails, CorpusGenerator
from socket_analysis import SocketConfig

# Process exit codes
EXIT_OK = 0
EXIT_RUNTIME_ERROR = 1
EXIT_CONFIG_ERROR = 2

# Config keys that must be present in the config file
_REQUIRED_KEYS = ("binaryfile", "arg_count", "args_size", "max_offsets", "discovery")
# Every key the tool currently understands (required + optional)
_KNOWN_KEYS = _REQUIRED_KEYS + ("stdin_size", "load_libs", "timeout", "max_steps", "output_dir", "socket")


def get_args():
    '''
    Gets cli args for this tools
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
        '--timeout', required=False, type=int, default=None,
        help='Wall-clock timeout in seconds for the symbolic exploration (default: 300)')
    parser.add_argument(
        '--max-steps', required=False, type=int, default=None,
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
        '--socket', required=False, action='store_true',
        help='Enable socket-based analysis (equivalent to `socket: true` in the config)')
    parser.add_argument(
        '--socket-mode', required=False, type=str, default=None,
        choices=('reachability', 'symbolic'),
        help='Socket analysis mode (default: reachability)')
    parser.add_argument(
        '--socket-read-size', required=False, type=int, default=None,
        help='Size in bytes of the symbolic buffer per socket read (default: 1024)')

    args: argparse.Namespace = parser.parse_args()
    return args


def setup_logging(verbose: bool) -> None:
    '''
    Configures the root logger (StreamHandler to stdout) and the tool/angr/cle
    loggers symmetrically:

    verbose     -> tool logger DEBUG, angr DEBUG, cle DEBUG
    non-verbose -> tool logger INFO,  angr WARNING, cle WARNING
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


def read_config(config_file_name: str) -> dict:
    '''
    Opens the binary objects config file to read in details on how to parse it.
    '''
    with open(config_file_name, 'r', encoding='utf-8') as config_file:
        yaml_contents = yaml.safe_load(config_file)
        if not isinstance(yaml_contents, dict):
            raise ValueError(f"Config file {config_file_name} did not contain a valid YAML mapping")
        return yaml_contents


def _is_int(value) -> bool:
    '''
    True for real ints. bool is excluded even though it subclasses int, so
    that e.g. `arg_count: true` is rejected.
    '''
    return isinstance(value, int) and not isinstance(value, bool)


def validate_config(config: dict) -> tuple[list[str], list[str]]:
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
            errors.append(f"'binaryfile' does not exist: {binaryfile}")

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

    return errors, warnings


def _resolve_socket_config(args: argparse.Namespace, config: dict):
    '''
    Resolves the effective socket config using CLI > config > default
    precedence:
      - `--socket` forces socket mode on with fully-defaulted settings
      - otherwise the config `socket` value (bool or mapping) is normalized
      - `--socket-mode` / `--socket-read-size` override the corresponding
        fields when provided

    Returns a `SocketConfig`, or `None` when socket mode is disabled.
    '''
    socket_config: Optional[SocketConfig] = None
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


def _print_logo():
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
    logger.info("Loading config...")
    try:
        config: dict = read_config(config_file_name)
    except FileNotFoundError:
        logger.error("config file not found: %s", config_file_name)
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
    def _opt(cli_value, config_key, default):
        if cli_value is not None:
            return cli_value
        if config_key in config and config[config_key] is not None:
            return config[config_key]
        return default

    arg_count: int = config["arg_count"]
    args_size: int = config["args_size"]
    args_list: list[ArgumentDetails] = [
        # Unique names so each argument is a distinct symbolic variable
        ArgumentDetails(args_size, f"arg{i}") for i in range(arg_count)
    ]

    filename: str = config["binaryfile"]
    discovery = config["discovery"]
    max_offsets: int = config["max_offsets"]
    stdin_size = _opt(args.stdin_size, "stdin_size", 256)
    load_libs = _opt(None, "load_libs", True)
    timeout = _opt(args.timeout, "timeout", 300)
    max_steps = _opt(args.max_steps, "max_steps", 100000)
    output_dir = _opt(args.output_dir, "output_dir", None)
    socket_config = _resolve_socket_config(args, config)

    logger.info("Config Loaded!")

    try:
        generator: CorpusGenerator = CorpusGenerator(
            filename, args_list, max_offsets, discovery,
            stdin_size=stdin_size, load_libs=load_libs,
            timeout=timeout, max_steps=max_steps, output_dir=output_dir,
            arch=args.arch, num_finds=args.num_finds,
            socket_config=socket_config)
        generator.generate_corpus()
    except Exception as e:
        if args.verbose:
            logger.error("failed to analyze binary %s: %s", filename, e, exc_info=True)
        else:
            logger.error("failed to analyze binary %s: %s", filename, e)
        return EXIT_RUNTIME_ERROR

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
