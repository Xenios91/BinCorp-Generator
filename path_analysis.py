'''
Start → End address path generation: configuration, static reachability,
and report writing.

`PathConfig` (with `from_config_dict`) normalizes the `start_addr` /
`end_addr` / `with_args` config keys. `is_address_reachable` performs a
fast static block-level reachability check over the normalized CFG graph.
`write_path_report` emits `path_manifest.json`.

This module is pure Python (no angr import) so the config and static
reachability logic can be tested without angr installed.
'''

from __future__ import annotations

import json
import warnings
from collections import deque
from dataclasses import dataclass
from typing import TYPE_CHECKING, TypeGuard

if TYPE_CHECKING:
    import angr


def _is_int(value: object) -> TypeGuard[int]:
    '''
    True for real ints. bool is excluded even though it subclasses int, so
    that e.g. `start_addr: true` is rejected.
    '''
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_addr_value(value: object, key_name: str) -> int:
    '''
    Parses an address value (int or hex/decimal string) into a non-negative int.

    Raises `ValueError` for invalid input (wrong type, negative, non-numeric).
    '''
    if isinstance(value, bool):
        raise ValueError(f"'{key_name}' must be a non-negative integer or a hex/decimal string")
    if _is_int(value):
        if value < 0:
            raise ValueError(f"'{key_name}' must be non-negative, got {value}")
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError(f"'{key_name}' must be a non-empty address string")
        try:
            if text.lower().startswith("0x"):
                addr = int(text, 16)
            else:
                addr = int(text, 10)
        except ValueError:
            raise ValueError(
                f"'{key_name}' is not a valid address: {value!r} "
                f"(expected hex 0x... or decimal)") from None
        if addr < 0:
            raise ValueError(f"'{key_name}' must be non-negative, got {value!r}")
        return addr
    raise ValueError(
        f"'{key_name}' must be an integer or a hex/decimal string, "
        f"got {type(value).__name__}")


@dataclass
class PathConfig:
    '''
    Normalized start → end address path configuration. The absence of a
    `PathConfig` (i.e. `None`) means path mode is off and the existing
    pipeline is untouched.
    '''
    start_addr: int = 0
    end_addr: int = 0
    with_args: bool = False

    @classmethod
    def from_config_dict(cls, value: object) -> PathConfig | None:
        '''
        Normalizes the path config value into a `PathConfig`.

        Accepts:
          - `None` / `False`  -> `None` (path mode disabled)
          - a mapping with `start_addr` and `end_addr` (and optional
            `with_args`) -> normalized `PathConfig`
          - a mapping with neither address -> `None` (disabled)

        Raises `ValueError` when only one of the addresses is present,
        when an address is not a non-negative int, or when a value is
        the wrong type. Unknown sub-keys produce a (non-fatal) warning,
        consistent with how the other config normalizers handle them.
        '''
        if value is None or value is False:
            return None
        if not isinstance(value, dict):
            raise ValueError("path config must be a mapping")

        _known_subkeys = ("start_addr", "end_addr", "with_args")
        for key in value:
            if key not in _known_subkeys:
                warnings.warn(f"unknown path config key '{key}' (ignored)",
                              stacklevel=2)

        has_start = "start_addr" in value
        has_end = "end_addr" in value

        if not has_start and not has_end:
            return None

        if has_start != has_end:
            missing = "end_addr" if has_start else "start_addr"
            raise ValueError(
                f"start_addr and end_addr must be provided together "
                f"(missing '{missing}')")

        start_addr = _parse_addr_value(value["start_addr"], "start_addr")
        end_addr = _parse_addr_value(value["end_addr"], "end_addr")

        with_args = value.get("with_args", False)
        if not isinstance(with_args, bool):
            raise ValueError("'with_args' must be a boolean")

        return cls(start_addr=start_addr, end_addr=end_addr, with_args=with_args)


def known_block_addrs(cfg: "angr.analyses.CFGFast") -> set[int]:
    '''
    Returns the set of all basic-block start addresses in the normalized
    CFG graph. Node identity is `block.addr`.
    '''
    addrs: set[int] = set()
    for block in cfg.graph.nodes:
        addr = getattr(block, "addr", None)
        if addr is not None:
            addrs.add(addr)
    return addrs


def is_address_reachable(cfg: "angr.analyses.CFGFast", start_addr: int,
                         end_addr: int) -> tuple[bool, str]:
    '''
    Static block-level reachability over the normalized CFG graph.

    Runs a forward BFS from `start_addr` over the block graph and checks
    whether `end_addr` is visited. Node identity is `block.addr`.

    Returns a tuple `(reachable, reason)`:
      - `(False, "start address 0x... is not a known basic block")` when
        `start_addr` is not a block in the CFG
      - `(False, "end address 0x... is not a known basic block")` when
        `end_addr` is not a block in the CFG
      - `(False, "no control-flow path from 0x... to 0x...")` when
        `end_addr` is not reachable from `start_addr`
      - `(True, "reachable")` when a path exists
    '''
    block_addrs = known_block_addrs(cfg)

    if start_addr not in block_addrs:
        return False, f"start address 0x{start_addr:x} is not a known basic block"
    if end_addr not in block_addrs:
        return False, f"end address 0x{end_addr:x} is not a known basic block"

    # Build an adjacency map: block addr -> set of successor block addrs
    adj: dict[int, set[int]] = {}
    for u, v in cfg.graph.edges:
        u_addr = getattr(u, "addr", None)
        v_addr = getattr(v, "addr", None)
        if u_addr is None or v_addr is None:
            continue
        adj.setdefault(u_addr, set()).add(v_addr)

    # Forward BFS from start_addr
    visited: set[int] = {start_addr}
    queue: deque[int] = deque([start_addr])
    while queue:
        addr = queue.popleft()
        if addr == end_addr:
            return True, "reachable"
        for succ in adj.get(addr, ()):
            if succ not in visited:
                visited.add(succ)
                queue.append(succ)

    return False, f"no control-flow path from 0x{start_addr:x} to 0x{end_addr:x}"


def write_path_report(path: str, binary: str, cfg: PathConfig | None,
                      reached: bool, reason: str,
                      seed_path: str | None = None,
                      path_length: int | None = None,
                      budget: dict[str, object] | None = None,
                      argv_bytes: bytes | None = None,
                      stdin_bytes: bytes | None = None,
                      seed_bytes: bytes | None = None) -> str:
    '''
    Writes a JSON path report (`path_manifest.json`) with the schema from
    the plan. Returns the path written.

    The report always contains `binary`, `start`, `end`, `with_args`,
    `reached`, and `reason`. Optional fields (`seed_path`, `path_length`,
    `budget`, `argv_bytes`, `stdin_bytes`, `seed_bytes`) are included only
    when provided.
    '''
    report: dict[str, object] = {
        "binary": binary,
        "start": hex(cfg.start_addr) if cfg else None,
        "end": hex(cfg.end_addr) if cfg else None,
        "with_args": cfg.with_args if cfg else False,
        "reached": reached,
        "reason": reason,
    }
    if seed_path is not None:
        report["seed_path"] = seed_path
    if path_length is not None:
        report["path_length"] = path_length
    if budget is not None:
        report["budget"] = budget
    if argv_bytes is not None:
        report["argv_bytes"] = argv_bytes.hex()
    if stdin_bytes is not None:
        report["stdin_bytes"] = stdin_bytes.hex()
    if seed_bytes is not None:
        report["seed_bytes"] = seed_bytes.hex()

    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    return path
