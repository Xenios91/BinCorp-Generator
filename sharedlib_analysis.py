'''
Shared-library configuration and static export reachability analysis.

`SharedLibConfig` (with `from_config_dict`) normalizes the `sharedlib` config
key, accepting either the boolean "sharedlib flag" sugar or a full mapping.

`find_export_functions` discovers the exported functions of a DLL/PE or SO/ELF
library, `find_reachable_from_exports` computes the forward-reachable set over
the call graph, and `write_sharedlib_report` emits `sharedlib_report.json`.

The angr-dependent functions import angr lazily so this module stays
importable without angr and the pure-Python config tests can run.
'''

from __future__ import annotations

import json
import warnings
from collections import deque
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import angr

# Reuse the shared-CFG cache and the main-binary target-function helpers from
# the socket analysis so both analyses operate on the same CFG computation and
# the same "main-binary target functions" universe. `socket_analysis` imports
# angr lazily, so importing it here keeps this module importable without angr.
from socket_analysis import (
    FunctionRef,
    _cfg_for,
    _is_target_function,
    _main_binary_functions,
)

# Accepted values for the `mode` sub-key
_SHARED_LIB_MODES = ("reachability", "symbolic")
# Every sub-key the normalizer understands
_KNOWN_SUBKEYS = ("enabled", "mode", "arg_size", "arg_count", "max_depth")


def _is_int(value: object) -> bool:
    '''
    True for real ints. bool is excluded even though it subclasses int, so
    that e.g. `arg_size: true` is rejected.
    '''
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass
class SharedLibConfig:
    '''
    Normalized shared-library configuration. The absence of a
    `SharedLibConfig` (i.e. `None`) means sharedlib mode is off and the
    existing pipeline is untouched.
    '''
    enabled: bool = True
    mode: str = "symbolic"
    arg_size: int = 8
    arg_count: int = 6
    max_depth: int = -1

    @classmethod
    def from_config_dict(cls, value: object) -> SharedLibConfig | None:
        '''
        Normalizes the `sharedlib` config value into a `SharedLibConfig`.

        Accepts:
          - `True`            -> fully-defaulted enabled config
          - `False` / `None`  -> `None` (sharedlib mode disabled)
          - a mapping         -> normalized config (`enabled` defaults to True
                                 when the mapping has no explicit `enabled`)

        Raises `ValueError` with a clear message for invalid sub-values.
        Unknown sub-keys produce a (non-fatal) warning, consistent with how
        unknown top-level config keys are handled.
        '''
        if value is None or value is False:
            return None
        if value is True:
            return cls()
        if not isinstance(value, dict):
            raise ValueError("'sharedlib' must be a boolean or a mapping")

        for key in value:
            if key not in _KNOWN_SUBKEYS:
                warnings.warn(f"unknown sharedlib config key '{key}' (ignored)",
                              stacklevel=2)

        enabled = value.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError("'sharedlib.enabled' must be a boolean")

        mode = value.get("mode", "symbolic")
        if not isinstance(mode, str) or mode not in _SHARED_LIB_MODES:
            raise ValueError(
                f"'sharedlib.mode' must be one of {list(_SHARED_LIB_MODES)} (got {mode!r})")

        arg_size = value.get("arg_size", 8)
        if not _is_int(arg_size) or arg_size <= 0:
            raise ValueError("'sharedlib.arg_size' must be an integer > 0 (bytes)")

        arg_count = value.get("arg_count", 6)
        if not _is_int(arg_count) or arg_count <= 0:
            raise ValueError("'sharedlib.arg_count' must be an integer > 0")

        max_depth = value.get("max_depth", -1)
        if not _is_int(max_depth) or max_depth < -1:
            raise ValueError(
                "'sharedlib.max_depth' must be an integer >= -1 (-1 = unlimited)")

        return cls(
            enabled=enabled,
            mode=mode,
            arg_size=arg_size,
            arg_count=arg_count,
            max_depth=max_depth,
        )


@dataclass
class ExportFunction:
    '''
    A reference to a single exported function of a shared library: its export
    name, its rebased entry address as a hex string (e.g. "0x401159"), and,
    for PE/DLL libraries, its export ordinal (`None` for ELF/SO libraries).
    '''
    name: str
    addr: str
    ordinal: int | None = None


def _export_candidates(main_obj: object) -> list[tuple[str, int, int | None]]:
    '''
    Collects candidate ``(name, addr, ordinal)`` export pairs from a cle
    backend object.

    For both ELF and PE the candidates come from ``main_obj.symbols``: each
    cle symbol carries an ``is_export`` flag (set for ELF dynamic-export
    symbols and for PE export-directory entries) and a ``rebased_addr``.
    PE symbols additionally carry an ``ordinal_number``; ELF symbols do not,
    so their ordinal is reported as ``None``.

    A defensive fallback covers backends that expose a dedicated ``exports``
    mapping (name -> symbol or name -> rva) instead of (or in addition to)
    ``symbols``. The CFG function-entry filter in `find_export_functions` is
    the safety net that drops anything that is not a real function entry of
    the main binary.

    `angr`/`cle` objects are only touched here; this helper is called from
    angr-dependent functions so the module stays importable without angr.
    '''
    candidates: list[tuple[str, int, int | None]] = []
    seen: set[tuple[str, int]] = set()

    def _add(name: str, addr: object, ordinal: int | None) -> None:
        '''
        Adds a candidate export when it has a non-empty name and a positive
        integer address, skipping duplicates by ``(name, addr)``.
        '''
        if not name or not isinstance(addr, int) or addr <= 0:
            return
        key = (name, addr)
        if key in seen:
            return
        seen.add(key)
        candidates.append((name, addr, ordinal))

    symbols = getattr(main_obj, "symbols", None)
    if symbols is not None:
        for sym in symbols:
            if not getattr(sym, "is_export", False):
                continue
            name = getattr(sym, "name", None)
            if not name:
                continue
            addr = getattr(sym, "rebased_addr", None)
            if addr is None:
                addr = getattr(sym, "value", None)
            ordinal = getattr(sym, "ordinal_number", None)
            if not isinstance(ordinal, int):
                ordinal = None
            _add(name, addr, ordinal)
        return candidates

    # Fallback for backends that expose a dedicated ``exports`` mapping.
    exports = getattr(main_obj, "exports", None)
    if exports is None:
        return candidates
    min_addr = getattr(main_obj, "min_addr", 0) or 0
    try:
        items = exports.items()
    except AttributeError:
        items = ((name, exports[name]) for name in exports)
    for name, value in items:
        ordinal = None
        if isinstance(value, dict):
            addr = value.get("address", value.get("rva"))
            ordinal = value.get("ordinal")
        elif hasattr(value, "rebased_addr"):
            addr = value.rebased_addr
            ordinal = getattr(value, "ordinal_number", None)
        elif hasattr(value, "value"):
            addr = value.value
        elif isinstance(value, int):
            addr = min_addr + value
        else:
            continue
        if not isinstance(ordinal, int):
            ordinal = None
        _add(name, addr, ordinal)
    return candidates


def _func_by_entry_addr(cfg: "angr.analyses.CFGFast", addr: int) -> "angr.knowledge_plugins.functions.function.Function" | None:
    '''
    Returns the CFG function whose entry address is `addr`, or `None`. Tolerates
    angr versions where `functions.get_by_addr` raises `KeyError` for a missing
    address (instead of returning `None`).
    '''
    try:
        return cfg.functions.get_by_addr(addr)
    except (KeyError, LookupError):
        return None


def find_export_functions(project: "angr.Project",
                          cfg: "angr.analyses.CFGFast | None" = None) -> list[ExportFunction]:
    '''
    Discovers the exported functions of a shared library (ELF `.so` or PE
    `.dll`).

    Candidate ``(name, addr)`` pairs are collected from the main object's
    exported symbols (see `_export_candidates`), then filtered to real
    function entries of the main binary: a candidate is kept only when the
    shared CFG's ``functions.get_by_addr(addr)`` returns a function AND
    `_is_target_function` passes (which excludes simprocedures, PLT stubs,
    and functions belonging to other, library binaries). This drops data
    symbols, PE forwarders, and non-function exports.

    `angr` is imported lazily so this module stays importable without angr
    (the pure-Python config tests depend on that).

    Returns a list of `ExportFunction` (name, hex addr, ordinal) sorted by
    name for determinism.
    '''
    import angr  # noqa: F401  (lazy import; keeps the module angr-free)

    cfg_analysis = _cfg_for(project)
    main_obj = project.loader.main_object
    if main_obj is None:
        return []

    results: list[ExportFunction] = []
    for name, addr, ordinal in _export_candidates(main_obj):
        func = _func_by_entry_addr(cfg_analysis, addr)
        if func is None:
            continue
        if not _is_target_function(func, project):
            continue
        results.append(ExportFunction(name=name, addr=hex(addr), ordinal=ordinal))

    results.sort(key=lambda e: (e.name, int(e.addr, 16)))
    return results


def _build_func_call_graph(cfg: "angr.analyses.CFGFast") -> dict[int, set[int]]:
    '''
    Builds the function-level call graph once from the CFG: a mapping of
    caller function entry addr -> set of callee function entry addrs, using
    only ``Ijk_Call`` edges.

    In a shared library, in-binary calls route through the PLT: the CFG
    records the ``Ijk_Call`` edge as pointing at the PLT stub, and the PLT
    stub has a plain (``Ijk_Boring``) edge to the real function. Since PLT
    stubs are not analysis targets, each PLT-stub callee is resolved to its
    real target function so the call graph connects real functions directly.
    '''
    # Map every block address to the function that owns it (all functions,
    # including PLT stubs and library code, so call edges resolve fully).
    block_to_func: dict[int, "angr.knowledge_plugins.functions.function.Function"] = {}
    for func in cfg.functions.values():
        for block in func.blocks:
            block_to_func[block.addr] = func

    # Resolve a PLT stub to the real function it jumps to: the function that
    # owns the (single) non-call successor block of the stub. The CFG graph
    # nodes are Block objects, so successors are found by scanning edges out
    # of the stub's entry block rather than `cfg.graph.successors(func)`.
    plt_target: dict[int, int] = {}
    for func in cfg.functions.values():
        if not func.is_plt:
            continue
        blocks = list(func.blocks)
        entry_block = blocks[0].addr if blocks else func.addr
        for u, v, data in cfg.graph.edges(data=True):
            if u.addr != entry_block:
                continue
            if not isinstance(data, dict) or data.get("jumpkind") == "Ijk_Call":
                continue
            target = block_to_func.get(v.addr)
            if target is not None and not target.is_plt:
                plt_target[func.addr] = target.addr
                break

    func_call_graph: dict[int, set[int]] = {}
    for u, v, data in cfg.graph.edges(data=True):
        if not isinstance(data, dict):
            continue
        if data.get("jumpkind") != "Ijk_Call":
            continue
        caller = block_to_func.get(u.addr)
        callee = block_to_func.get(v.addr)
        if caller is None or callee is None:
            continue
        if callee.is_plt and callee.addr in plt_target:
            callee_addr = plt_target[callee.addr]
        else:
            callee_addr = callee.addr
        func_call_graph.setdefault(caller.addr, set()).add(callee_addr)

    return func_call_graph


def find_reachable_from_exports(
        project: "angr.Project",
        export_funcs: list[ExportFunction],
        cfg: "angr.analyses.CFGFast | None" = None,
        max_depth: int = -1,
) -> tuple[dict[int, list[FunctionRef]], list[FunctionRef], list[FunctionRef]]:
    '''
    Computes the set of main-binary functions reachable from the exported
    functions, forward over the CFG call graph.

    The function-level call graph is built once via `_build_func_call_graph`,
    then a BFS is run from each export's entry address (with a visited set so
    cycles and recursion are safe, and an optional `max_depth` bound where
    ``-1`` means unlimited). Each per-export reachable set is filtered to
    main-binary target functions.

    `angr` is imported lazily so this module stays importable without angr.

    Returns a tuple ``(per_export, reachable, not_reachable)``:
      - `per_export`: a dict mapping each export's entry address (int) to the
        list of reachable `FunctionRef` (including the export itself), sorted
        by address.
      - `reachable`: the union across all exports, as a list of `FunctionRef`
        sorted by address.
      - `not_reachable`: all main-binary target functions minus the union,
        as a list of `FunctionRef` sorted by address.
    '''
    import angr  # noqa: F401  (lazy import; keeps the module angr-free)

    cfg_analysis = _cfg_for(project)
    func_call_graph = _build_func_call_graph(cfg_analysis)

    # Resolve each export to its CFG function entry address.
    export_entry_addrs: list[int] = []
    for exp in export_funcs:
        addr = int(exp.addr, 16)
        func = _func_by_entry_addr(cfg_analysis, addr)
        if func is not None:
            export_entry_addrs.append(func.addr)
        else:
            export_entry_addrs.append(addr)

    # Per-export BFS over the function call graph.
    per_export_addrs: dict[int, set[int]] = {}
    union_addrs: set[int] = set()
    for entry_addr in export_entry_addrs:
        visited: set[int] = set()
        depth: dict[int, int] = {entry_addr: 0}
        queue: deque[int] = deque([entry_addr])
        while queue:
            addr = queue.popleft()
            d = depth[addr]
            if max_depth >= 0 and d >= max_depth:
                continue
            for callee in func_call_graph.get(addr, ()):
                if callee in visited:
                    continue
                visited.add(callee)
                depth[callee] = d + 1
                queue.append(callee)
        visited.add(entry_addr)
        union_addrs |= visited
        per_export_addrs[entry_addr] = visited

    # Filter to main-binary target functions.
    all_targets = _main_binary_functions(project, cfg_analysis)
    target_by_addr = {f.addr: f for f in all_targets}

    def _refs(addrs: set[int]) -> list[FunctionRef]:
        refs = [
            FunctionRef(name=target_by_addr[a].name, addr=hex(a))
            for a in addrs if a in target_by_addr
        ]
        refs.sort(key=lambda r: int(r.addr, 16))
        return refs

    per_export: dict[int, list[FunctionRef]] = {
        entry_addr: _refs(addrs)
        for entry_addr, addrs in per_export_addrs.items()
    }
    reachable = _refs(union_addrs)
    not_reachable = _refs(set(target_by_addr) - union_addrs)
    return per_export, reachable, not_reachable


def write_sharedlib_report(path: str, binary: str, cfg: SharedLibConfig,
                           exports: list[ExportFunction],
                           reachable: list[FunctionRef],
                           not_reachable: list[FunctionRef],
                           seeds: list[dict[str, object]] | None = None) -> str:
    '''
    Writes `sharedlib_report.json` (or the file at `path`) with the schema
    from the plan. `seeds` is only included when provided (symbolic mode).

    Returns the path written.
    '''
    report = {
        "binary": binary,
        "sharedlib": {
            "enabled": cfg.enabled,
            "mode": cfg.mode,
            "arg_size": cfg.arg_size,
            "arg_count": cfg.arg_count,
            "max_depth": cfg.max_depth,
        },
        "export_functions": [
            {"name": e.name, "addr": e.addr} for e in exports
        ],
        "reachable_functions": [
            {"name": r.name, "addr": r.addr} for r in reachable
        ],
        "not_reachable_functions": [
            {"name": r.name, "addr": r.addr} for r in not_reachable
        ],
        "coverage": {
            "total_functions": len(reachable) + len(not_reachable),
            "export_reachable": len(reachable),
            "not_reachable": len(not_reachable),
        },
    }
    if seeds is not None:
        report["seeds"] = seeds

    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    return path
