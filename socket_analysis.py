'''
Socket configuration and static socket reachability analysis.

`SocketConfig` (with `from_config_dict`) normalizes the `socket` config key,
accepting either the boolean "socket flag" sugar or a full mapping.

The static reachability pass consists of: `find_socket_entry_functions`
finds main-binary functions that call a socket read symbol,
`find_socket_reachable_functions` computes the forward-reachable set over the
CFG call graph, and `write_socket_report` emits `socket_report.json`.
'''

from __future__ import annotations

import json
import warnings
import weakref
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from tqdm import tqdm

if TYPE_CHECKING:
    import angr

# Accepted values for the `type` and `mode` sub-keys
_SOCKET_TYPES = ("tcp", "udp", "unix")
_SOCKET_MODES = ("reachability", "symbolic")
# Default symbols treated as "socket read" call sites
_DEFAULT_READ_SYMS = ("recv", "recvfrom", "recvmsg")
# Every sub-key the normalizer understands
_KNOWN_SUBKEYS = ("enabled", "type", "port", "read_size", "max_reads", "mode", "read_syms")


def _is_int(value: object) -> bool:
    '''
    True for real ints. bool is excluded even though it subclasses int, so
    that e.g. `port: true` is rejected.
    '''
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass
class SocketConfig:
    '''
    Normalized socket configuration. The absence of a `SocketConfig` (i.e.
    `None`) means socket mode is off and the existing pipeline is untouched.
    '''
    enabled: bool = True
    type: str = "tcp"
    port: int = 0
    read_size: int = 1024
    max_reads: int = 8
    mode: str = "reachability"
    read_syms: list[str] = field(default_factory=lambda: list(_DEFAULT_READ_SYMS))

    @classmethod
    def from_config_dict(cls, value: object) -> SocketConfig | None:
        '''
        Normalizes the `socket` config value into a `SocketConfig`.

        Accepts:
          - `True`            -> fully-defaulted enabled config
          - `False` / `None`  -> `None` (socket mode disabled)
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
            raise ValueError("'socket' must be a boolean or a mapping")

        for key in value:
            if key not in _KNOWN_SUBKEYS:
                warnings.warn(f"unknown socket config key '{key}' (ignored)",
                              stacklevel=2)

        enabled = value.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError("'socket.enabled' must be a boolean")

        sock_type = value.get("type", "tcp")
        if not isinstance(sock_type, str) or sock_type not in _SOCKET_TYPES:
            raise ValueError(
                f"'socket.type' must be one of {list(_SOCKET_TYPES)} (got {sock_type!r})")

        port = value.get("port", 0)
        if not _is_int(port) or not 0 <= port <= 65535:
            raise ValueError("'socket.port' must be an integer in 0-65535")

        read_size = value.get("read_size", 1024)
        if not _is_int(read_size) or read_size <= 0:
            raise ValueError("'socket.read_size' must be an integer > 0 (bytes)")

        max_reads = value.get("max_reads", 8)
        if not _is_int(max_reads) or max_reads < 1:
            raise ValueError("'socket.max_reads' must be an integer >= 1")

        mode = value.get("mode", "reachability")
        if not isinstance(mode, str) or mode not in _SOCKET_MODES:
            raise ValueError(
                f"'socket.mode' must be one of {list(_SOCKET_MODES)} (got {mode!r})")

        read_syms = value.get("read_syms", list(_DEFAULT_READ_SYMS))
        if not isinstance(read_syms, list) or not read_syms:
            raise ValueError("'socket.read_syms' must be a non-empty list of strings")
        for index, sym in enumerate(read_syms):
            if not isinstance(sym, str) or not sym.strip():
                raise ValueError(
                    f"'socket.read_syms' entry {index} must be a non-empty string (got {sym!r})")

        return cls(
            enabled=enabled,
            type=sock_type,
            port=port,
            read_size=read_size,
            max_reads=max_reads,
            mode=mode,
            read_syms=list(read_syms),
        )


@dataclass
class FunctionRef:
    '''
    A reference to a single main-binary function: its demangled name and its
    entry address as a hex string (e.g. "0x401159").
    '''
    name: str
    addr: str


@dataclass
class SocketEntryFunction:
    '''
    A main-binary function that directly calls one of the configured socket
    read symbols (e.g. `recv`). `read_call_sites` lists the hex addresses of
    the call sites inside this function.
    '''
    name: str
    addr: str
    read_call_sites: list[str]


def _is_target_function(func: "angr.knowledge_plugins.functions.function.Function",
                        project: "angr.Project") -> bool:
    '''
    Returns True if func is a function in the main binary that is a valid
    analysis target. Excludes simprocedures, PLT stubs, and library functions.

    Mirrors `corpus_generator._is_target_function` so the socket analysis
    operates on exactly the same "main-binary target functions" universe the
    rest of the tool uses.
    '''
    if func.is_simprocedure:
        return False
    if func.is_plt:
        return False

    binary = getattr(func, 'binary', None)
    if binary is not None and getattr(binary, 'is_library', False):
        return False

    main_object = getattr(project.loader, 'main_object', None)
    if main_object is not None:
        return binary is main_object
    return True


def _main_binary_functions(project: "angr.Project",
                           cfg: "angr.analyses.CFGFast | None" = None) -> list["angr.knowledge_plugins.functions.function.Function"]:
    '''
    Returns the list of main-binary target functions (function-level
    universe) for the socket reachability analysis, consistent with how
    `corpus_generator.find_function_offsets` computes its target universe.
    '''
    if cfg is None:
        cfg = project.analyses.CFGFast()  # type: ignore[operator]
        cfg.normalize()

    functions: list["angr.knowledge_plugins.functions.function.Function"] = []
    seen: set[int] = set()
    for func in cfg.functions.values():
        if not _is_target_function(func, project):
            continue
        if func.addr not in seen:
            seen.add(func.addr)
            functions.append(func)
    return functions


def _function_by_addr(cfg: "angr.analyses.CFGFast", addr: int) -> "angr.knowledge_plugins.functions.function.Function | None":
    '''
    Returns the CFG function containing `addr` (the function whose entry
    address is <= addr and which owns the block at addr), or None.
    '''
    # Fast path: the address is a function entry point
    func = cfg.functions.get_by_addr(addr)
    if func is not None:
        return func
    # Slow path: scan for the function whose blocks cover the address
    for candidate in cfg.functions.values():
        for block in candidate.blocks:
            if block.addr == addr:
                return candidate
    return None


def _callee_name(cfg: "angr.analyses.CFGFast", callee_addr: int) -> "str | None":
    '''
    Resolves a call target address to a symbol name.

    For PLT stubs the CFG function name is the imported symbol (e.g.
    "recv"); for in-binary targets it is the callee function name; for
    unresolvable targets (e.g. raw syscalls) it returns None.
    '''
    func = _function_by_addr(cfg, callee_addr)
    if func is None:
        return None
    name = func.name
    if not name or name.startswith("Unresolvable"):
        return None
    return name


# Weak references to the one shared CFGFast per project, so the entry and
# reachability analyses (and CorpusGenerator) reuse a single CFG computation.
_CFG_CACHE: weakref.WeakValueDictionary["angr.Project", "angr.analyses.CFGFast"] = weakref.WeakValueDictionary()


def _cfg_for(project: "angr.Project") -> "angr.analyses.CFGFast":
    '''
    Returns the project's shared normalized CFGFast, building and caching one
    on first use so the entry and reachability analyses (and any other
    consumer) reuse a single CFG computation.
    '''
    cached = _CFG_CACHE.get(project)
    if cached is not None:
        return cached
    new_cfg = project.analyses.CFGFast()  # type: ignore[operator]
    new_cfg.normalize()
    _CFG_CACHE[project] = new_cfg
    return new_cfg


def register_shared_cfg(project: "angr.Project", cfg: "angr.analyses.CFGFast") -> None:
    '''
    Registers a precomputed (normalized) CFGFast as the shared CFG for the
    project, so subsequent analyses reuse it instead of rebuilding one.
    '''
    _CFG_CACHE[project] = cfg


def install_socket_hooks(project, cfg) -> dict[str, int]:
    '''
    Installs explicit SimProcedure hooks on the socket symbols so symbolic
    exploration models socket I/O deterministically, independent of angr's
    default socket simprocedures (whose behavior is version-fragile).

    Hooks installed (only for symbols actually present in the binary):
      - the configured read symbols (the subset of recv/recvfrom/recvmsg named
        in `cfg.read_syms`): each socket read produces a fresh symbolic buffer
        `socket_read_<n>` of `min(requested, cfg.read_size)` bytes, appends it
        to the per-state `state.socket_reads` list, and writes it into the
        caller's buffer so the program dispatches on the symbolic bytes. After
        `cfg.max_reads` symbolic reads, reads return concrete zero bytes to
        bound the state space.
      - `accept`: returns a concrete fake client fd (3) so the server loop
        proceeds without a real network.
      - `send`/`sendto`: no-op returning the (concretized) length so reply
        paths do not dead-end.

    `state.socket_reads` is a `SimStatePlugin` that subclasses `list`: plain
    instance attributes are dropped by `SimState.copy()`, but registered
    plugins are carried over, so each state keeps exactly the reads it
    performed (this is what makes per-read seed recovery exact).

    Returns a map of hooked symbol-name -> hooked address, so callers can
    verify what was hooked.

    `angr` is imported lazily so this module stays importable without angr
    (the pure-Python config tests depend on that).
    '''
    import angr  # noqa: F401  (lazy import; keeps the module angr-free)

    # Per-state store of the symbolic socket reads. Subclasses list so callers
    # can use it as a plain list (len/append/iteration), and is a
    # SimStatePlugin so it is copied along with the state on SimState.copy().
    class _SocketReads(angr.SimStatePlugin, list):
        '''
        Per-state store of the symbolic socket reads. Subclasses `list` so
        callers can use it as a plain list, and is a `SimStatePlugin` so it
        is carried over by `SimState.copy()`.
        '''

        def __init__(self, *args: object, **kwargs: object) -> None:
            '''
            Initializes both the plugin and the list bases so the instance
            behaves as a plain empty list.
            '''
            super().__init__()
            list.__init__(self)

        @angr.SimStatePlugin.memo
        def copy(self, memo: dict | None = None) -> "_SocketReads":
            '''
            Returns a fresh `_SocketReads` with the same reads, so each
            copied state keeps exactly the reads it performed.
            '''
            new = _SocketReads()
            new.extend(self)
            return new

        def merge(self, others: list["angr.SimState"],
                  merge_conditions: object,
                  common_ancestor: "angr.SimState | None" = None) -> bool:
            '''
            Returns False: the read buffers are never merged across states.
            '''
            return False

        def widen(self, others: list["angr.SimState"]) -> bool:
            '''
            Returns False: the read buffers are never widened.
            '''
            return False

    def _reads_of(state: "angr.SimState") -> "_SocketReads":
        '''
        Returns the state's `socket_reads` plugin, registering an empty
        `_SocketReads` on the state first if it has none yet.
        '''
        reads = getattr(state, "socket_reads", None)
        if reads is None:
            reads = _SocketReads()
            state.register_plugin("socket_reads", reads)
        return reads

    def _do_read(state: "angr.SimState", buf: object, count: object,
                 fill: bool = True) -> int:
        '''
        Models one socket read: produce a fresh symbolic buffer (or concrete
        zeros once max_reads is exceeded), record it in state.socket_reads,
        optionally write it into the caller's buffer, and return the byte
        count. `count` may be a concrete int or a symbolic AST.
        '''
        requested = count if isinstance(count, int) else state.solver.eval(count)
        n = min(requested, cfg.read_size)
        if n <= 0:
            return 0
        reads = _reads_of(state)
        if len(reads) < cfg.max_reads:
            bv = state.solver.BVS(f"socket_read_{len(reads)}", n * 8)
            reads.append(bv)
            if fill:
                state.memory.store(buf, bv, size=n)
        else:
            if fill:
                state.memory.store(buf, b"\x00" * n, size=n)
        return n

    class _RecvHook(angr.SimProcedure):
        '''
        Hook for `recv`: models the read via `_do_read`.
        '''

        def run(self, fd: int, buf: object, count: object, flags: int) -> int:
            '''
            Performs one modeled socket read into `buf` and returns the
            byte count.
            '''
            return _do_read(self.state, buf, count)

    class _RecvfromHook(angr.SimProcedure):
        '''
        Hook for `recvfrom`: models the read via `_do_read` (the source
        address is ignored).
        '''

        def run(self, fd: int, buf: object, count: object, flags: int,
                src_addr: object, addrlen: object) -> int:
            '''
            Performs one modeled socket read into `buf` and returns the
            byte count.
            '''
            return _do_read(self.state, buf, count)

    class _RecvmsgHook(angr.SimProcedure):
        '''
        Hook for `recvmsg`: resolves the iovec from the `msghdr` and models
        the read via `_do_read`.
        '''

        def run(self, fd: int, msg: int, flags: int) -> int:
            '''
            Resolves the iovec from `msg` (best-effort, x86-64 offsets) and
            performs one modeled socket read; falls back to an unfilled read
            when the iovec cannot be resolved.
            '''
            # Best-effort iovec read using x86-64 struct msghdr offsets
            # (msg_iov at +16, iovec iov_base/iov_len at +0/+8). Falls back to
            # an unfilled read of cfg.read_size bytes if the iovec cannot be
            # resolved.
            buf = None
            count = cfg.read_size
            try:
                iov_ptr = self.state.solver.eval(self.state.mem[msg + 16].long)
                buf = self.state.solver.eval(self.state.mem[iov_ptr].long)
                count = self.state.solver.eval(self.state.mem[iov_ptr + 8].long)
            except Exception:
                buf = None
            if buf is None:
                return _do_read(self.state, buf, count, fill=False)
            return _do_read(self.state, buf, count)

    class _AcceptHook(angr.SimProcedure):
        '''
        Hook for `accept`: returns a concrete fake client fd so the server
        loop proceeds without a real network.
        '''

        def run(self, sockfd: int, addr: object, addrlen: object) -> int:
            '''
            Returns the fake client fd 3.
            '''
            return 3

    class _SendHook(angr.SimProcedure):
        '''
        Hook for `send`: no-op that returns the (concretized) length so
        reply paths do not dead-end.
        '''

        def run(self, fd: int, src: object, length: object, flags: int) -> int:
            '''
            Returns the concretized send length.
            '''
            return self.state.solver.eval(length)

    class _SendtoHook(angr.SimProcedure):
        '''
        Hook for `sendto`: no-op that returns the (concretized) length so
        reply paths do not dead-end.
        '''

        def run(self, fd: int, src: object, length: object, flags: int,
                dest_addr: object, addrlen: object) -> int:
            '''
            Returns the concretized send length.
            '''
            return self.state.solver.eval(length)

    read_hook_classes = {
        "recv": _RecvHook,
        "recvfrom": _RecvfromHook,
        "recvmsg": _RecvmsgHook,
    }

    hooked: dict[str, int] = {}

    def _resolve(name: str) -> int | None:
        '''
        Resolves a symbol name to its rebased address in the binary, or
        `None` when the symbol is not present.
        '''
        sym = project.loader.find_symbol(name)
        return sym.rebased_addr if sym is not None else None

    # Read family: only the configured symbols, restricted to the known
    # recv-family so each gets the correct calling signature.
    for name in ("recv", "recvfrom", "recvmsg"):
        if name not in cfg.read_syms:
            continue
        addr = _resolve(name)
        if addr is None:
            continue
        project.hook(addr, read_hook_classes[name](), replace=True)
        hooked[name] = addr

    # accept / send / sendto: always hooked when present in the binary.
    for name, proc in (("accept", _AcceptHook()),
                       ("send", _SendHook()),
                       ("sendto", _SendtoHook())):
        addr = _resolve(name)
        if addr is None:
            continue
        project.hook(addr, proc, replace=True)
        hooked[name] = addr

    return hooked


def find_socket_entry_functions(project: "angr.Project", cfg: SocketConfig,
                                read_syms: list[str] | None = None,
                                show_progress: bool = True) -> list[SocketEntryFunction]:
    '''
    Finds the main-binary functions that directly call a socket read symbol.

    For every main-binary function, inspect the CFG call edges; if any callee
    resolves to a symbol in `read_syms` (default: the configured
    `cfg.read_syms`, i.e. recv/recvfrom/recvmsg), the function is a socket
    entry function.

    `show_progress` toggles the tqdm progress bar over the CFG edge scan
    (disabled by the `--no-progress` CLI flag); it has no effect on the
    return value.

    Returns a list of `SocketEntryFunction` (name, hex addr, hex
    read_call_sites) sorted by address.
    '''
    if read_syms is None:
        read_syms = cfg.read_syms
    read_sym_set = set(read_syms)

    cfg_analysis = _cfg_for(project)
    main_funcs = _main_binary_functions(project, cfg_analysis)

    # Map each block address to the main-binary function that owns it
    addr_to_func: dict[int, "angr.knowledge_plugins.functions.function.Function"] = {}
    for func in main_funcs:
        for block in func.blocks:
            addr_to_func[block.addr] = func

    # Collect read-symbol call sites grouped by caller function
    call_sites_by_func: dict[int, list[int]] = {}
    for u, v, data in tqdm(cfg_analysis.graph.edges(data=True),
                           desc="Finding socket entry functions",
                           disable=None if show_progress else True):
        if not isinstance(data, dict):
            continue
        if data.get("jumpkind") != "Ijk_Call":
            continue
        ins_addr = data.get("ins_addr")
        if ins_addr is None:
            continue
        caller = addr_to_func.get(u.addr)
        if caller is None:
            continue
        callee = _callee_name(cfg_analysis, v.addr)
        if callee in read_sym_set:
            call_sites_by_func.setdefault(caller.addr, []).append(ins_addr)

    entries: list[SocketEntryFunction] = []
    for func in main_funcs:
        sites = call_sites_by_func.get(func.addr)
        if not sites:
            continue
        entries.append(SocketEntryFunction(
            name=func.name,
            addr=hex(func.addr),
            read_call_sites=[hex(a) for a in sorted(set(sites))],
        ))

    entries.sort(key=lambda e: int(e.addr, 16))
    return entries


def find_socket_reachable_functions(
        project: "angr.Project",
        entry_funcs: list[SocketEntryFunction],
        cfg: "SocketConfig | None" = None,
        show_progress: bool = True,
) -> tuple[list[FunctionRef], list[FunctionRef]]:
    '''
    Computes the set of main-binary functions reachable via the socket.

    Forward reachability over the CFG call graph starting from the socket
    entry functions (and their callees transitively), filtered to
    main-binary functions. A function is socket-reachable if it is an entry
    function or is transitively called from one.

    `show_progress` toggles the tqdm progress bar over the CFG edge scan
    (disabled by the `--no-progress` CLI flag); it has no effect on the
    return value.

    Returns a tuple `(reachable, not_reachable)` where each is a list of
    `FunctionRef` (name, hex addr) sorted by address. `not_reachable` is the
    complement among all main-binary target functions.
    '''
    cfg_analysis = _cfg_for(project)

    # Map every block address to the function that owns it (all functions,
    # including PLT stubs and library code, so call edges resolve fully).
    block_to_func: dict[int, "angr.knowledge_plugins.functions.function.Function"] = {}
    for func in cfg_analysis.functions.values():
        for block in func.blocks:
            block_to_func[block.addr] = func

    # Build a function-level call graph: caller entry addr -> set of callee
    # entry addrs (call edges only).
    func_call_graph: dict[int, set[int]] = {}
    for u, v, data in tqdm(cfg_analysis.graph.edges(data=True),
                           desc="Computing socket reachability",
                           disable=None if show_progress else True):
        if not isinstance(data, dict):
            continue
        if data.get("jumpkind") != "Ijk_Call":
            continue
        caller = block_to_func.get(u.addr)
        callee = block_to_func.get(v.addr)
        if caller is None or callee is None:
            continue
        func_call_graph.setdefault(caller.addr, set()).add(callee.addr)

    # BFS over the function call graph from all entry functions
    entry_addrs: set[int] = {int(e.addr, 16) for e in entry_funcs}
    reachable_addrs: set[int] = set(entry_addrs)
    queue: list[int] = list(entry_addrs)
    while queue:
        addr = queue.pop()
        for callee_addr in func_call_graph.get(addr, ()):
            if callee_addr not in reachable_addrs:
                reachable_addrs.add(callee_addr)
                queue.append(callee_addr)

    # Filter to main-binary target functions
    all_targets = _main_binary_functions(project, cfg_analysis)
    reachable: list[FunctionRef] = []
    not_reachable: list[FunctionRef] = []
    for func in all_targets:
        ref = FunctionRef(name=func.name, addr=hex(func.addr))
        if func.addr in reachable_addrs:
            reachable.append(ref)
        else:
            not_reachable.append(ref)

    reachable.sort(key=lambda r: int(r.addr, 16))
    not_reachable.sort(key=lambda r: int(r.addr, 16))
    return reachable, not_reachable


def write_socket_report(path: str, binary: str, cfg: SocketConfig,
                        entries: list[SocketEntryFunction],
                        reachable: list[FunctionRef],
                        not_reachable: list[FunctionRef],
                        seeds: list[dict[str, object]] | None = None) -> str:
    '''
    Writes `socket_report.json` (or the file at `path`) with the schema from
    the plan (section 2.4). `seeds` is only included when provided
    (symbolic mode).

    Returns the path written.
    '''
    report = {
        "binary": binary,
        "socket": {
            "enabled": cfg.enabled,
            "type": cfg.type,
            "port": cfg.port,
            "mode": cfg.mode,
            "read_size": cfg.read_size,
            "max_reads": cfg.max_reads,
            "read_syms": list(cfg.read_syms),
        },
        "socket_entry_functions": [
            {
                "name": e.name,
                "addr": e.addr,
                "read_call_sites": list(e.read_call_sites),
            }
            for e in entries
        ],
        "reachable_functions": [
            {"name": r.name, "addr": r.addr} for r in reachable
        ],
        "not_reachable_functions": [
            {"name": r.name, "addr": r.addr} for r in not_reachable
        ],
        "coverage": {
            "total_functions": len(reachable) + len(not_reachable),
            "socket_reachable": len(reachable),
            "not_reachable": len(not_reachable),
        },
    }
    if seeds is not None:
        report["seeds"] = seeds

    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    return path
