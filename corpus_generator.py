'''
Module for defining classes related to corpus generation
'''

from __future__ import annotations

import json
import logging
import os
import time
from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, TypeAlias, TypeVar, cast

import angr
import claripy
from angr.exploration_techniques import ExplorationTechnique
from claripy.ast.bv import BV
from tqdm import tqdm

from path_analysis import PathConfig, is_address_reachable, write_path_report
from sharedlib_analysis import (
    ExportFunction,
    SharedLibConfig,
    find_export_functions,
    find_reachable_from_exports,
    write_sharedlib_report,
)
from socket_analysis import (
    FunctionRef,
    SocketConfig,
    SocketEntryFunction,
    find_socket_entry_functions,
    find_socket_reachable_functions,
    install_socket_hooks,
    register_shared_cfg,
    write_socket_report,
)

T = TypeVar("T")
S = TypeVar("S")

# How target offsets are discovered: "basic_block", "function", or an
# explicit list of integer offsets.
Discovery: TypeAlias = str | list[int]

logger = logging.getLogger(__name__)


def default_cores() -> int:
    '''
    The default number of worker threads for the parallel seed-extraction
    phase: one more than the number of available CPU cores, falling back to
    2 when `os.cpu_count()` is unavailable or reports 0.
    '''
    cpu_count = os.cpu_count()
    if cpu_count is None or cpu_count < 1:
        return 2
    return cpu_count + 1


@dataclass
class PathResult:
    '''
    Outcome of a start → end address path generation run. `reached` is True
    when a concrete input (seed) driving the program from the start address to
    the end address was found. `reason` carries a human-readable explanation
    (e.g. the static reachability failure or "reachable"). `seed_path` and
    `path_length` are populated only on success.
    '''
    reached: bool
    reason: str
    seed_path: str | None = None
    path_length: int | None = None


class Timer(ExplorationTechnique):
    '''
    Wall-clock timeout exploration technique. Halts the simulation manager
    once the given number of seconds has elapsed. angr 9.2.x does not ship a
    built-in Timer technique, so a minimal one is provided here.
    '''

    def __init__(self, timeout_seconds: float) -> None:
        '''
        Records the wall-clock budget in seconds. The start time is not
        taken until angr attaches the technique via `setup`.
        '''
        super().__init__()
        self._timeout: float = float(timeout_seconds)
        self._start: float | None = None

    def setup(self, simgr: angr.sim_manager.SimulationManager) -> None:
        '''
        Called by angr when the technique is attached to a simulation
        manager; records the monotonic start time the timeout is measured
        from.
        '''
        self._start = time.monotonic()

    def complete(self, simgr: angr.sim_manager.SimulationManager) -> bool:
        '''
        Returns True once the elapsed wall-clock time since `setup` has
        reached the timeout, telling angr to stop exploring; False before
        that (or if `setup` was never called).
        '''
        if self._start is None:
            return False
        return (time.monotonic() - self._start) >= self._timeout


class StepLimiter(ExplorationTechnique):
    '''
    Step-count limit exploration technique. Halts the simulation manager once
    a total number of individual state steps has been reached.
    '''

    def __init__(self, max_steps: int) -> None:
        '''
        Records the step budget. The step counter starts at zero and is
        incremented by `step_state` as angr steps individual states.
        '''
        super().__init__()
        self._max_steps: int = int(max_steps)
        self._steps: int = 0

    def step_state(self, simgr: angr.sim_manager.SimulationManager,
                   state: angr.SimState, **kwargs
                   ) -> angr.sim_manager.SimulationManager:
        '''
        Counts one state step, then delegates to the simulation manager's
        own `step_state` so exploration proceeds normally.
        '''
        self._steps += 1
        return simgr.step_state(state, **kwargs)

    def complete(self, simgr: angr.sim_manager.SimulationManager) -> bool:
        '''
        Returns True once the total number of state steps has reached the
        budget, telling angr to stop exploring.
        '''
        return self._steps >= self._max_steps


def _is_target_function(func: angr.knowledge_plugins.functions.function.Function,
                        project: angr.Project) -> bool:
    '''
    Returns True if func is a function in the main binary that is a valid
    discovery target. Excludes simprocedures, PLT stubs, and library functions.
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


def find_basic_block_offsets(project: angr.Project,
                             cfg: angr.analyses.CFGFast | None = None) -> list[int]:
    '''
    Stateless helper that returns the address of every basic block in the main
    binary's functions, using the shared project/CFG.
    '''
    if cfg is None:
        cfg = project.analyses.CFGFast()  # type: ignore[operator]
        cfg.normalize()

    offsets: list[int] = []
    seen = set()
    for func_node in cfg.functions.values():
        if not _is_target_function(func_node, project):
            continue
        for block in func_node.blocks:
            if block.addr not in seen:
                seen.add(block.addr)
                offsets.append(block.addr)
    return offsets


def find_function_offsets(project: angr.Project,
                          cfg: angr.analyses.CFGFast | None = None) -> list[int]:
    '''
    Stateless helper that returns the entry address of every function in the
    main binary, using the shared project/CFG.
    '''
    if cfg is None:
        cfg = project.analyses.CFGFast()  # type: ignore[operator]
        cfg.normalize()

    offsets: list[int] = []
    seen = set()
    for func_node in cfg.functions.values():
        if not _is_target_function(func_node, project):
            continue
        if func_node.addr not in seen:
            seen.add(func_node.addr)
            offsets.append(func_node.addr)
    return offsets


def _leaf_targets(offsets: list[int], cfg: angr.analyses.CFGFast,
                  project: angr.Project, discovery: Discovery) -> list[int]:
    '''
    Returns the subset of `offsets` that are safe `find` targets: "leaf"
    targets (ones that do not transitively reach any other target) restricted
    to the program's main body (the code reachable from `main`).

    angr's `explore` stashes a state the moment its PC hits ANY `find` target
    and does not continue stepping from the stashed state. If a target lies on
    a path to another target (an "ancestor"), the state is stashed at the
    ancestor before the downstream (leaf) targets are reached, leaving the
    leaves uncovered. Pruning keeps only the leaves, which are safe places to
    stop.

    Targets are additionally restricted to the main body (the
    functions/blocks reachable from `main`). The C runtime's startup functions
    (`_init`, `frame_dummy`, `__libc_csu_init`, ...) run before `main` and are
    *siblings* of `main` (reached via the `__libc_start_main` simprocedure),
    not ancestors, so leaf-pruning alone would keep them; they must be excluded
    or the state is stashed at a startup function before `main` (and the branch
    functions) are ever reached.

    For `discovery == "function"`, reachability is over the function-level call
    graph (CFG `Ijk_Call` edges, PLT stubs resolved to their real target,
    self-edges ignored). For `discovery == "basic_block"`, reachability is over
    the CFG block graph.

    If `main` is absent from the CFG (or has no blocks), the main-body
    restriction is skipped and only leaf-pruning is applied.

    `offsets` must already have the entry address excluded (done upstream by
    `_select_targets`). The result preserves the order of `offsets`.
    '''
    target_set = set(offsets)

    # Map every block address to the function that owns it (all functions,
    # including PLT stubs, so call edges resolve fully).
    block_to_func: dict[int, angr.knowledge_plugins.functions.function.Function] = {}
    for func in cfg.functions.values():
        for block in func.blocks:
            block_to_func[block.addr] = func

    # Resolve a PLT stub to the real function it jumps to: the function that
    # owns the (single) non-call successor block of the stub's entry block.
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

    # Full function-level call graph (all functions, PLT resolved):
    # caller addr -> set of callee addrs.
    full_calls: dict[int, set[int]] = {}
    for u, v, data in cfg.graph.edges(data=True):
        if not isinstance(data, dict) or data.get("jumpkind") != "Ijk_Call":
            continue
        caller_func = block_to_func.get(u.addr)
        callee_func = block_to_func.get(v.addr)
        if caller_func is None or callee_func is None:
            continue
        callee_addr = plt_target.get(callee_func.addr, callee_func.addr) if callee_func.is_plt else callee_func.addr
        full_calls.setdefault(caller_func.addr, set()).add(callee_addr)

    def _reachable(starts: list[int], graph: Mapping[int, Iterable[int]]) -> set[int]:
        out, stack, seen = set(), list(starts), set()
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            out.add(cur)
            for nxt in graph.get(cur, ()):
                if nxt not in seen:
                    stack.append(nxt)
        return out

    # Main body: the functions/blocks reachable from `main`. Left as None when
    # the restriction cannot be applied (no `main`, or `main` has no blocks),
    # in which case all targets remain candidates.
    main_funcs: set[int] | None = None
    main_blocks: set[int] | None = None
    main = cfg.functions.get("main")
    if main is not None:
        main_funcs = _reachable([main.addr], full_calls)
        entry_blocks = [b.addr for b in main.blocks]
        if entry_blocks:
            succ = {b.addr: [s.addr for s in cfg.graph.successors(b)]
                    for b in cfg.graph.nodes}
            main_blocks = _reachable(entry_blocks, succ)

    if discovery == "function":
        candidates = [a for a in target_set if a in main_funcs] if main_funcs else list(target_set)
        cand_set = set(candidates)
        # Call graph restricted to the candidates.
        calls: dict[int, set[int]] = {a: set() for a in cand_set}
        for caller, callees in full_calls.items():
            if caller in cand_set:
                for callee in callees:
                    if callee in cand_set and callee != caller:
                        calls[caller].add(callee)
        # Prune any candidate that transitively reaches another candidate.
        pruned = set()
        for a in cand_set:
            for b in _reachable([a], calls):
                if b != a:
                    pruned.add(a)
                    break
        kept = cand_set - pruned
    else:
        candidates = [a for a in target_set if a in main_blocks] if main_blocks else list(target_set)
        cand_set = set(candidates)
        addr_to_block = {b.addr: b for b in cfg.graph.nodes}
        # Prune any candidate that can reach another candidate (forward BFS).
        pruned = set()
        for a in cand_set:
            start = addr_to_block.get(a)
            if start is None:
                continue
            stack, seen, hit = [start], {a}, False
            while stack and not hit:
                cur = stack.pop()
                for s in cfg.graph.successors(cur):
                    sa = s.addr
                    if sa in seen:
                        continue
                    seen.add(sa)
                    if sa in cand_set and sa != a:
                        hit = True
                        break
                    stack.append(s)
            if hit:
                pruned.add(a)
        kept = cand_set - pruned

    return [o for o in offsets if o in kept]


@dataclass
class ArgumentDetails:
    '''
    Class to represent a single CLI argument for corpus generation.
    `argument_size` is the argument's size in bytes; `arg_name` is the
    name given to the underlying claripy symbolic variable (unique names
    keep each argument a distinct variable).
    '''
    argument_size: int
    arg_name: str = "arg"

    def get_arg(self) -> BV:
        '''
        Returns a claripy.BV object representing this CLI argument.
        argument_size is in bytes; claripy.BVS expects bits, so multiply by 8.
        '''
        return claripy.BVS(self.arg_name, self.argument_size * 8)


class CorpusGenerator:
    '''
    Orchestrates corpus generation for the four mutually-exclusive modes: standard
    (argv/stdin), socket, shared-library, and start→end path generation (see
    `generate_corpus`).
    '''

    def __init__(self, file: str, arguments: list[ArgumentDetails],
                 max_offsets: int, discovery: Discovery,
                 stdin_size: int = 256, load_libs: bool = True,
                 timeout: int = 300, max_steps: int = 100000,
                 output_dir: str | None = None,
                 arch: str | None = None,
                 num_finds: int | None = None,
                 cores: int | None = None,
                 socket_config: SocketConfig | None = None,
                 sharedlib_config: SharedLibConfig | None = None,
                 path_config: PathConfig | None = None,
                 show_progress: bool = True) -> None:
        '''
        Builds the generator for `file` (path to the binary executable) and
        loads it as an angr `Project`, ready for `generate_corpus`.

        The parameters:
          - `arguments`: list of `ArgumentDetails` describing the symbolic
            CLI arguments (argv[1..N]) to seed the entry state with.
          - `max_offsets`: cap on the number of target offsets to explore;
            -1 or 0 means unlimited (a true cap, see `_select_targets`).
          - `discovery`: how to discover target offsets. "basic_block" finds
            every basic block address, "function" finds every function entry
            address, or a list of explicit integer offsets. Any other value
            raises a `ValueError` with a clear message.
          - `stdin_size`: size in bytes of the symbolic stdin buffer.
          - `load_libs`: whether angr auto-loads the binary's shared
            libraries when the project is created.
          - `timeout`: wall-clock timeout in seconds for the symbolic
            exploration (0 disables the `Timer` guard).
          - `max_steps`: maximum number of state steps for the symbolic
            exploration (0 disables the `StepLimiter` guard).
          - `output_dir`: directory to write seeds and the manifest into;
            `None` means `<binary_name>_corpus` next to the binary (see
            `_resolve_output_dir`).
          - `arch`: optional CPU architecture hint passed through to the
            angr project; `None` lets angr auto-detect.
          - `num_finds`: cap on how many found paths seeds are extracted
            from; `None` uses all found paths.
          - `cores`: number of worker threads for the parallel seed-extraction
            phase (see `default_cores`); `None` uses the platform default
            (`os.cpu_count() + 1`, or 2 when unavailable).
          - `socket_config`: a `SocketConfig` enables socket mode (see
            `generate_corpus`); `None` leaves the standard argv/stdin
            pipeline untouched.
          - `sharedlib_config`: a `SharedLibConfig` enables the
            shared-library analysis pass (see `generate_corpus`); `None`
            leaves the standard argv/stdin pipeline untouched.
          - `path_config`: a `PathConfig` enables start → end address path
            generation (see `generate_corpus`); `None` leaves the existing
            pipeline untouched.
          - `show_progress`: enable tqdm progress bars and angr's built-in
            exploration progress bar; `False` (the `--no-progress` CLI flag)
            disables all of them while keeping the milestone log lines.

        The angr project is loaded once here (with `auto_load_libs` and,
        when provided, `arch`) and shared with the offset-finding logic.
        When socket mode is enabled, `install_socket_hooks` is called right
        after the project load so symbolic exploration models socket I/O
        deterministically; the non-socket path is left untouched. A single
        normalized CFGFast is computed and shared via `register_shared_cfg`
        so the socket reachability analysis does not rebuild a second CFG.
        '''
        self.filename: str = file
        self.argument_details: list[ArgumentDetails] = arguments
        self.max_offsets: int = max_offsets
        # How targets were discovered ("basic_block", "function", or an
        # explicit offset list); stored so the shared-library symbolic pass
        # can pick its find targets with the same semantics.
        self.discovery: Discovery = discovery
        self.stdin_size: int = stdin_size
        self.timeout: int = timeout
        self.max_steps: int = max_steps
        self.output_dir: str | None = output_dir
        self.arch: str | None = arch
        self.num_finds: int | None = num_finds
        # Number of worker threads for the parallel seed-extraction phase.
        # None (the default) resolves to the platform default.
        self.cores: int = cores if cores is not None else default_cores()
        # Socket mode configuration. None means socket mode is off and the
        # pipeline is untouched; a SocketConfig enables socket analysis
        # (see generate_corpus).
        self.socket_config: SocketConfig | None = socket_config
        # Shared-library mode configuration. None means sharedlib mode is off
        # and the pipeline is untouched; a SharedLibConfig will enable the
        # shared-library analysis pass.
        self.sharedlib_config: SharedLibConfig | None = sharedlib_config
        # Path mode configuration. None means path mode is off and the
        # pipeline is untouched; a PathConfig enables start → end address
        # path generation (see generate_corpus).
        self.path_config: PathConfig | None = path_config
        # When False (the --no-progress CLI flag) every progress bar is
        # disabled; the milestone log lines are kept either way.
        self.show_progress: bool = bool(show_progress)

        # Monotonic start timestamp for the elapsed-time lines. Recorded here
        # as a fallback (unit tests call the mode methods directly) and
        # re-recorded at the top of generate_corpus for real runs.
        self._run_start: float = time.monotonic()

        # Per-instance state
        self.arg_corpus: set[bytes] = set()
        self.stdin_corpus: set[bytes] = set()
        self.arg_list: list[str | BV] = []
        self.offsets: list[int] = []
        self._targets: list[int] = []

        # Load the project once and share it with the offset-finding logic.
        # arch is only passed through when provided so angr auto-detects
        # otherwise (useful for raw/bare binaries it cannot auto-detect).
        project_kwargs: dict[str, Any] = {"auto_load_libs": load_libs}
        if self.arch:
            project_kwargs["arch"] = self.arch
            logger.info("Using architecture hint: %s", self.arch)
        logger.info("Loading project...")
        project_start = time.monotonic()
        self.project: angr.Project = angr.Project(self.filename, **project_kwargs)
        logger.info("Project loaded in %.1fs", time.monotonic() - project_start)

        # When socket mode is enabled, install explicit socket hooks right
        # after the project load so symbolic exploration models socket I/O
        # deterministically (independent of angr's default socket
        # simprocedures). The non-socket path is left completely untouched.
        self.socket_hooked_addrs: dict[str, int] = {}
        if self.socket_config is not None and self.socket_config.enabled:
            self.socket_hooked_addrs = install_socket_hooks(self.project, self.socket_config)
            if self.socket_hooked_addrs:
                logger.info(
                    "Installed %d socket hook(s): %s",
                    len(self.socket_hooked_addrs),
                    ", ".join(f"{name} @ 0x{addr:x}"
                              for name, addr
                              in sorted(self.socket_hooked_addrs.items())))
            else:
                logger.warning(
                    "No socket symbols found in %s to hook; socket analysis "
                    "will find no entry functions", self.filename)

        # Compute the CFG once and reuse it
        logger.info("Building CFG...")
        cfg_start = time.monotonic()
        self.cfg: angr.analyses.CFGFast = self.project.analyses.CFGFast()  # type: ignore[operator]
        self.cfg.normalize()
        logger.info("CFG built in %.1fs (%d functions, %d basic blocks)",
                    time.monotonic() - cfg_start,
                    len(self.cfg.functions), len(self.cfg.graph.nodes))
        # Share this CFG with the socket reachability analysis so it does not
        # rebuild a second CFG for the same project.
        register_shared_cfg(self.project, self.cfg)

        if discovery == "basic_block":
            self.offsets = find_basic_block_offsets(self.project, self.cfg)
        elif discovery == "function":
            self.offsets = find_function_offsets(self.project, self.cfg)
        elif isinstance(discovery, list):
            self.offsets = [int(o) for o in discovery]
            if not self.offsets:
                logger.warning(
                    "'discovery' is an empty list; no targets will be explored "
                    "and the corpus will be empty")
        else:
            raise ValueError(f"Invalid discovery type: {discovery}")

    def _select_targets(self) -> list[int]:
        '''
        Finalizes the list of target addresses for the standard pipeline:
        drops the binary's entry address, prunes ancestor targets (see below),
        and then applies the max_offsets cap (a true cap: -1 or 0 means
        unlimited). Returns a deterministic list.

        The entry address is excluded because the exploration's entry state
        starts there: angr's explore technique would stash it as "found" with
        block_count 0 before any instruction executes, terminating the run and
        yielding a single garbage seed. This mirrors the socket pipeline, which
        excludes its entry functions from find targets.

        For `discovery == "function"` and `discovery == "basic_block"`,
        targets are then reduced via `_leaf_targets` to the safe "leaf"
        targets in the program's main body: a target that transitively reaches
        another discovered target is excluded (angr's `explore` stashes a
        state the moment it hits ANY find target and does not continue from it,
        so an ancestor target would be stashed before the downstream leaf
        targets are ever reached), and targets outside the main body (the
        functions/blocks reachable from `main`) are excluded (the C runtime's
        startup functions run before `main` and would otherwise stash the state
        first). `discovery` given as an explicit list of offsets is NOT pruned:
        the user's targets are used verbatim (only the entry address is still
        excluded).

        Known limitation: two mutually-recursive target functions are both
        pruned (neither is a leaf). This is rare; list-of-offsets mode
        remains the escape hatch for forcing specific targets.
        '''
        offsets = self.offsets
        # Exclude the entry address before capping so the cap counts only
        # explorable targets. `project` may be absent on bare instances used
        # by unit tests, so guard the access.
        project = getattr(self, "project", None)
        entry_addr = getattr(project, "entry", None) if project else None
        if entry_addr is not None:
            filtered = [o for o in offsets if o != entry_addr]
            if len(filtered) < len(offsets):
                logger.info(
                    "Excluded entry address 0x%x from find targets "
                    "(%d -> %d targets); the entry state starts there and "
                    "would otherwise be stashed as found before any "
                    "instruction executes",
                    entry_addr, len(offsets), len(filtered))
            offsets = filtered
        # Prune ancestor targets (function/basic_block discovery only). The
        # `cfg is not None` guard keeps bare unit-test instances (no angr
        # project/CFG) working: pruning is a no-op there.
        cfg = getattr(self, "cfg", None)
        if cfg is not None and self.discovery in ("function", "basic_block"):
            pruned = _leaf_targets(offsets, cfg, cast(angr.Project, project), self.discovery)
            if len(pruned) < len(offsets):
                logger.info(
                    "Excluded %d target(s) that are not safe find targets "
                    "(they transitively reach another target, or they lie "
                    "outside the main body reachable from main; a state would "
                    "be stashed before the downstream targets are reached)",
                    len(offsets) - len(pruned))
            offsets = pruned
        if self.max_offsets is not None and self.max_offsets > 0:
            count = min(len(offsets), self.max_offsets)
            if count < len(offsets):
                logger.warning(
                    "max_offsets=%d truncated %d discovered targets to %d",
                    self.max_offsets, len(offsets), count)
        else:
            count = len(offsets)
        return list(offsets[:count])

    def _consumed_stdin(self, state: angr.SimState) -> bytes:
        '''
        Returns the concrete bytes the program read from stdin (fd 0).
        '''
        try:
            stdin_file = state.posix.stdin
            pos = state.solver.eval(stdin_file.pos)
            if pos <= 0:
                return b""
            data, _, _ = stdin_file.read(0, pos)
            return cast(bytes, state.solver.eval(data, cast_to=bytes))
        except Exception:
            return b""

    def _explore_bin(self) -> angr.sim_manager.SimulationManager:
        '''
        Runs the non-socket symbolic exploration and returns the resulting
        simulation manager.

        Selects the capped target list (`_select_targets`), builds a fresh
        entry state seeded with the argument list and a symbolic stdin
        buffer of `stdin_size` bytes, attaches the `StepLimiter` and
        `Timer` resource guards (when enabled), and performs a single
        `simgr.explore(find=targets, num_find=len(targets))` covering every
        target. When there are no targets, a bare simulation manager with
        an unseeded entry state is returned instead.
        '''
        logger.info("Starting binary analysis of %s...", self.filename)

        self._targets = self._select_targets()
        logger.info("Exploring %d target(s) (timeout=%ss, max_steps=%s)",
                    len(self._targets), self.timeout, self.max_steps)

        if not self._targets:
            logger.warning(
                "No targets to explore; the corpus will be empty. Check the "
                "'discovery' setting and 'max_offsets'.")
            state = self.project.factory.entry_state(args=self.arg_list)
            return self.project.factory.simulation_manager(state)

        # Symbolic stdin so programs that read from fd 0 get real input
        stdin = claripy.BVS("stdin", self.stdin_size * 8)

        # A fresh entry state is created here and never shared across explorations
        state = self.project.factory.entry_state(args=self.arg_list, stdin=stdin)

        simgr = self.project.factory.simulation_manager(state)

        # Resource guards
        if self.max_steps and self.max_steps > 0:
            simgr.use_technique(StepLimiter(self.max_steps))
        if self.timeout and self.timeout > 0:
            simgr.use_technique(Timer(self.timeout))

        # A single exploration covering every target address. angr's built-in
        # tqdm-based progress bar (stderr) tracks the exploration; disabled by
        # --no-progress.
        simgr.explore(find=self._targets, num_find=len(self._targets),
                      show_progressbar=self.show_progress)

        return simgr

    def _parallel_map(self, func: Callable[[T], S], items: Iterable[T]) -> list[S]:
        '''
        Applies `func` to each item in `items` using a thread pool sized to
        `self.cores` and returns the results as a list in input order. The Z3
        solver releases the GIL while solving, so threads give real parallelism
        for the per-state `solver.eval` work. With `cores <= 1` (or no items)
        it degrades to a plain serial comprehension.
        '''
        items = list(items)
        if not items or self.cores <= 1:
            return [func(item) for item in items]
        with ThreadPoolExecutor(max_workers=self.cores) as executor:
            return list(executor.map(func, items))

    def _extract_seeds(self, simgr: angr.sim_manager.SimulationManager) -> list[dict[str, object]]:
        '''
        Iterates over every found path and returns a deduplicated list of seeds.
        The per-state solver work (evaluating the argv bit-vectors and the
        consumed stdin) is parallelized across `self.cores` workers (see
        `_parallel_map`); deduplication and ordering stay serial so the output
        is identical to the previous single-threaded behaviour. When num_finds
        is set, only the first num_finds found paths are used.
        '''
        seeds: list[dict[str, object]] = []
        seen_bytes: set[bytes] = set()
        found_states = simgr.stashes.get('found', [])
        if self.num_finds is not None and self.num_finds >= 0:
            if len(found_states) > self.num_finds:
                logger.warning(
                    "--num-finds=%d truncated %d found paths to %d",
                    self.num_finds, len(found_states), self.num_finds)
            found_states = found_states[: self.num_finds]

        def _payload(state: angr.SimState) -> tuple[list[bytes], bytes, bytes, int, int]:
            argv_bytes = [cast(bytes, state.solver.eval(arg, cast_to=bytes)) for arg in self.arg_list[1:]]
            stdin_bytes = self._consumed_stdin(state)
            # Seed layout: resolved argv[1..N] bytes concatenated, followed by
            # the consumed stdin bytes.
            seed_bytes = b"".join(argv_bytes) + stdin_bytes
            return argv_bytes, stdin_bytes, seed_bytes, state.addr, state.history.block_count

        for argv_bytes, stdin_bytes, seed_bytes, addr, path_length in tqdm(
                self._parallel_map(_payload, found_states),
                desc="Extracting seeds",
                disable=None if self.show_progress else True):
            if seed_bytes in seen_bytes:
                continue
            seen_bytes.add(seed_bytes)
            seeds.append({
                "target": addr,
                "argv": argv_bytes,
                "stdin": stdin_bytes,
                "seed": seed_bytes,
                "path_length": path_length,
            })
        return seeds

    def _resolve_output_dir(self) -> str:
        '''
        Returns the configured `output_dir`, or the default
        `<binary_name>_corpus` directory next to the binary when none was
        configured.
        '''
        if self.output_dir:
            return self.output_dir
        base = os.path.dirname(os.path.abspath(self.filename))
        binary_name = os.path.basename(self.filename)
        return os.path.join(base, f"{binary_name}_corpus")

    def _write_seeds(self, seeds: list[dict[str, object]]) -> tuple[str, str]:
        '''
        Writes each seed's bytes as `seed_NNNN.bin` into the output
        directory and a `manifest.json` describing the binary, the seed
        layout, and the per-seed target/argv/stdin/path-length details.

        Returns a tuple of (output_dir, manifest_path).
        '''
        output_dir = self._resolve_output_dir()
        os.makedirs(output_dir, exist_ok=True)

        manifest_seeds: list[dict[str, object]] = []
        manifest = {
            "binary": self.filename,
            "seed_layout": "resolved argv[1..N] bytes concatenated, followed by consumed stdin bytes",
            "seeds": manifest_seeds,
        }
        for i, seed in enumerate(tqdm(seeds, desc="Writing seeds",
                                      disable=None if self.show_progress else True)):
            seed_name = f"seed_{i:04d}.bin"
            with open(os.path.join(output_dir, seed_name), "wb") as f:
                f.write(seed["seed"])
            manifest_seeds.append({
                "file": seed_name,
                "target": hex(cast(int, seed["target"])),
                "argv": [a.hex() for a in cast(list[bytes], seed["argv"])],
                "stdin": cast(bytes, seed["stdin"]).hex(),
                "path_length": seed["path_length"],
            })

        manifest_path = os.path.join(output_dir, "manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
        return output_dir, manifest_path

    def _report_coverage(self, reached_addrs: set[int], seeds: list[dict[str, object]],
                         output_dir: str, manifest_path: str) -> None:
        '''
        Prints the `=== Coverage Report ===` console block: how many of the
        discovered targets were explored, how many of those were reached
        (present in `reached_addrs`), a per-target REACHED/missed line,
        the seed count, and the output directory and manifest paths.
        '''
        targets = self._targets
        reached_count = sum(1 for addr in targets if addr in reached_addrs)
        missed = [addr for addr in targets if addr not in reached_addrs]

        title = "=== Coverage Report ==="
        logger.info(title)
        logger.info("Targets discovered : %d", len(self.offsets))
        logger.info("Targets explored    : %d", len(targets))
        logger.info("Targets reached     : %d", reached_count)
        logger.info("Targets missed      : %d", len(missed))
        logger.info("Seeds written       : %d", len(seeds))
        logger.info("Total seed bytes    : %d",
                    sum(len(cast(bytes, s.get("seed", b""))) for s in seeds))
        run_start = getattr(self, "_run_start", None)
        if run_start is not None:
            logger.info("Elapsed             : %.1fs",
                        time.monotonic() - run_start)
        for addr in targets:
            status = "REACHED" if addr in reached_addrs else "MISSED"
            logger.info("  [%s] %s", status, hex(addr))
        logger.info("Seeds directory     : %s", output_dir)
        logger.info("Manifest            : %s", manifest_path)
        logger.info("=" * len(title))

    def _release_simgr(self, simgr: angr.sim_manager.SimulationManager) -> None:
        '''
        Clears every stash of the simulation manager so its states (and the
        memory they hold) can be garbage collected once exploration is done.
        Failures to clear a stash are swallowed silently.
        '''
        try:
            for stash in list(simgr.stashes.values()):
                stash.clear()
        except Exception:
            pass

    def _run_socket_reachability(self) -> None:
        '''
        Socket mode, `mode: reachability`: static call-graph analysis only.
        Finds the socket entry functions (main-binary functions that call a
        configured read symbol), computes the forward-reachable set, writes
        `socket_report.json` into the output dir, and prints the console
        report. No symbolic exploration is performed.
        '''
        output_dir = self._resolve_output_dir()
        os.makedirs(output_dir, exist_ok=True)

        socket_config = self.socket_config
        if socket_config is None:
            raise RuntimeError("socket_config is required for socket reachability")
        entries = find_socket_entry_functions(self.project, socket_config,
                                              show_progress=self.show_progress)
        if not entries:
            logger.warning(
                "No socket entry functions found (no calls to %s). Check the "
                "'read_syms' setting; the report will be empty.",
                "/".join(socket_config.read_syms))
        reachable, not_reachable = find_socket_reachable_functions(
            self.project, entries, socket_config,
            show_progress=self.show_progress)

        report_path = os.path.join(output_dir, "socket_report.json")
        write_socket_report(
            report_path, self.filename, socket_config,
            entries, reachable, not_reachable)

        self._report_socket_reachability(entries, reachable, not_reachable,
                                         output_dir, report_path)
        run_start = getattr(self, "_run_start", None)
        if run_start is not None:
            logger.info(
                "Analysis complete: %d functions reachable, report written to "
                "%s (in %.1fs)", len(reachable), output_dir,
                time.monotonic() - run_start)
        else:
            logger.info(
                "Analysis complete: %d functions reachable, report written to "
                "%s", len(reachable), output_dir)

    def _report_socket_reachability(self, entries: list[SocketEntryFunction],
                                    reachable: list[FunctionRef],
                                    not_reachable: list[FunctionRef],
                                    output_dir: str, report_path: str,
                                    seeds: list[dict[str, object]] | None = None,
                                    manifest_path: str | None = None) -> None:
        '''
        Prints the `=== Socket Reachability Report ===` console block, in the
        style of `_report_coverage()`. When `seeds` is provided (symbolic
        mode), each reachable-function line is annotated with the seed file(s)
        that reached it (or "no seed" when none was found within the budget),
        and the seed count and manifest path are reported.
        '''
        logger.info("=== Socket Reachability Report ===")
        logger.info("Socket entry functions : %d", len(entries))
        for entry in entries:
            sites = ", ".join(entry.read_call_sites)
            logger.info("  [ENTRY] %s @ %s (read call sites: %s)",
                        entry.name, entry.addr, sites)
        logger.info("Functions reachable    : %d", len(reachable))
        logger.info("Functions not reachable: %d", len(not_reachable))
        # Map target addr -> seed file name(s) for the per-function seed lines
        seed_files_by_addr: dict[int, list[str]] = {}
        if seeds is not None:
            for seed in seeds:
                seed_files_by_addr.setdefault(cast(int, seed["target"]), []).append(cast(str, seed["file"]))
        for ref in reachable:
            if seeds is None:
                logger.info("  [REACHED] %s @ %s", ref.name, ref.addr)
                continue
            files = seed_files_by_addr.get(int(ref.addr, 16))
            if files:
                logger.info("  [REACHED] %s @ %s (seed: %s)",
                            ref.name, ref.addr, ", ".join(files))
            else:
                logger.info("  [REACHED] %s @ %s (no seed)", ref.name, ref.addr)
        for ref in not_reachable:
            logger.info("  [UNREACHABLE] %s @ %s", ref.name, ref.addr)
        logger.info("Total functions        : %d",
                    len(reachable) + len(not_reachable))
        if seeds is not None:
            logger.info("Socket seeds written   : %d", len(seeds))
        logger.info("Report                : %s", report_path)
        if manifest_path is not None:
            logger.info("Manifest            : %s", manifest_path)
        logger.info("Output directory      : %s", output_dir)
        logger.info("===================================")

    def _explore_socket_bin(self, targets: list[int]) -> angr.sim_manager.SimulationManager:
        '''
        Socket symbolic exploration: a fresh entry state (the socket input is
        the hooked symbolic `recv`, so no argv/stdin seeding is needed), the
        existing StepLimiter/Timer resource guards, and a single
        `simgr.explore(find=targets, num_find=len(targets))`.
        '''
        logger.info("Starting socket analysis of %s...", self.filename)

        if not targets:
            logger.warning("No socket targets to explore; the corpus will be empty.")
            state = self.project.factory.entry_state()
            return self.project.factory.simulation_manager(state)

        logger.info("Exploring %d target(s) (timeout=%ss, max_steps=%s)",
                    len(targets), self.timeout, self.max_steps)

        # A fresh entry state; socket reads are modeled by the hooks installed
        # in __init__, so the exploration's input is the socket stream.
        state = self.project.factory.entry_state()
        simgr = self.project.factory.simulation_manager(state)

        # Resource guards (same as the non-socket path)
        if self.max_steps and self.max_steps > 0:
            simgr.use_technique(StepLimiter(self.max_steps))
        if self.timeout and self.timeout > 0:
            simgr.use_technique(Timer(self.timeout))

        # A single exploration covering every socket-reachable target. angr's
        # built-in tqdm-based progress bar (stderr) tracks the exploration;
        # disabled by --no-progress.
        simgr.explore(find=targets, num_find=len(targets),
                      show_progressbar=self.show_progress)

        logger.info("Socket exploration finished; extracting seeds...")
        return simgr

    def _extract_socket_seeds(self, simgr: angr.sim_manager.SimulationManager,
                              addr_to_name: dict[int, str]) -> list[dict[str, object]]:
        '''
        Iterates over every found path and returns a deduplicated list of
        socket seeds. The seed for a state is the raw socket stream: the
        per-state `socket_reads` buffers concatenated in program order. The
        per-state solver work is parallelized across `self.cores` workers (see
        `_parallel_map`); deduplication and ordering stay serial so the output
        is identical to the previous single-threaded behaviour. Each seed
        records the target function, the concrete socket bytes, and the path
        length; the output file name is added by `_write_socket_seeds`.
        '''
        seeds: list[dict[str, object]] = []
        seen: set[tuple[int, bytes]] = set()
        found_states = simgr.stashes.get('found', [])
        if self.num_finds is not None and self.num_finds >= 0:
            if len(found_states) > self.num_finds:
                logger.warning(
                    "--num-finds=%d truncated %d found paths to %d",
                    self.num_finds, len(found_states), self.num_finds)
            found_states = found_states[: self.num_finds]

        def _payload(state: angr.SimState) -> tuple[int, bytes, int]:
            reads = getattr(state, "socket_reads", [])
            socket_bytes = b"".join(
                cast(bytes, state.solver.eval(bv, cast_to=bytes)) for bv in reads)
            return state.addr, socket_bytes, state.history.block_count

        for addr, socket_bytes, path_length in tqdm(
                self._parallel_map(_payload, found_states),
                desc="Extracting socket seeds",
                disable=None if self.show_progress else True):
            key = (addr, socket_bytes)
            if key in seen:
                continue
            seen.add(key)
            seeds.append({
                "function": addr_to_name.get(addr, hex(addr)),
                "target": addr,
                "socket_bytes": socket_bytes,
                "path_length": path_length,
            })
        return seeds

    def _write_socket_seeds(self, seeds: list[dict[str, object]]) -> tuple[str, str]:
        '''
        Writes `socket_seed_NNNN.bin` raw files (the socket stream for each
        seed) and a `manifest.json` with a `socket_seeds` section into the
        output dir. The existing manifest contract (`binary`, `seed_layout`,
        `seeds`) is preserved; the manifest is written even when no seeds are
        found. Returns `(output_dir, manifest_path)`.
        '''
        output_dir = self._resolve_output_dir()
        os.makedirs(output_dir, exist_ok=True)

        manifest_seeds: list[dict[str, object]] = []
        manifest_socket_seeds: list[dict[str, object]] = []
        manifest = {
            "binary": self.filename,
            "seed_layout": "raw socket stream: concatenated socket reads in program order",
            "seeds": manifest_seeds,
            "socket_seeds": manifest_socket_seeds,
        }
        for i, seed in enumerate(tqdm(seeds, desc="Writing socket seeds",
                                      disable=None if self.show_progress else True)):
            seed_name = f"socket_seed_{i:04d}.bin"
            with open(os.path.join(output_dir, seed_name), "wb") as f:
                f.write(seed["socket_bytes"])
            seed["file"] = seed_name
            manifest_socket_seeds.append({
                "file": seed_name,
                "function": seed["function"],
                "target": hex(cast(int, seed["target"])),
                "socket_bytes": cast(bytes, seed["socket_bytes"]).hex(),
                "path_length": seed["path_length"],
            })

        manifest_path = os.path.join(output_dir, "manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
        return output_dir, manifest_path

    def _run_socket_symbolic(self) -> None:
        '''
        Socket mode, `mode: symbolic`: explore with the hooked symbolic socket
        reads and produce concrete socket-stream seeds.

        Targets are the socket-reachable functions (capped by `max_offsets`,
        same semantics as `_select_targets`: -1 or 0 means unlimited), minus
        the socket entry functions themselves. The entry functions are the
        functions that perform the socket read; they sit on the program's main
        path and are reached before any socket input is consumed, so using
        them as `find` targets would stash the state at their entry (yielding
        an empty seed) and terminate the path before it can reach the
        functions called from them. The entry functions are still reported in
        `socket_report.json` and the console report.

        For each found state the per-state `socket_reads` are evaluated to
        concrete bytes (the raw socket stream). The seeds are written as
        `socket_seed_NNNN.bin` plus a `manifest.json` `socket_seeds` section,
        and `socket_report.json` carries the per-function `seeds` section.
        '''
        output_dir = self._resolve_output_dir()
        os.makedirs(output_dir, exist_ok=True)

        socket_config = self.socket_config
        if socket_config is None:
            raise RuntimeError("socket_config is required for socket symbolic mode")
        entries = find_socket_entry_functions(self.project, socket_config,
                                              show_progress=self.show_progress)
        if not entries:
            logger.warning(
                "No socket entry functions found (no calls to %s). Check the "
                "'read_syms' setting; the report will be empty.",
                "/".join(socket_config.read_syms))
        reachable, not_reachable = find_socket_reachable_functions(
            self.project, entries, socket_config,
            show_progress=self.show_progress)

        # Targets = socket-reachable functions minus the socket entry
        # functions (see docstring), capped by max_offsets (same semantics as
        # _select_targets: -1 or 0 means unlimited).
        entry_addrs = {int(e.addr, 16) for e in entries}
        candidate_refs = [ref for ref in reachable if int(ref.addr, 16) not in entry_addrs]
        if self.max_offsets is not None and self.max_offsets > 0:
            target_refs = candidate_refs[: self.max_offsets]
        else:
            target_refs = list(candidate_refs)
        targets = [int(ref.addr, 16) for ref in target_refs]
        addr_to_name = {int(ref.addr, 16): ref.name for ref in target_refs}

        simgr = self._explore_socket_bin(targets)
        seeds = self._extract_socket_seeds(simgr, addr_to_name)
        reached_count = len({cast(int, seed["target"]) for seed in seeds})
        self._release_simgr(simgr)

        output_dir, manifest_path = self._write_socket_seeds(seeds)
        if not seeds:
            logger.warning(
                "No seeds were found. Consider increasing --timeout / "
                "--max-steps, or check the target addresses.")

        report_seeds = [
            {
                "function": seed["function"],
                "addr": hex(cast(int, seed["target"])),
                "socket_bytes": cast(bytes, seed["socket_bytes"]).hex(),
                "path_length": seed["path_length"],
                "file": seed["file"],
            }
            for seed in seeds
        ]
        report_path = os.path.join(output_dir, "socket_report.json")
        write_socket_report(
            report_path, self.filename, socket_config,
            entries, reachable, not_reachable, seeds=report_seeds)

        self._report_socket_reachability(
            entries, reachable, not_reachable, output_dir, report_path,
            seeds=seeds, manifest_path=manifest_path)

        run_start = getattr(self, "_run_start", None)
        elapsed = time.monotonic() - run_start if run_start is not None else None
        if elapsed is not None:
            logger.info(
                "Analysis complete: %d targets reached, %d seeds written to %s "
                "(in %.1fs)", reached_count, len(seeds), output_dir, elapsed)
        else:
            logger.info(
                "Analysis complete: %d targets reached, %d seeds written to %s",
                reached_count, len(seeds), output_dir)

    # ------------------------------------------------------------------
    # Shared-library mode
    # ------------------------------------------------------------------

    def _sharedlib_discovery(self) -> tuple[list[ExportFunction], dict[int, list[FunctionRef]],
                                           list[FunctionRef], list[FunctionRef]]:
        '''
        Runs the static shared-library discovery once: finds the exported
        functions and the forward-reachable set over the call graph (honoring
        `max_depth`). Returns a tuple
        `(exports, per_export, reachable, not_reachable)`; when the binary has
        no exported functions a warning is logged and all four values are empty
        so the callers can degrade gracefully without crashing.
        '''
        sharedlib_config = self.sharedlib_config
        if sharedlib_config is None:
            raise RuntimeError("sharedlib_config is required for sharedlib discovery")
        exports = find_export_functions(self.project, self.cfg)
        if not exports:
            logger.warning(
                "No exported functions found in %s; shared-library analysis "
                "will produce an empty report.", self.filename)
            return [], {}, [], []
        per_export, reachable, not_reachable = find_reachable_from_exports(
            self.project, exports, self.cfg,
            max_depth=sharedlib_config.max_depth)
        return exports, per_export, reachable, not_reachable

    def _run_sharedlib_reachability(self) -> None:
        '''
        Shared-library mode, `mode: reachability`: static call-graph analysis
        only. Finds the exported functions, computes the forward-reachable set,
        writes `sharedlib_report.json` into the output dir, and prints the
        console report. No symbolic exploration is performed.
        '''
        output_dir = self._resolve_output_dir()
        os.makedirs(output_dir, exist_ok=True)

        exports, per_export, reachable, not_reachable = self._sharedlib_discovery()

        sharedlib_config = self.sharedlib_config
        if sharedlib_config is None:
            raise RuntimeError("sharedlib_config is required for sharedlib reachability")
        report_path = os.path.join(output_dir, "sharedlib_report.json")
        write_sharedlib_report(
            report_path, self.filename, sharedlib_config,
            exports, reachable, not_reachable)

        self._report_sharedlib(exports, per_export, reachable, not_reachable,
                               output_dir, report_path)
        run_start = getattr(self, "_run_start", None)
        if run_start is not None:
            logger.info(
                "Analysis complete: %d functions reachable, report written to "
                "%s (in %.1fs)", len(reachable), output_dir,
                time.monotonic() - run_start)
        else:
            logger.info(
                "Analysis complete: %d functions reachable, report written to "
                "%s", len(reachable), output_dir)

    def _report_sharedlib(self, exports: list[ExportFunction],
                          per_export: dict[int, list[FunctionRef]],
                          reachable: list[FunctionRef], not_reachable: list[FunctionRef],
                          output_dir: str, report_path: str,
                          seeds: list[dict[str, object]] | None = None,
                          manifest_path: str | None = None) -> None:
        '''
        Prints the `=== Shared Library Report ===` console block, in the style
        of `_report_socket_reachability()`. Each export is listed with the
        number of functions reachable from it; when `seeds` is provided
        (symbolic mode) the seed count and manifest path are reported.
        '''
        logger.info("=== Shared Library Report ===")
        logger.info("Exports discovered     : %d", len(exports))
        for export in exports:
            count = len(per_export.get(int(export.addr, 16), []))
            logger.info("  [EXPORT] %s @ %s (reachable: %d)",
                        export.name, export.addr, count)
        logger.info("Functions reachable    : %d", len(reachable))
        logger.info("Functions not reachable: %d", len(not_reachable))
        for ref in not_reachable:
            logger.info("  [UNREACHABLE] %s @ %s", ref.name, ref.addr)
        logger.info("Total functions        : %d",
                    len(reachable) + len(not_reachable))
        if seeds is not None:
            logger.info("Sharedlib seeds written: %d", len(seeds))
        logger.info("Report                : %s", report_path)
        if manifest_path is not None:
            logger.info("Manifest            : %s", manifest_path)
        logger.info("Output directory      : %s", output_dir)
        logger.info("===================================")

    # ------------------------------------------------------------------
    # Start → End address path generation
    # ------------------------------------------------------------------
    def _run_path_mode(self) -> PathResult:
        '''
        Runs the start → end address path generation pipeline.

        Stage 1 is a fast static block-level reachability pre-check over the
        normalized CFG graph (`is_address_reachable`); when it reports the end
        address is unreachable the run stops immediately with a "not possible"
        `PathResult`. Stage 2 is a symbolic exploration from a start state
        (`_build_start_state`) with the end address as the sole `find` target;
        on success the concrete input (seed) is extracted (`_extract_path_seed`),
        written to the output directory, and a `path_manifest.json` report is
        emitted. Returns a `PathResult` describing the outcome.
        '''
        logger.info("Starting path analysis of %s...", self.filename)

        cfg = self.path_config
        if cfg is None:
            raise RuntimeError("path_config is required for path mode")
        start_addr, end_addr = cfg.start_addr, cfg.end_addr

        output_dir = self._resolve_output_dir()
        os.makedirs(output_dir, exist_ok=True)
        report_path = os.path.join(output_dir, "path_manifest.json")
        budget: dict[str, object] = {"timeout": self.timeout, "max_steps": self.max_steps}

        # Stage 1: static pre-check (fast "not possible" path)
        reachable, reason = is_address_reachable(self.cfg, start_addr, end_addr)
        if not reachable:
            write_path_report(report_path, self.filename, cfg, False, reason,
                              budget=budget)
            logger.warning("No path: %s", reason)
            self._report_path(False, reason, None, None, output_dir, report_path)
            logger.warning(
                "No path found; exiting with code 3 (see the Path Report above)")
            return PathResult(reached=False, reason=reason)

        # Stage 2: symbolic exploration
        logger.info("Path is statically reachable; starting symbolic exploration...")
        start_state, arg_bvs = self._build_start_state(start_addr)

        simgr = self.project.factory.simulation_manager(start_state)
        if self.max_steps and self.max_steps > 0:
            simgr.use_technique(StepLimiter(self.max_steps))
        if self.timeout and self.timeout > 0:
            simgr.use_technique(Timer(self.timeout))

        simgr.explore(find=[end_addr], num_find=1,
                      show_progressbar=self.show_progress)

        found = simgr.stashes.get('found', [])
        if not found:
            reason = (f"no input found to reach 0x{end_addr:x} within the "
                      f"step/timeout budget")
            self._release_simgr(simgr)
            write_path_report(report_path, self.filename, cfg, False, reason,
                              budget=budget)
            logger.warning("No path: %s", reason)
            self._report_path(False, reason, None, None, output_dir, report_path)
            logger.warning(
                "No path found; exiting with code 3 (see the Path Report above)")
            return PathResult(reached=False, reason=reason)

        argv_bytes, stdin_bytes, seed, path_length = self._extract_path_seed(
            simgr, arg_bvs)
        self._release_simgr(simgr)

        seed_name = "path_seed_0000.bin"
        seed_path = os.path.join(output_dir, seed_name)
        with open(seed_path, "wb") as f:
            f.write(seed)

        write_path_report(
            report_path, self.filename, cfg, True, "reachable",
            seed_path=seed_name, path_length=path_length, budget=budget,
            argv_bytes=argv_bytes, stdin_bytes=stdin_bytes, seed_bytes=seed)

        run_start = getattr(self, "_run_start", None)
        if run_start is not None:
            logger.info(
                "Path found: 0x%x -> 0x%x (%d blocks); seed written to %s "
                "(in %.1fs)",
                start_addr, end_addr, path_length, seed_path,
                time.monotonic() - run_start)
        else:
            logger.info(
                "Path found: 0x%x -> 0x%x (%d blocks); seed written to %s",
                start_addr, end_addr, path_length, seed_path)
        self._report_path(True, "reachable", seed_path, path_length,
                          output_dir, report_path)
        return PathResult(reached=True, reason="reachable",
                          seed_path=seed_path, path_length=path_length)

    def _build_start_state(self, start_addr: int) -> tuple[angr.SimState, list[BV]]:
        '''
        Builds the initial state for path exploration at `start_addr`.

        When `start_addr` is the binary's entry point, a normal entry state is
        used (seeded with the argument list and a symbolic stdin buffer), so the
        whole program is exercised. Otherwise a blank state at `start_addr` is
        used with a usable stack; when `with_args` is set, fresh symbolic
        arguments are placed in the argument registers.

        Returns a tuple `(state, arg_bvs)` where `arg_bvs` are the symbolic
        argument bit-vectors (empty when none were seeded).
        '''
        path_config = self.path_config
        if path_config is None:
            raise RuntimeError("path_config is required for building the start state")
        arg_bvs: list[BV] = []
        if start_addr == self.project.entry:
            arg_bvs = [arg.get_arg() for arg in self.argument_details]
            self.arg_list = [self.filename]
            self.arg_list.extend(arg_bvs)
            stdin = claripy.BVS("stdin", self.stdin_size * 8)
            state = self.project.factory.entry_state(args=self.arg_list,
                                                     stdin=stdin)
            return state, arg_bvs

        state = self.project.factory.blank_state(addr=start_addr)
        self._setup_stack(state, start_addr)
        if path_config.with_args:
            arg_bvs = [arg.get_arg() for arg in self.argument_details]
            self._place_args(state, arg_bvs)
        return state, arg_bvs

    def _extract_path_seed(self, simgr: angr.sim_manager.SimulationManager,
                           arg_bvs: list[BV]) -> tuple[bytes, bytes, bytes, int]:
        '''
        Extracts the concrete input for a found path. The seed is the resolved
        argv bytes (the seeded argument bit-vectors, evaluated in order)
        concatenated with the consumed stdin bytes, matching the standard seed
        layout. Returns a tuple
        `(argv_bytes, stdin_bytes, seed_bytes, path_length)`.
        '''
        state = simgr.stashes.get('found', [])[0]
        argv_bytes = (b"".join(
            cast(bytes, state.solver.eval(bv, cast_to=bytes)) for bv in arg_bvs)
            if arg_bvs else b"")
        stdin_bytes = self._consumed_stdin(state)
        seed_bytes = argv_bytes + stdin_bytes
        return argv_bytes, stdin_bytes, seed_bytes, state.history.block_count

    def _report_path(self, reached: bool, reason: str, seed_path: str | None,
                     path_length: int | None, output_dir: str, report_path: str) -> None:
        '''
        Prints the `=== Path Report ===` console block summarizing the start →
        end address path generation run.
        '''
        cfg = self.path_config
        if cfg is None:
            raise RuntimeError("path_config is required for the path report")
        logger.info("=== Path Report ===")
        logger.info("Start address        : 0x%x", cfg.start_addr)
        logger.info("End address          : 0x%x", cfg.end_addr)
        logger.info("Reached              : %s", "yes" if reached else "no")
        logger.info("Reason               : %s", reason)
        if reached:
            logger.info("Path length (blocks) : %d", path_length)
            logger.info("Seed file            : %s", seed_path)
        logger.info("Report               : %s", report_path)
        logger.info("Output directory     : %s", output_dir)
        logger.info("=======================")

    def _sharedlib_find_targets(self, reachable: list[FunctionRef], export_addr: int) -> list[int]:
        '''
        Computes the `find` targets for one export's symbolic exploration.

        For `discovery: basic_block` (the default) a target is a basic block
        that is a natural "endpoint" of a path: a block with at most one
        successor (a function return, a leaf, or a fall-through) that belongs
        to one of the reachable functions. Two exclusions are applied:

        * The export's own entry block is excluded because the exploration
          starts there and angr would immediately stash the initial state
          (yielding an empty seed).
        * Branch-point blocks (more than one successor) are excluded because
          stashing a state at a `find` block stops it from being stepped into
          its successors, which would prevent the downstream blocks from ever
          being reached.

        The set of candidate blocks is built from the basic blocks of the
        reachable functions (mirroring `find_basic_block_offsets`), not from
        the raw CFG graph, so that only blocks inside reachable functions are
        considered. For `discovery: function` the targets are the entry
        offsets of the reachable functions (minus the export itself),
        mirroring the standard pipeline's function discovery.
        '''
        if self.discovery == "function":
            targets = [
                int(ref.addr, 16) for ref in reachable
                if int(ref.addr, 16) != export_addr
            ]
        else:
            if isinstance(self.discovery, list):
                if not getattr(self, "_offset_list_warned", False):
                    self._offset_list_warned = True
                    logger.warning(
                        "offset_list discovery in sharedlib mode: treating "
                        "offsets as basic-block targets")
            reachable_entries = {int(ref.addr, 16) for ref in reachable}
            block_addrs: set[int] = set()
            for func_node in self.cfg.functions.values():
                if func_node.addr not in reachable_entries:
                    continue
                for block in func_node.blocks:
                    block_addrs.add(block.addr)
            targets = []
            for block in self.cfg.graph.nodes:
                addr = block.addr
                if addr == export_addr or addr not in block_addrs:
                    continue
                if len(list(self.cfg.graph.successors(block))) > 1:
                    continue
                targets.append(addr)
            targets.sort()
        if self.max_offsets is not None and self.max_offsets > 0:
            return targets[: self.max_offsets]
        return targets

    def _place_args(self, state: angr.SimState, arg_bvs: list[BV]) -> None:
        '''
        Places the symbolic argument bit-vectors into the calling-convention
        argument registers of `state`, in order. The SysV AMD64 convention
        (rdi, rsi, rdx, rcx, r8, r9) is supported directly; ARM64 (x0..x5),
        ARM (r0..r3), and MIPS ($a0..$a3) are best-effort. When `arg_count`
        exceeds the number of argument registers, the remaining arguments are
        pushed onto the stack in argument order (first stack argument at the
        lowest address, the conventional SysV layout).
        '''
        arch = state.arch.name
        reg_table = {
            "AMD64": ("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
            "ARM64": ("x0", "x1", "x2", "x3", "x4", "x5"),
            "ARM": ("r0", "r1", "r2", "r3"),
            "MIPS32": ("$a0", "$a1", "$a2", "$a3"),
            "MIPS64": ("$a0", "$a1", "$a2", "$a3"),
        }
        regs = reg_table.get(arch)
        if regs is None:
            logger.warning(
                "No argument-register mapping for architecture %s; placing "
                "arguments best-effort in the first general-purpose registers.",
                arch)
            # Fall back to the architecture's general-purpose registers,
            # excluding the stack pointer, the program counter, and any
            # flag/status registers so arguments are never placed in a
            # non-general-purpose register.
            sp_offset = getattr(state.arch, "sp_offset", None)
            gp_regs = [
                r.name for r in state.arch.register_list
                if getattr(r, "general_purpose", False)
                and (sp_offset is None or r.vex_offset != sp_offset)
                and r.name.lower() not in ("rip", "eip", "pc", "ip")
                and "flag" not in r.name.lower()
            ]
            regs = tuple(gp_regs)
        for i, bv in enumerate(arg_bvs):
            if i < len(regs):
                setattr(state.regs, regs[i], bv)
            else:
                # Beyond the register window: place the remaining arguments on
                # the stack in argument order (first stack argument at the
                # lowest address, just above the dummy return address), which
                # is the conventional SysV layout. Store at the current sp and
                # advance sp upward; angr's stack_push() pushes below sp and
                # would clobber the return address.
                sp = state.regs.sp
                state.memory.store(sp, bv, size=state.arch.bytes)
                state.regs.sp = sp + state.arch.bytes
        if len(arg_bvs) > len(regs):
            logger.warning(
                "arg_count %d exceeds the %d argument registers of %s; the "
                "remaining %d argument(s) were pushed on the stack.",
                len(arg_bvs), len(regs), arch, len(arg_bvs) - len(regs))

    def _setup_stack(self, state: angr.SimState, return_addr: int) -> None:
        '''
        Gives `state` a usable stack so that a `ret` at the end of the export
        does not fault: a fresh writable region is allocated, a dummy return
        address (the export's own entry) is placed at its base, and `sp` is
        pointed just past it. Must be called before `_place_args` so that any
        stack-overflow argument pushes have a valid `sp`.
        '''
        # Derive the stack base from the architecture width so the address
        # fits the address space: 0x7f000000 for 32-bit states, the existing
        # 0x7f1000000000 for 64-bit states (unchanged on x86-64).
        stack_base = 0x7f000000 if state.arch.bits == 32 else 0x7f1000000000
        state.memory.store(stack_base, claripy.BVV(return_addr, cast(int, state.arch.bits)))
        state.regs.sp = stack_base + (cast(int, state.arch.bits) // 8)

    def _explore_sharedlib_export(self, export_addr: int, targets: list[int],
                                  export_name: str | None = None
                                  ) -> tuple[angr.sim_manager.SimulationManager, list[BV]]:
        '''
        Symbolic exploration of a single exported function: a fresh blank state
        at the export's entry, a usable stack, fresh symbolic arguments placed
        in the argument registers, the existing StepLimiter/Timer resource
        guards, and a single `simgr.explore(find=targets, num_find=...)`.

        Returns a tuple `(simgr, arg_bvs)`; the caller is responsible for
        releasing `simgr` via `_release_simgr`.
        '''
        sharedlib_config = self.sharedlib_config
        if sharedlib_config is None:
            raise RuntimeError("sharedlib_config is required for sharedlib exploration")
        arg_bvs: list[BV] = [
            claripy.BVS(f"arg{i}", sharedlib_config.arg_size * 8)
            for i in range(sharedlib_config.arg_count)
        ]
        state = self.project.factory.blank_state(addr=export_addr)
        self._setup_stack(state, export_addr)
        self._place_args(state, arg_bvs)

        simgr = self.project.factory.simulation_manager(state)
        if self.max_steps and self.max_steps > 0:
            simgr.use_technique(StepLimiter(self.max_steps))
        if self.timeout and self.timeout > 0:
            simgr.use_technique(Timer(self.timeout))

        if not targets:
            if export_name is not None:
                logger.info(
                    "No sharedlib targets for export %s @ %s; skipping its "
                    "exploration.", export_name, hex(export_addr))
            else:
                logger.info(
                    "No sharedlib targets for export at %s; skipping its "
                    "exploration.", hex(export_addr))
            return simgr, arg_bvs

        simgr.explore(find=targets, num_find=len(targets),
                      show_progressbar=self.show_progress)
        return simgr, arg_bvs

    def _extract_sharedlib_seeds(self, simgr: angr.sim_manager.SimulationManager,
                                 arg_bvs: list[BV],
                                 export_name: str, export_addr: int) -> list[dict[str, object]]:
        '''
        Iterates over every found path of a single export's exploration and
        returns a deduplicated list of argument seeds. The seed for a state is
        the concrete bytes of each symbolic argument (evaluated in order)
        concatenated: `arg0 || arg1 || ... || argN-1`. The per-state solver
        work is parallelized across `self.cores` workers (see `_parallel_map`);
        deduplication and ordering stay serial so the output is identical to
        the previous single-threaded behaviour. Each seed records the export,
        the target block, the per-argument hex bytes, the full seed bytes, and
        the path length; the output file name is added by
        `_write_sharedlib_seeds`.
        '''
        seeds: list[dict[str, object]] = []
        seen: set[tuple[int, bytes]] = set()
        found_states = simgr.stashes.get('found', [])
        if self.num_finds is not None and self.num_finds >= 0:
            if len(found_states) > self.num_finds:
                logger.warning(
                    "--num-finds=%d truncated %d found paths to %d",
                    self.num_finds, len(found_states), self.num_finds)
            found_states = found_states[: self.num_finds]

        def _payload(state: angr.SimState) -> tuple[int, list[bytes], bytes, int]:
            argv = [
                cast(bytes, state.solver.eval(bv, cast_to=bytes)) for bv in arg_bvs
            ]
            seed_bytes = b"".join(argv)
            return state.addr, argv, seed_bytes, state.history.block_count

        for addr, argv, seed_bytes, path_length in tqdm(
                self._parallel_map(_payload, found_states),
                desc="Extracting sharedlib seeds",
                disable=None if self.show_progress else True):
            key = (addr, seed_bytes)
            if key in seen:
                continue
            seen.add(key)
            seeds.append({
                "export": export_name,
                "export_addr": export_addr,
                "target": addr,
                "argv": argv,
                "seed": seed_bytes,
                "path_length": path_length,
            })
        return seeds

    def _write_sharedlib_seeds(self, seeds: list[dict[str, object]]) -> tuple[str, str]:
        '''
        Writes `seed_NNNN.bin` raw files (the concatenated argument bytes for
        each seed) and a `manifest.json` with a `seeds` section into the
        output dir. The manifest records the binary, the seed layout, and the
        per-seed export/target/argv/path-length details. The manifest is
        written even when no seeds are found. Returns `(output_dir,
        manifest_path)`.
        '''
        output_dir = self._resolve_output_dir()
        os.makedirs(output_dir, exist_ok=True)

        sharedlib_config = self.sharedlib_config
        if sharedlib_config is None:
            raise RuntimeError("sharedlib_config is required for sharedlib seed writing")
        arg_count = sharedlib_config.arg_count
        layout = " || ".join(f"arg{i}" for i in range(arg_count))
        manifest_seeds: list[dict[str, object]] = []
        manifest = {
            "binary": self.filename,
            "seed_layout": layout,
            "seeds": manifest_seeds,
        }
        for i, seed in enumerate(tqdm(seeds, desc="Writing sharedlib seeds",
                                      disable=None if self.show_progress else True)):
            seed_name = f"seed_{i:04d}.bin"
            with open(os.path.join(output_dir, seed_name), "wb") as f:
                f.write(seed["seed"])
            seed["file"] = seed_name
            manifest_seeds.append({
                "file": seed_name,
                "export": seed["export"],
                "export_addr": hex(cast(int, seed["export_addr"])),
                "target": hex(cast(int, seed["target"])),
                "argv": [a.hex() for a in cast(list[bytes], seed["argv"])],
                "seed": cast(bytes, seed["seed"]).hex(),
                "path_length": seed["path_length"],
            })

        manifest_path = os.path.join(output_dir, "manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
        return output_dir, manifest_path

    def _run_sharedlib_symbolic(self) -> None:
        '''
        Shared-library mode, `mode: symbolic`: explore each exported function
        with fresh symbolic arguments and produce concrete argument seeds.

        For each export a fresh exploration is run (see
        `_explore_sharedlib_export`): a blank state at the export's entry, a
        usable stack, and fresh symbolic arguments placed in the argument
        registers. The `find` targets are the endpoint basic blocks of the
        reachable functions (see `_sharedlib_find_targets`), capped by
        `max_offsets`. For each found state the symbolic arguments are
        evaluated to concrete bytes and concatenated into a seed; seeds are
        deduplicated by their bytes. The seeds are written as `seed_NNNN.bin`
        plus a `manifest.json`, and `sharedlib_report.json` carries the
        per-seed `seeds` section.
        '''
        logger.info("Starting shared library analysis of %s...", self.filename)

        output_dir = self._resolve_output_dir()
        os.makedirs(output_dir, exist_ok=True)

        sharedlib_config = self.sharedlib_config
        if sharedlib_config is None:
            raise RuntimeError("sharedlib_config is required for sharedlib symbolic mode")
        exports, per_export, reachable, not_reachable = self._sharedlib_discovery()
        logger.info("Exploring %d exported function(s) (timeout=%ss, max_steps=%s)",
                    len(exports), self.timeout, self.max_steps)

        all_seeds: list[dict[str, object]] = []
        for index, export in enumerate(exports, 1):
            export_addr = int(export.addr, 16)
            logger.info("Exploring export %d/%d: %s @ 0x%x",
                        index, len(exports), export.name, export_addr)
            # Only the functions reachable from *this* export can actually be
            # reached during its exploration, so the find targets are drawn
            # from the per-export reachable set (falling back to the global
            # union if the export is somehow missing from `per_export`).
            export_reachable = per_export.get(export_addr, reachable)
            targets = self._sharedlib_find_targets(export_reachable, export_addr)
            simgr, arg_bvs = self._explore_sharedlib_export(
                export_addr, targets, export_name=export.name)
            seeds = self._extract_sharedlib_seeds(
                simgr, arg_bvs, export.name, export_addr)
            self._release_simgr(simgr)
            all_seeds.extend(seeds)

        output_dir, manifest_path = self._write_sharedlib_seeds(all_seeds)
        if not all_seeds:
            logger.warning(
                "No seeds were found. Consider increasing --timeout / "
                "--max-steps, or check the target addresses.")

        report_seeds = [
            {
                "export": seed["export"],
                "export_addr": hex(cast(int, seed["export_addr"])),
                "target": hex(cast(int, seed["target"])),
                "argv": [a.hex() for a in cast(list[bytes], seed["argv"])],
                "seed": cast(bytes, seed["seed"]).hex(),
                "path_length": seed["path_length"],
                "file": seed["file"],
            }
            for seed in all_seeds
        ]
        report_path = os.path.join(output_dir, "sharedlib_report.json")
        write_sharedlib_report(
            report_path, self.filename, sharedlib_config,
            exports, reachable, not_reachable, seeds=report_seeds)

        self._report_sharedlib(exports, per_export, reachable, not_reachable,
                               output_dir, report_path,
                               seeds=all_seeds, manifest_path=manifest_path)

        reached_targets = len({cast(int, seed["target"]) for seed in all_seeds})
        run_start = getattr(self, "_run_start", None)
        elapsed = time.monotonic() - run_start if run_start is not None else None
        if elapsed is not None:
            logger.info(
                "Analysis complete: %d targets reached, %d seeds written to %s "
                "(in %.1fs)", reached_targets, len(all_seeds), output_dir, elapsed)
        else:
            logger.info(
                "Analysis complete: %d targets reached, %d seeds written to %s",
                reached_targets, len(all_seeds), output_dir)

    def generate_corpus(self) -> PathResult | None:
        '''
        Runs the full corpus generation pipeline for the configured binary.
        Returns a `PathResult` when path mode is enabled (see
        `_run_path_mode`), and `None` for all other modes.

        In shared-library mode (`sharedlib_config` is not None), the branch is
        decided by `mode`: "reachability" runs the static-only pass
        (`_run_sharedlib_reachability`) and skips symbolic exploration
        entirely, while "symbolic" explores each exported function with fresh
        symbolic arguments and writes argument seeds
        (`_run_sharedlib_symbolic`).

        In socket mode (`socket_config` is not None), the branch is decided
        by `mode`: "reachability" runs the static-only pass
        (`_run_socket_reachability`) and skips symbolic exploration
        entirely, while "symbolic" explores with the hooked symbolic socket
        reads and writes socket-stream seeds (`_run_socket_symbolic`).

        In non-socket mode the standard pipeline runs: the argument list is
        built from the `ArgumentDetails`, the binary is explored symbolically
        (`_explore_bin`), seeds are extracted from the found paths, written
        to the output directory with a manifest (`_write_seeds`), and a
        coverage report is printed (`_report_coverage`).
        '''
        # Record the run start for the elapsed-time lines in every mode path.
        self._run_start = time.monotonic()

        # Path mode: start → end address path generation. Runs the static
        # reachability pre-check and (when reachable) a symbolic exploration,
        # and returns a PathResult describing the outcome.
        if self.path_config is not None:
            return self._run_path_mode()

        # Shared-library mode: reachability is a static-only pass that skips
        # symbolic exploration entirely; symbolic mode explores each exported
        # function with fresh symbolic arguments and writes argument seeds.
        if self.sharedlib_config is not None:
            if self.sharedlib_config.mode == "reachability":
                self._run_sharedlib_reachability()
                return None
            self._run_sharedlib_symbolic()
            return None

        # Socket mode: reachability is a static-only pass that skips symbolic
        # exploration entirely; symbolic mode explores with the hooked
        # symbolic socket reads and writes socket-stream seeds.
        if self.socket_config is not None:
            if self.socket_config.mode == "reachability":
                self._run_socket_reachability()
                return None
            self._run_socket_symbolic()
            return None

        self.arg_list = [self.filename]
        for arg in self.argument_details:
            self.arg_list.append(arg.get_arg())

        simgr = self._explore_bin()

        seeds = self._extract_seeds(simgr)
        reached_addrs = {state.addr for state in simgr.stashes.get('found', [])}

        # Release the simulation manager so its states are not retained
        self._release_simgr(simgr)

        output_dir, manifest_path = self._write_seeds(seeds)
        self._report_coverage(reached_addrs, seeds, output_dir, manifest_path)

        if not seeds:
            logger.warning(
                "No seeds were found. Consider increasing --timeout / "
                "--max-steps, or check the target addresses.")
        run_start = getattr(self, "_run_start", None)
        elapsed = time.monotonic() - run_start if run_start is not None else None
        if elapsed is not None:
            logger.info(
                "Analysis complete: %d targets reached, %d seeds written to %s "
                "(in %.1fs)", len(reached_addrs), len(seeds), output_dir, elapsed)
        else:
            logger.info(
                "Analysis complete: %d targets reached, %d seeds written to %s",
                len(reached_addrs), len(seeds), output_dir)
        return None
