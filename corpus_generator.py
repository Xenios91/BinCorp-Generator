'''
Module for defining classes related to corpus generation
'''

import json
import logging
import os
import time
from typing import Optional

import angr
import claripy
from angr.exploration_techniques import ExplorationTechnique

logger = logging.getLogger(__name__)


class Timer(ExplorationTechnique):
    '''
    Wall-clock timeout exploration technique. Halts the simulation manager
    once the given number of seconds has elapsed. angr 9.2.x does not ship a
    built-in Timer technique, so a minimal one is provided here.
    '''

    def __init__(self, timeout_seconds: float) -> None:
        super().__init__()
        self._timeout = float(timeout_seconds)
        self._start: Optional[float] = None

    def setup(self, simgr):
        self._start = time.monotonic()

    def complete(self, simgr):
        if self._start is None:
            return False
        return (time.monotonic() - self._start) >= self._timeout


class StepLimiter(ExplorationTechnique):
    '''
    Step-count limit exploration technique. Halts the simulation manager once
    a total number of individual state steps has been reached.
    '''

    def __init__(self, max_steps: int) -> None:
        super().__init__()
        self._max_steps = int(max_steps)
        self._steps = 0

    def step_state(self, simgr, state, **kwargs):
        self._steps += 1
        return simgr.step_state(state, **kwargs)

    def complete(self, simgr):
        return self._steps >= self._max_steps


def _is_target_function(func, project) -> bool:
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


def find_basic_block_offsets(project, cfg=None) -> list[int]:
    '''
    Stateless helper that returns the address of every basic block in the main
    binary's functions, using the shared project/CFG.
    '''
    if cfg is None:
        cfg = project.analyses.CFGFast()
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


def find_function_offsets(project, cfg=None) -> list[int]:
    '''
    Stateless helper that returns the entry address of every function in the
    main binary, using the shared project/CFG.
    '''
    if cfg is None:
        cfg = project.analyses.CFGFast()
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


class ArgumentDetails():
    '''
    Class to represent a single CLI argument for corpus generation
    '''
    arg_name: str
    argument_size: int  # size in bytes

    def __init__(self, argument_size: int, arg_name: str = "arg") -> None:
        self.arg_name = arg_name
        self.argument_size = argument_size

    def get_arg(self) -> claripy.BV:
        '''
        Returns a claripy.BV object representing this CLI argument.
        argument_size is in bytes; claripy.BVS expects bits, so multiply by 8.
        '''
        return claripy.BVS(self.arg_name, self.argument_size * 8)


class CorpusGenerator():
    '''
    Class CorpusGenerator is used to generate a test corpus for a binary executable
    '''

    def __init__(self, file: str, arguments: list, max_offsets: int, discovery,
                 stdin_size: int = 256, load_libs: bool = True,
                 timeout: int = 300, max_steps: int = 100000,
                 output_dir: Optional[str] = None,
                 arch: Optional[str] = None,
                 num_finds: Optional[int] = None) -> None:
        self.filename = file
        self.argument_details = arguments
        self.max_offsets = max_offsets
        self.stdin_size = stdin_size
        self.timeout = timeout
        self.max_steps = max_steps
        self.output_dir = output_dir
        self.arch = arch
        self.num_finds = num_finds

        # Instance state (previously class-level, which was shared across instances)
        self.arg_corpus: set = set()
        self.stdin_corpus: set = set()
        self.arg_list: list = []
        self.offsets: list[int] = []
        self._targets: list[int] = []

        # Load the project once and share it with the offset-finding logic.
        # arch is only passed through when provided so angr auto-detects
        # otherwise (useful for raw/bare binaries it cannot auto-detect).
        project_kwargs: dict = {"auto_load_libs": load_libs}
        if self.arch:
            project_kwargs["arch"] = self.arch
        self.project = angr.Project(self.filename, **project_kwargs)

        # Compute the CFG once and reuse it
        self.cfg = self.project.analyses.CFGFast()
        self.cfg.normalize()

        if discovery == "basic_block":
            self.offsets = find_basic_block_offsets(self.project, self.cfg)
        elif discovery == "function":
            self.offsets = find_function_offsets(self.project, self.cfg)
        elif isinstance(discovery, list):
            self.offsets = [int(o) for o in discovery]
        else:
            raise Exception(f"Invalid discovery type: {discovery}")

    def _select_targets(self) -> list[int]:
        '''
        Applies the max_offsets cap (a true cap: -1 or 0 means unlimited) and
        returns a deterministic list of target addresses.
        '''
        offsets = self.offsets
        if self.max_offsets is not None and self.max_offsets > 0:
            count = min(len(offsets), self.max_offsets)
        else:
            count = len(offsets)
        return list(offsets[:count])

    def _consumed_stdin(self, state) -> bytes:
        '''
        Returns the concrete bytes the program read from stdin (fd 0).
        '''
        try:
            stdin_file = state.posix.stdin
            pos = state.solver.eval(stdin_file.pos)
            if pos <= 0:
                return b""
            data, _, _ = stdin_file.read(0, pos)
            return state.solver.eval(data, cast_to=bytes)
        except Exception:
            return b""

    def _explore_bin(self):
        logger.info("Starting Binary Analysis... Go grab a coffee because this may take a while...")

        self._targets = self._select_targets()

        if not self._targets:
            logger.info("No targets to explore.")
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

        # A single exploration covering every target address
        simgr.explore(find=self._targets, num_find=len(self._targets))

        logger.info("Binary Analysis Complete!")
        return simgr

    def _extract_seeds(self, simgr):
        '''
        Iterates over every found path and returns a deduplicated list of seeds.
        When num_finds is set, only the first num_finds found paths are used.
        '''
        seeds = []
        seen_bytes = set()
        found_states = simgr.stashes.get('found', [])
        if self.num_finds is not None and self.num_finds >= 0:
            found_states = found_states[: self.num_finds]
        for state in found_states:
            argv_bytes = [state.solver.eval(arg, cast_to=bytes) for arg in self.arg_list[1:]]
            stdin_bytes = self._consumed_stdin(state)
            # Seed layout: resolved argv[1..N] bytes concatenated, followed by
            # the consumed stdin bytes.
            seed_bytes = b"".join(argv_bytes) + stdin_bytes
            if seed_bytes in seen_bytes:
                continue
            seen_bytes.add(seed_bytes)
            seeds.append({
                "target": state.addr,
                "argv": argv_bytes,
                "stdin": stdin_bytes,
                "seed": seed_bytes,
                "path_length": state.history.block_count,
            })
        return seeds

    def _resolve_output_dir(self) -> str:
        if self.output_dir:
            return self.output_dir
        base = os.path.dirname(os.path.abspath(self.filename))
        binary_name = os.path.basename(self.filename)
        return os.path.join(base, f"{binary_name}_corpus")

    def _write_seeds(self, seeds):
        output_dir = self._resolve_output_dir()
        os.makedirs(output_dir, exist_ok=True)

        manifest = {
            "binary": self.filename,
            "seed_layout": "resolved argv[1..N] bytes concatenated, followed by consumed stdin bytes",
            "seeds": [],
        }
        for i, seed in enumerate(seeds):
            seed_name = f"seed_{i:04d}.bin"
            with open(os.path.join(output_dir, seed_name), "wb") as f:
                f.write(seed["seed"])
            manifest["seeds"].append({
                "file": seed_name,
                "target": hex(seed["target"]),
                "argv": [a.hex() for a in seed["argv"]],
                "stdin": seed["stdin"].hex(),
                "path_length": seed["path_length"],
            })

        manifest_path = os.path.join(output_dir, "manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
        return output_dir, manifest_path

    def _report_coverage(self, reached_addrs, seeds, output_dir, manifest_path):
        targets = self._targets
        reached_count = sum(1 for addr in targets if addr in reached_addrs)
        missed = [addr for addr in targets if addr not in reached_addrs]

        logger.info("=== Coverage Report ===")
        logger.info("Targets discovered : %d", len(self.offsets))
        logger.info("Targets explored    : %d", len(targets))
        logger.info("Targets reached     : %d", reached_count)
        logger.info("Targets missed      : %d", len(missed))
        logger.info("Seeds written       : %d", len(seeds))
        for addr in targets:
            status = "REACHED" if addr in reached_addrs else "missed "
            logger.info("  [%s] %s", status, hex(addr))
        logger.info("Seeds directory     : %s", output_dir)
        logger.info("Manifest            : %s", manifest_path)
        logger.info("=======================")

    def _release_simgr(self, simgr):
        try:
            for stash in list(simgr.stashes.values()):
                stash.clear()
        except Exception:
            pass

    def generate_corpus(self):
        '''
        Generates a corpus based on the supplied binary executable and arguments assigned
        '''
        self.arg_list = [self.filename]
        for arg in self.argument_details:
            self.arg_list.append(arg.get_arg())

        simgr = self._explore_bin()

        logger.info("Starting Corpus Generation...")

        seeds = self._extract_seeds(simgr)
        reached_addrs = {state.addr for state in simgr.stashes.get('found', [])}

        # Release the simulation manager so its states are not retained
        self._release_simgr(simgr)

        output_dir, manifest_path = self._write_seeds(seeds)
        self._report_coverage(reached_addrs, seeds, output_dir, manifest_path)

        logger.info("Corpus Generation Complete!")
