# BinCorp-Generator

[![CodeQL](https://github.com/Xenios91/BinCorp-Generator/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/Xenios91/BinCorp-Generator/actions/workflows/codeql-analysis.yml)

## General Information
- Author: Corey Hartman
- Language: Python 3.13
- Supported Architectures: MIPS, ARM, x86, x86-64
- Description: Analyzes binary executables and generates a test corpus. Each corpus entry is a raw binary seed (resolved CLI argument bytes followed by consumed stdin bytes) that drives the target program to a given address.

  **Analysis modes:**
  - **Standard (default):** generates inputs to reach defined instruction paths, each discovered function, or every basic block in the non-library/shared-object parts of the binary's text section.
  - **Socket analysis** ([Socket Analysis](#socket-analysis)): discovers the functions a socket can reach and generates the concrete socket inputs that reach them.
  - **Shared-library analysis** ([Shared Library Analysis](#shared-library-analysis)): analyzes DLL/PE and SO/ELF binaries, discovers the exported functions, traverses the call graph, and generates inputs reaching all paths reachable from the exports.
  - **Path generation** ([Path Generation](#path-generation-start--end-address)): produces the concrete input that drives the program from a start address to an end address.

## Setup
- Requires Python `>=3.13` (CI tested on 3.13 and 3.14).
- DevContainer included within the project (installs `angr`, `PyYAML`, `tqdm`, and `gcc` on container create).
- Install requirements ```pip install -r requirements.txt``` (or ```pip install -e .[dev]``` for development, which also installs `pytest`, `ruff`, and `networkx`).
- Note: I recommend using a Python virtual environment.

## Utilization
- Set the binary file and argument configuration within a yaml file, use the `--config` flag to set the configuration. ```--config=example.yml``` A template version of this file is available, named ```example.yml``` — it targets the `tests/fixtures/branch_prog` fixture, built from the committed source `tests/fixtures/branch_prog.c`, so build the fixture first (see [Example 1](#1-standard-mode-argv--stdin-corpus-generation-on-branch_prog)) and it runs as-is. A worked example for the shared-library (`.so`/`.dll`) analysis feature is available, named ```example_sharedlib.yml``` (it targets the committed `tests/fixtures/libtest.so` fixture). An example exercising a complex, nested multi-branch decision tree is available, named ```example_complex_paths.yml``` (it targets the `tests/fixtures/complex_paths` fixture, built from the committed source `tests/fixtures/complex_paths.c`).
- The tool writes one raw binary seed per reached path (```seed_NNNN.bin```) plus a ```manifest.json``` into the output directory (see [Output Format](#output-format) below).
- The `--verbose` flag controls the tool's own logging level: `DEBUG` when set, `INFO` when not (the angr, cle, and claripy loggers follow the same mapping: `DEBUG` when verbose, `WARNING` otherwise).
- All diagnostics, the coverage report, and error messages are emitted through the `logging` module to STDOUT. Progress bars (tqdm and angr's built-in exploration progress bar) are emitted to STDERR and can be disabled with the `--no-progress` flag (milestone log lines are still printed).

### CLI Flags
```
python bincorp_generator.py --config <file> [options]

--config FILE        (required) Config yaml file to use
--verbose            Log at DEBUG instead of INFO (tool + angr + cle + claripy)
--output-dir DIR     Directory to write seeds/manifest (default: <binary_name>_corpus next to the binary)
--timeout SECS       Wall-clock timeout for the symbolic exploration (default: 300)
--max-steps N        Maximum number of state steps for the symbolic exploration (default: 100000)
--stdin-size BYTES   Size in bytes of the symbolic stdin buffer (default: 256)
--arch ARCH          CPU architecture hint for angr (e.g. x86_64, i386, arm, armel, mipsel).
                     angr cannot auto-detect the architecture of raw/bare binaries;
                     pass this when auto-detection fails. If omitted, angr auto-detects.
--num-finds N        Cap on how many found paths to extract seeds from (default: all found)
--cores N            Number of CPU cores/workers for the parallel seed-extraction phase (default: os.cpu_count() + 1, or 2 when unavailable; minimum 1)
--socket               Enable socket-based analysis (equivalent to `socket: true` in the config)
--socket-mode MODE     Socket analysis mode: reachability | symbolic (default: reachability)
--socket-read-size N   Size in bytes of the symbolic buffer per socket read (default: 1024)
--sharedlib            Enable shared-library-based analysis (equivalent to `sharedlib: true` in the config)
--sharedlib-mode MODE  Shared-library analysis mode: reachability | symbolic (default: symbolic)
--sharedlib-arg-size N Size in bytes of the symbolic buffer per shared-library argument (default: 8)
--sharedlib-arg-count N Number of symbolic arguments for shared-library exports (default: 6)
--sharedlib-max-depth N Call-graph BFS depth cap for shared-library reachability (default: -1, unlimited)
--start-addr ADDR      Starting address for path generation (hex 0x... or decimal); must be paired with --end-addr
--end-addr ADDR        Ending address for path generation (hex 0x... or decimal); must be paired with --start-addr
--with-args             Seed the start state with symbolic arguments for a non-entry start (path mode only)
--no-progress          Disable all progress bars (tqdm and angr's built-in exploration progress bar); milestone log lines are still printed
--version              Show the program version and exit
```
CLI flags override the corresponding config values when provided, which in turn override the built-in defaults (precedence: **CLI > config > default**; see [Example 5](#5-cli-overrides-and-config-precedence) for a demonstration).

Note: `--timeout` and `--max-steps` (and the config `timeout` / `max_steps` keys) must be a positive number; passing `0` or a negative value is a config error (exit code `2`). When omitted, the guards default to 300 seconds and 100000 steps.

Note: the per-state seed extraction (resolving each found path's argv/stdin/socket bytes with the solver) runs on a thread pool sized to `--cores`. The Z3 solver releases the GIL while solving, so the threads run in parallel. The seed *order* and *deduplication* are unchanged by the worker count, so the generated corpus is identical regardless of `--cores`; only the wall-clock time of the extraction phase differs. `--cores` must be an integer >= 1 (a config error, exit code `2`, otherwise).

The package also installs a `bincorp-generator` console script (`pip install -e .`) that is equivalent to `python bincorp_generator.py`.

## Config File
The config file has the following keys (see ```example.yml``` for a commented example):
```
binaryfile: "myBin" #file name (required; must exist)
arg_count: 2 #number of CLI arguments (required; integer >= 0)
args_size: 256 #size of each CLI argument in BYTES (required; integer > 0; converted to bits internally)
max_offsets: -1 #cap on the number of target offsets to explore; -1 (or 0) == unlimited, otherwise an integer >= 1 (required)
discovery: function #'function', 'basic_block', or an array of integer offsets (required). 'function' returns inputs to reach each function, 'basic_block' returns inputs to reach all basic blocks, and an array of offsets only looks for those defined instruction locations. In 'function'/'basic_block' mode only leaf targets are explored: a target that transitively reaches another discovered target (e.g. main, a C-runtime startup function) is excluded so the state is not stashed before the downstream targets are reached; an explicit offset array is used verbatim
stdin_size: 256 #size in bytes of the symbolic stdin buffer (default: 256)
load_libs: true #load shared libraries (e.g. libc) so paths that call library functions do not dead-end (default: true)
timeout: 300 #wall-clock timeout in seconds for the symbolic exploration (default: 300)
max_steps: 100000 #maximum number of state steps for the symbolic exploration (default: 100000)
output_dir: null #directory to write seeds and manifest into (null == <binary_name>_corpus next to the binary)
socket: true #enable socket-based analysis (a boolean, or a mapping — see Socket Analysis below)
sharedlib: true #enable shared-library-based analysis (a boolean, or a mapping — see Shared Library Analysis below; mutually exclusive with `socket`)
start_addr: 0x401156 #starting address for path generation (hex or decimal; must be set together with `end_addr`; see Path Generation below)
end_addr: 0x4011a8   #ending address for path generation (hex or decimal; must be set together with `start_addr`)
with_args: false     #seed the start state with symbolic arguments for a non-entry start (default: false)
```

The config is validated before any analysis starts. Missing/invalid required keys produce clear error messages and exit code `2` (runtime errors use exit code `1`). Unknown keys produce a warning and are ignored, so the tool stays forward-compatible with future config keys.

Config keys override the built-in defaults, and CLI flags override the config keys (precedence: **CLI > config > default**).

## Symbolic Stdin
The entry state is created with a symbolic stdin buffer of `stdin_size` bytes, so programs that call `read(0, ...)` receive real symbolic input. The bytes the program actually consumed from stdin are recovered from each found state and appended to the seed after the resolved argv bytes (see [Output Format](#output-format)).

## Socket Analysis
When enabled, socket-based analysis models the program's socket I/O and answers the question *"which functions can the socket reach, and what concrete socket input reaches them?"* Given a binary with a socket (e.g. a TCP/HTTP server), the tool finds the functions that perform a socket read (the **socket entry functions**), computes the set of functions reachable from them over the call graph, and — in symbolic mode — produces concrete socket-byte seeds that drive the program into each reachable function.

Enable it with the `socket` config key (a boolean "socket flag" or a full mapping) or the `--socket` CLI flag. See [Config File](#config-file) and [CLI Flags](#cli-flags).

### Configuration
The `socket` key accepts either a boolean or a mapping:
```
socket: true
```
or the full mapping form (every sub-key is optional; defaults shown):
```
socket:
  enabled: true          # enable/disable socket mode (default: true when the key is a mapping)
  type: tcp              # tcp | udp | unix (default: tcp; informational + report only)
  port: 0                # port the server listens on (default: 0; informational only, angr never binds a real port)
  read_size: 1024        # bytes of symbolic data per socket read (default: 1024)
  max_reads: 8           # reads modeled symbolically; later reads return concrete zeros (default: 8)
  mode: reachability     # reachability | symbolic (default: reachability)
  read_syms: [recv, recvfrom, recvmsg]  # symbols treated as "socket read" call sites (default: [recv, recvfrom, recvmsg])
```
Validation rules: `socket` must be a boolean or a mapping. `enabled` is a boolean; `type` is one of `tcp`/`udp`/`unix`; `port` is an integer in 0–65535; `read_size` is an integer > 0; `max_reads` is an integer >= 1; `mode` is `reachability` or `symbolic`; `read_syms` is a non-empty list of non-empty strings. Unknown sub-keys produce a warning and are ignored (consistent with top-level unknown keys). `type` and `port` are informational only — they are echoed into the report but angr never binds a real port.

### CLI Flags
The socket-specific flags (`--socket`, `--socket-mode`, `--socket-read-size`) are listed in the canonical [CLI Flags](#cli-flags) table above. Precedence follows the usual **CLI > config > default** rule: `--socket` forces socket mode on with fully-defaulted settings (any `socket` mapping in the config is ignored), and `--socket-mode` / `--socket-read-size` then override the corresponding fields when provided.

### Modes
- **`reachability` (default)** — static call-graph analysis only, no symbolic execution. Finds the socket entry functions (main-binary functions that call a configured `read_syms` symbol), computes the forward-reachable set over the CFG call graph, and writes `socket_report.json` plus a console report. Fast and deterministic; it over-approximates (a reachable function may not actually be reachable at runtime) and produces no concrete inputs.
- **`symbolic`** — angr exploration with hooked symbolic socket reads. The tool installs explicit SimProcedure hooks on the read symbols (default `recv`/`recvfrom`/`recvmsg`) plus `accept`/`send`/`sendto`, so each socket read yields a fresh symbolic buffer of up to `read_size` bytes. It explores to the socket-reachable functions and writes a concrete socket-byte seed per reached function. Bounded by the existing `timeout`/`max_steps` guards plus `max_reads` (reads beyond the cap return concrete zeros) and `max_offsets` (target capping).

### Output
In both modes the tool writes **`socket_report.json`** into the output directory (addresses and coverage numbers below are illustrative):
```
{
  "binary": "socket_server",
  "socket": { "enabled": true, "type": "tcp", "port": 8080, "mode": "reachability",
              "read_size": 1024, "max_reads": 8, "read_syms": ["recv", "recvfrom", "recvmsg"] },
  "socket_entry_functions": [
    { "name": "main", "addr": "0x401159", "read_call_sites": ["0x4011a0"] }
  ],
  "reachable_functions": [
    { "name": "main", "addr": "0x401159" },
    { "name": "handle_alpha", "addr": "0x401186" }
  ],
  "not_reachable_functions": [ { "name": "not_reachable", "addr": "0x4011b0" } ],
  "coverage": { "total_functions": 5, "socket_reachable": 4, "not_reachable": 1 }
}
```
In `symbolic` mode the report additionally carries a `seeds` section:
```
"seeds": [
  { "function": "handle_alpha", "addr": "0x401186", "socket_bytes": "61000000", "path_length": 42,
    "file": "socket_seed_0000.bin" }
]
```
A console **`=== Socket Reachability Report ===`** block is printed in the style of the coverage report: entry functions with their read call sites, per-function `REACHED`/`UNREACHABLE` lines, totals, and the report path. In `symbolic` mode each reachable-function line is annotated with the seed file(s) that reached it (or "no seed" when none was found within the budget), and the seed count and manifest path are reported.

Every run ends with a summary line on stdout: in `reachability` mode `Analysis complete: <N> functions reachable, report written to <dir> (in <X.X>s)`, and in `symbolic` mode `Analysis complete: <N> targets reached, <N> seeds written to <dir> (in <X.X>s)`. When no socket entry functions are found (no calls to the configured `read_syms`) a warning is printed and the report is empty.

In `symbolic` mode the tool also writes:
- **`socket_seed_NNNN.bin`** — one raw file per deduplicated found path, containing the concrete socket stream (the per-state socket reads concatenated in program order). A function may have more than one seed (one per distinct path that reached it); paths that reach no target are not included. Feed these to a network-aware fuzzer (e.g. boofuzz/AFLNet) or replay them over the socket.
- **`manifest.json`** — gains a **`socket_seeds`** section alongside the existing `binary`/`seed_layout`/`seeds` contract, mapping each `socket_seed_NNNN.bin` to its `function`, `target`, `socket_bytes` (hex), and `path_length`.

In `reachability` mode no seed files or manifest are written (the pass is static-only).

### Worked Example
A single-connection TCP server that accepts one connection, performs a single `recv`, and dispatches on the first received byte to `handle_alpha`/`handle_beta`/`handle_gamma` (with a fourth function, `not_reachable`, that is never called from any socket path). Build the fixture first:
```
gcc -O0 -o socket_server tests/fixtures/socket_server.c
```
Config (e.g. `cfg.yml`):
```
binaryfile: "socket_server"
arg_count: 0
args_size: 4
max_offsets: -1
discovery: function
load_libs: false
timeout: 120
max_steps: 20000
socket:
  enabled: true
  mode: symbolic
  read_size: 16
```
Run with `python bincorp_generator.py --config cfg.yml --output-dir out`. The tool writes:
- `out/socket_report.json` — lists `main` as the socket entry function (its `recv` call site), `handle_alpha`/`handle_beta`/`handle_gamma` as reachable, and `not_reachable` as not reachable; the `seeds` section maps each handler to its seed file.
- `out/socket_seed_0000.bin`, `socket_seed_0001.bin`, `socket_seed_0002.bin` — one concrete socket input per dispatch handler (first byte `0x61`/`0x62`/`0x63`).
- `out/manifest.json` — a `socket_seeds` section referencing the three seed files.

### Limitations
- **Main-thread only:** angr explores the main thread only; functions spawned via `pthread_create` are not entered symbolically. The reachability set is a *static* superset, so thread-entry functions still appear in the report when called from socket-entry code; only their *symbolic* coverage is unavailable.
- **`read()` ambiguity:** `read(fd, ...)` cannot be statically distinguished as socket vs stdin, so the default `read_syms` is the recv-family only (`recv`/`recvfrom`/`recvmsg`). Adding `read` to `read_syms` affects entry-function detection (reachability mode), but in symbolic mode only the recv family (`recv`/`recvfrom`/`recvmsg`) is hooked, so `read`-based servers do not get a fresh symbolic socket buffer and are not fully supported for symbolic seed generation.
- **Direct `syscall` without PLT stubs:** entry detection relies on symbol/PLT resolution; binaries that issue raw `syscall` instructions without PLT stubs are not detected.
- **No TLS/epoll in v1:** encrypted (TLS) protocols and `epoll`-based servers are not modeled; analyze plaintext traffic and avoid `select`/`poll`/`epoll_wait`.
- **Symbolic mode is bounded:** it is bounded by the existing `timeout`/`max_steps` guards plus `max_reads` (reads beyond the cap return concrete zeros) and `max_offsets` (target capping); large servers may not be fully covered within a budget.
- **Blocking `recv` returns immediately:** the symbolic `recv` hook returns immediately with a fresh buffer, so servers that block on `recv` before any input do not hang the exploration.

## Shared Library Analysis
When enabled, shared-library analysis models a DLL/PE or SO/ELF binary's exported API and answers the question *"which functions can the library's exports reach, and what concrete argument inputs reach them?"* Given a shared library, the tool finds the **exported functions** (from the ELF `.dynsym` dynamic exports or the PE export directory — both survive stripping), computes the set of functions reachable from them over the call graph (resolving PLT stubs to their real targets), and — in symbolic mode — produces concrete argument seeds that drive each exported function into every reachable path.

Enable it with the `sharedlib` config key (a boolean "sharedlib flag" or a full mapping) or the `--sharedlib` CLI flag. See [Config File](#config-file) and [CLI Flags](#cli-flags). `socket` and `sharedlib` are **mutually exclusive** — at most one may be enabled in a single run (a config error, exit code `2`, if both are set).

### Configuration
The `sharedlib` key accepts either a boolean or a mapping:
```
sharedlib: true
```
or the full mapping form (every sub-key is optional; defaults shown):
```
sharedlib:
  enabled: true          # enable/disable sharedlib mode (default: true when the key is a mapping)
  mode: symbolic         # reachability | symbolic (default: symbolic)
  arg_size: 8            # bytes of symbolic data per exported-function argument (default: 8)
  arg_count: 6           # number of symbolic arguments, x86-64: rdi,rsi,rdx,rcx,r8,r9 (default: 6)
  max_depth: -1          # call-graph BFS depth cap; -1 == unlimited (0 restricts reachability to the export itself; default: -1)
```
Validation rules: `sharedlib` must be a boolean or a mapping. `enabled` is a boolean; `mode` is `reachability` or `symbolic`; `arg_size` is an integer > 0 (bytes); `arg_count` is an integer > 0; `max_depth` is an integer >= -1 (-1 = unlimited). Unknown sub-keys produce a warning and are ignored (consistent with top-level unknown keys).

### CLI Flags
The sharedlib-specific flags (`--sharedlib`, `--sharedlib-mode`, `--sharedlib-arg-size`, `--sharedlib-arg-count`, `--sharedlib-max-depth`) are listed in the canonical [CLI Flags](#cli-flags) table above. Precedence follows the usual **CLI > config > default** rule: `--sharedlib` forces sharedlib mode on with fully-defaulted settings (any `sharedlib` mapping in the config is ignored), and the remaining `--sharedlib-*` flags then override the corresponding fields when provided.

### Modes
- **`reachability`** — static call-graph analysis only, no symbolic execution. Finds the exported functions, computes the forward-reachable set over the call graph (resolving PLT stubs to their real targets, honoring `max_depth`), and writes `sharedlib_report.json` plus a console report. Fast and deterministic; it over-approximates (a reachable function may not actually be reachable at runtime) and produces no concrete inputs.
- **`symbolic` (default)** — angr exploration with one independent run per exported function. For each export the tool builds a fresh blank state at the export's entry, sets up a minimal stack so a `ret` does not fault, and places `arg_count` fresh symbolic arguments (each `arg_size` bytes) into the argument registers per the SysV AMD64 calling convention (rdi, rsi, rdx, rcx, r8, r9; best-effort for ARM64/ARM/MIPS), with arguments beyond the register window pushed onto the stack. It explores to the endpoint basic blocks of the functions reachable from that export (or the function entries under `discovery: function`), capped by `max_offsets`, and writes a concrete argument seed per reached path. Bounded by the existing `timeout`/`max_steps` guards plus `max_offsets` (target capping) and `max_depth` (call-graph depth).

### Output
In both modes the tool writes **`sharedlib_report.json`** into the output directory (addresses and coverage numbers below are illustrative):
```
{
  "binary": "libtest",
  "sharedlib": { "enabled": true, "mode": "reachability", "arg_size": 8, "arg_count": 6, "max_depth": -1 },
  "export_functions": [
    { "name": "add", "addr": "0x401159" },
    { "name": "classify", "addr": "0x401170" },
    { "name": "dispatch", "addr": "0x401190" },
    { "name": "orphan", "addr": "0x4011c0" },
    { "name": "uses_helper", "addr": "0x4011d0" }
  ],
  "reachable_functions": [
    { "name": "add", "addr": "0x401159" },
    { "name": "classify", "addr": "0x401170" },
    { "name": "dispatch", "addr": "0x401190" },
    { "name": "internal_helper", "addr": "0x4011a0" },
    { "name": "orphan", "addr": "0x4011c0" },
    { "name": "uses_helper", "addr": "0x4011d0" }
  ],
  "not_reachable_functions": [
    { "name": "_init", "addr": "0x401000" },
    { "name": "_fini", "addr": "0x4011b4" }
  ],
  "coverage": { "total_functions": 18, "export_reachable": 6, "not_reachable": 12 }
}
```
In `symbolic` mode the report additionally carries a `seeds` section:
```
"seeds": [
  { "export": "dispatch", "export_addr": "0x401190", "target": "0x4011a5",
    "argv": ["01000000", "00000000", "00000000", "00000000", "00000000", "00000000"],
    "seed": "0100000000000000000000000000000000000000", "path_length": 12, "file": "seed_0000.bin" }
]
```
A console **`=== Shared Library Report ===`** block is printed in the style of the coverage report: each export with the number of functions reachable from it, per-function `UNREACHABLE` lines, totals, and the report path. In `symbolic` mode the seed count and manifest path are also reported.

Every run ends with a summary line on stdout: in `reachability` mode `Analysis complete: <N> functions reachable, report written to <dir> (in <X.X>s)`, and in `symbolic` mode `Analysis complete: <N> targets reached, <N> seeds written to <dir> (in <X.X>s)`. In `symbolic` mode a per-export progress line (`Exploring export <i>/<N>: <name> @ 0x<addr>`) is printed before each export is explored.

In `symbolic` mode the tool also writes:
- **`seed_NNNN.bin`** — one raw file per deduplicated found path, containing the concrete argument bytes (`arg0 || arg1 || ... || argN-1`, each argument `arg_size` bytes). Feed these to a fuzzer as the initial argument values for the export under test.
- **`manifest.json`** — carries a **`seeds`** section alongside the `binary`/`seed_layout` contract, where `seed_layout` is `arg0 || arg1 || ... || argN-1` and each seed maps to its `export`, `export_addr`, `target`, `argv` (hex, one entry per argument), `seed` (full hex), and `path_length`.

In `reachability` mode no seed files or manifest are written (the pass is static-only).

### Worked Example
A small SO (`libtest.so`) that exports five functions — `add`, `classify`, `dispatch`, `uses_helper`, `orphan` — where `dispatch` calls `add` and `classify`, `uses_helper` calls a static `internal_helper`, and `orphan` is called by no other export. `libtest.so` is already committed at `tests/fixtures/libtest.so`; to rebuild it from source:
```
gcc -O0 -shared -fPIC -o libtest.so tests/fixtures/libtest.c
```
Config (e.g. `cfg.yml`) — this is the `symbolic` mode (the default; the bundled `example_sharedlib.yml` uses it too), with a small `arg_size`/`arg_count` budget so the tiny fixture is fully covered quickly:
```
binaryfile: "tests/fixtures/libtest.so"
arg_count: 0
args_size: 4
max_offsets: -1
discovery: basic_block
load_libs: false
timeout: 120
max_steps: 20000
sharedlib:
  enabled: true
  mode: symbolic
  arg_size: 4
  arg_count: 1
```
(`arg_count: 0` at the top level means the *program* has no CLI arguments — each exported function is its own entry point; the symbolic argument count is the separate `sharedlib.arg_count`.)

Run with `python bincorp_generator.py --config cfg.yml --output-dir out`. The tool writes:
- `out/sharedlib_report.json` — lists the five exports and reports all six of the library's own functions (the five exports plus the static `internal_helper`, reached via `uses_helper`) as reachable from the exports, plus a `seeds` section mapping each seed to its export and target. The ELF runtime-plumbing functions the compiler emits (`_init`, `_fini`, and a few anonymous `sub_` functions) are not reachable from any export and are listed under `not_reachable_functions` (libc-provided plumbing such as `frame_dummy` and the `tm_clones` registration helpers is typically excluded from the target universe, so it generally does not appear in the report).
- `out/seed_NNNN.bin` — one concrete argument seed per reached path (feed these to a fuzzer as the initial argument values for the export under test).
- `out/manifest.json` — a `seeds` section mapping each seed file to its `export`, `export_addr`, `target`, `argv`, `seed`, and `path_length`.
- The console `=== Shared Library Report ===` block with per-export reachable counts.

Both `mode` values are valid: switching `mode` to `reachability` performs the fast static call-graph pass instead and writes only `out/sharedlib_report.json` plus the console report (no seed files or manifest).

### Limitations
- **Indirect calls:** the call graph is built from the CFG, which can miss indirect calls and function pointers (vtables, callbacks, `jmp *%rax`), so a function reachable only through an indirect edge may be reported as *not reachable*.
- **Non-x86-64 argument placement is best-effort:** the SysV AMD64 convention (rdi, rsi, rdx, rcx, r8, r9) is supported directly; ARM64 (x0..x5), ARM (r0..r3), and MIPS ($a0..$a3) are best-effort, and arguments beyond the register window are pushed on the stack.
- **PE forwarders/thunks are filtered out:** PE export-directory entries that are forwarders (not real function entries) are dropped during export discovery.
- **Symbolic mode is bounded:** it is bounded by the existing `timeout`/`max_steps` guards plus `max_offsets` (target capping) and `max_depth` (call-graph depth); large libraries may not be fully covered within a budget.
- **Mutually exclusive with `socket`:** enabling both in a single run is a config error (exit code `2`).

## Path Generation (Start → End Address)
Path generation answers the question *"what concrete input drives the program from a given starting address to a given ending address?"* Given a **start address** and an **end address** (both basic-block start addresses in the CFG), the tool produces the concrete input (seed bytes) that makes execution reach the end address from the start address, or clearly reports that **no such path exists**.

Enable it with the `start_addr` / `end_addr` config keys (which must be set together) or the `--start-addr` / `--end-addr` CLI flags. Path mode is **mutually exclusive** with both `socket` and `sharedlib` — at most one mode may be enabled in a single run (a config error, exit code `2`, if more than one is set).

### Configuration
`start_addr` and `end_addr` are **top-level** config keys (not nested under a mapping). Each accepts a hex (`0x...`) or decimal integer and the two **must be provided together** — providing only one is a config error (exit code `2`). The optional `with_args` boolean (default `false`) controls whether a non-entry start state is seeded with symbolic arguments.
```
start_addr: 0x401156   # starting address (a basic-block start address in the CFG)
end_addr: 0x4011a8     # ending address (a basic-block start address in the CFG)
with_args: false       # seed the start state with symbolic arguments for a non-entry start (default: false)
```

### CLI Flags
The path-specific flags (`--start-addr`, `--end-addr`, `--with-args`) are listed in the canonical [CLI Flags](#cli-flags) table above. Precedence follows the usual **CLI > config > default** rule: if either `--start-addr` or `--end-addr` is provided, both must be and the CLI values win (the config addresses are ignored). Providing only one CLI address is a config error.

### How It Works
1. **Static pre-check (fast "not possible" path):** a forward BFS over the normalized CFG block graph from `start_addr` determines whether `end_addr` is reachable at all. If either address is not a known basic block, or no control-flow path exists, the run stops immediately and reports *not possible* — no symbolic execution is performed.
2. **Symbolic exploration:** when statically reachable, the tool builds a start state (a normal entry state when `start_addr` is the program entry, otherwise a blank state at `start_addr` with a usable stack and — when `with_args` is set — symbolic arguments in the calling-convention registers) and explores with the end address as the sole `find` target, bounded by the existing `timeout`/`max_steps` guards.

### Output
On success the tool writes:
- **`path_seed_0000.bin`** — the concrete input (resolved argv bytes followed by consumed stdin bytes) that drives the program from start to end.
- **`path_manifest.json`** — a report with the binary, start/end addresses, `with_args`, `reached: true`, the reason, `path_length` (blocks), the budget, and the hex `argv_bytes` / `stdin_bytes` / `seed_bytes`.

On success the console reports `Path found: 0x<start> -> 0x<end> (<N> blocks); seed written to <path> (in <X.X>s)`.

When no path exists (statically unreachable, or no input found within the budget), `path_manifest.json` is written with `reached: false` and a `reason` explaining why, and the tool exits with code **`3`** (distinct from the config error `2` and the runtime error `1`). A console **`=== Path Report ===`** block summarizes the outcome, followed by a warning: `No path found; exiting with code 3 (see the Path Report above)`.

### Exit Codes
| Code | Meaning |
|------|---------|
| `0` | A path was found (or a non-path-mode run completed). |
| `1` | Runtime error (e.g. angr failure). |
| `2` | Config error (e.g. only one of `start_addr`/`end_addr` set, invalid address, mutually-exclusive modes). |
| `3` | No path exists between the start and end addresses. |

### Worked Example
For the standard-pipeline fixture (`branch_prog.c`), where `main` branches on `argv[1][0]` and calls one of four sibling leaf functions (`path_one`/`path_two`/`path_three`/`path_four`):
```
gcc -O0 -o branch_prog tests/fixtures/branch_prog.c
```
**Finding the addresses.** Both `start_addr` and `end_addr` must be basic-block start addresses in the CFG. Practical ways to discover them:
- `objdump -d branch_prog` — disassembly; the entry point is `main` (or `_start`), and each function's first instruction is a block start.
- `nm branch_prog` — symbol table; gives function entry addresses (unstripped binaries only).
- angr's own CFG — the most reliable source, since the tool validates addresses against it:
```python
import angr
proj = angr.Project("branch_prog", auto_load_libs=False)
cfg = proj.analyses.CFGFast()
cfg.normalize()
print(hex(proj.entry))                                   # program entry (start)
for name in ("path_one", "path_two", "path_three", "path_four"):
    print(name, hex(next(f.addr for f in cfg.functions.values() if f.name == name)))
```
Config (e.g. `cfg.yml`), with the addresses from the previous step:
```
binaryfile: "branch_prog"
arg_count: 1
args_size: 4
max_offsets: -1
discovery: basic_block
start_addr: <main entry>      # e.g. 0x401156
end_addr: <path_one entry>    # e.g. 0x401236
```
Run with `python bincorp_generator.py --config cfg.yml --output-dir out`. The tool writes `out/path_seed_0000.bin` (an `argv[1]` whose first byte is `'a'`, selecting `path_one`) and `out/path_manifest.json` with `reached: true`. Picking two sibling leaf functions (e.g. `path_one` → `path_two`) that share no control-flow path reports *not possible* and exits with code `3`.

### Limitations
- **Block-level granularity:** the static pre-check and the `find` target operate on basic-block start addresses; an address that is not a block start is reported as *not a known basic block*.
- **Statically reachable ≠ symbolically reachable:** the pre-check over-approximates. A pair that is statically reachable may still yield no concrete input within the `timeout`/`max_steps` budget (e.g. a constraint that is infeasible for the given input size); this is reported as *not possible* with `reached: false`.
- **Non-entry starts are best-effort:** a blank state at a mid-function address has no real caller context (registers, stack, globals) unless `with_args` is set; reaching the end address from such a start is approximate.
- **Mutually exclusive with `socket` and `sharedlib`:** enabling path mode together with either is a config error (exit code `2`).

## Usage Examples
End-to-end examples for each mode, all built on the committed C fixtures in `tests/fixtures/`. Each example is self-contained: build the fixture, write the config, run the tool, and inspect the output. (The mode sections above cover the full feature details; these examples show the happy path.)

### 1. Standard mode: argv + stdin corpus generation on `branch_prog`
**Purpose:** the primary mode — generate one raw seed per target (function, basic block, or explicit offset) that drives the program to that address. `branch_prog` branches on `argv[1][0]` (`'a'`/`'b'`/`'c'`/`'d'` select `path_one`–`path_four`) and also consumes up to 16 bytes from stdin, so the seeds exercise both the argv and symbolic-stdin paths.

**Build the fixture:**
```
gcc -O0 -o branch_prog tests/fixtures/branch_prog.c
```

**Config** (`cfg.yml`):
```
binaryfile: "branch_prog"
arg_count: 1
args_size: 4
max_offsets: -1
discovery: function
stdin_size: 16
load_libs: false
timeout: 120
max_steps: 20000
```
(`discovery: function` reaches each function; use `basic_block` for every basic block, or an array of integer offsets for specific addresses. `max_offsets` caps how many targets are explored.)

**Run:**
```
python bincorp_generator.py --config cfg.yml --output-dir out
```

**Expected output:**
- `out/seed_NNNN.bin` — one raw seed per reached target: the resolved `argv[1]` bytes (first byte `'a'`/`'b'`/`'c'`/`'d'`) followed by the consumed stdin bytes.
- `out/manifest.json` — a `seeds` list mapping each `file` to its `target`, `argv`, `stdin`, and `path_length` (see [Output Format](#output-format)).
- A `=== Coverage Report ===` block on stdout: targets discovered/explored/reached/missed, the seed count and total seed bytes, the elapsed time, one `[REACHED]`/`[MISSED]` line per target, and the seeds directory and manifest paths. The run ends with `Analysis complete: <N> targets reached, <N> seeds written to <dir> (in <X.X>s)`.

### 2. Socket symbolic mode on `socket_server`
**Purpose:** model a TCP server's socket I/O and generate concrete socket-byte seeds that drive the program into each socket-reachable function. `socket_server` accepts one connection, performs a single `recv`, and dispatches on the first received byte to `handle_alpha`/`handle_beta`/`handle_gamma` (`not_reachable` is never called from any socket path).

**Build the fixture:**
```
gcc -O0 -o socket_server tests/fixtures/socket_server.c
```

**Config** (`cfg.yml`):
```
binaryfile: "socket_server"
arg_count: 0
args_size: 4
max_offsets: -1
discovery: function
load_libs: false
timeout: 120
max_steps: 20000
socket:
  enabled: true
  mode: symbolic
  read_size: 16
```

**Run:**
```
python bincorp_generator.py --config cfg.yml --output-dir out
```

**Expected output:**
- `out/socket_report.json` — `socket_entry_functions` (`main`, with its `recv` call site), `reachable_functions` (`handle_alpha`/`handle_beta`/`handle_gamma`), `not_reachable_functions` (`not_reachable`), a `coverage` summary, and a `seeds` section mapping each handler to its seed file.
- `out/socket_seed_NNNN.bin` — one concrete socket input per reachable entry function (one per handler; e.g. first byte `0x61`/`0x62`/`0x63` for the `handle_alpha`/`handle_beta`/`handle_gamma` handlers).
- `out/manifest.json` — a `socket_seeds` section referencing the seed files.
- A `=== Socket Reachability Report ===` block on stdout, followed by the `Analysis complete: ... (in <X.X>s)` summary line.

### 3. Shared-library symbolic mode on `libtest.so`
**Purpose:** analyze a shared object's exported API and generate concrete argument seeds that drive each export into every reachable path. `libtest.so` exports `add`, `classify`, `dispatch`, `uses_helper`, and `orphan`.

**Build the fixture** (already committed at `tests/fixtures/libtest.so`; rebuild from source if needed):
```
gcc -O0 -shared -fPIC -o tests/fixtures/libtest.so tests/fixtures/libtest.c
```

**Config** (`cfg.yml`):
```
binaryfile: "tests/fixtures/libtest.so"
arg_count: 0
args_size: 4
max_offsets: -1
discovery: basic_block
load_libs: false
timeout: 120
max_steps: 20000
sharedlib:
  enabled: true
  mode: symbolic
  arg_size: 4
  arg_count: 1
```

**Run:**
```
python bincorp_generator.py --config cfg.yml --output-dir out
```

**Expected output:**
- `out/sharedlib_report.json` — `export_functions` (the five exports), `reachable_functions` (the six of the library's own functions, including the static `internal_helper` reached via `uses_helper`), `not_reachable_functions` (e.g. compiler-emitted runtime plumbing), a `coverage` summary, and a `seeds` section.
- `out/seed_NNNN.bin` — one argument seed per reached path (`arg0 || arg1 || ...`, each argument `arg_size` bytes).
- `out/manifest.json` — a `seeds` section mapping each seed file to its `export`, `export_addr`, `target`, `argv`, `seed`, and `path_length`.
- A `=== Shared Library Report ===` block on stdout, followed by the `Analysis complete: ... (in <X.X>s)` summary line.

### 4. Path generation (start → end) on `branch_prog`
**Purpose:** produce the concrete input that drives the program from a start address to an end address — or clearly report that no such path exists.

**Build the fixture:**
```
gcc -O0 -o branch_prog tests/fixtures/branch_prog.c
```

**Find the addresses** (see the [Path Generation](#path-generation-start--end-address) worked example for the full guidance):
```python
import angr
proj = angr.Project("branch_prog", auto_load_libs=False)
cfg = proj.analyses.CFGFast(); cfg.normalize()
print(hex(proj.entry))   # start: program entry
print(hex(next(f.addr for f in cfg.functions.values() if f.name == "path_one")))  # end
```

**Config** (`cfg.yml`):
```
binaryfile: "branch_prog"
arg_count: 1
args_size: 4
max_offsets: -1
discovery: basic_block
start_addr: <entry>       # e.g. 0x401156
end_addr: <path_one>      # e.g. 0x401236
```

**Run:**
```
python bincorp_generator.py --config cfg.yml --output-dir out
```

**Expected output — reachable case** (entry → `path_one`), exit code `0`:
- `out/path_seed_0000.bin` — the concrete input (an `argv[1]` whose first byte is `'a'`, selecting `path_one`).
- `out/path_manifest.json` — `reached: true`, `reason: "reachable"`, plus `start`, `end`, `seed_path`, `path_length`, and the hex `argv_bytes`/`stdin_bytes`/`seed_bytes`.
- A console `Path found: 0x<start> -> 0x<end> (<N> blocks); seed written to <path> (in <X.X>s)` line.

**Expected output — not-possible case** (e.g. `path_one` → `path_two`, two siblings that share no control-flow path), exit code `3`:
- `out/path_manifest.json` — `reached: false` with a `reason` (e.g. "no control-flow path"); no seed file is written.
- A console `=== Path Report ===` block followed by the warning `No path found; exiting with code 3 (see the Path Report above)`.

### 5. CLI overrides and config precedence
**Purpose:** demonstrate the **CLI > config > default** precedence rule. Any CLI flag that has a config-file equivalent overrides the config value; the config value overrides the built-in default.

**Config** (`cfg.yml`) — values deliberately different from the CLI flags below:
```
binaryfile: "branch_prog"
arg_count: 1
args_size: 4
max_offsets: -1
discovery: function
stdin_size: 16
load_libs: false
timeout: 300
max_steps: 100000
output_dir: null
```

**Run** — the CLI flags win over the config:
```
python bincorp_generator.py --config cfg.yml \
  --output-dir out \
  --timeout 120 \
  --max-steps 20000 \
  --stdin-size 8
```

**What wins:**
| Setting | Config value | CLI value | Effective value |
|---------|-------------|-----------|-----------------|
| output dir | `null` (→ `branch_prog_corpus` next to the binary) | `out` | `out` |
| timeout | `300` | `120` | `120` |
| max steps | `100000` | `20000` | `20000` |
| stdin size | `16` | `8` | `8` |
| discovery | `function` | *(not provided)* | `function` (from config) |

Flags not provided on the command line fall back to the config value, and config keys not present fall back to the built-in defaults (see the [Config File](#config-file) and [CLI Flags](#cli-flags) sections for the full defaults). The mode-specific flags (`--socket*`, `--sharedlib*`, `--start-addr`/`--end-addr`) follow the same rule within their own mode.

## Output Format
For every reached target the tool writes a **raw binary seed file** (`seed_NNNN.bin`) into the output directory. The seed layout is:

```
resolved argv[1..N] bytes (concatenated) || consumed stdin bytes
```

A `manifest.json` is written alongside the seeds. The actual schema is a top-level object with `binary`, `seed_layout`, and a `seeds` list; each seed entry maps the seed file to its target details:
```json
{
  "binary": "branch_prog",
  "seed_layout": "resolved argv[1..N] bytes concatenated, followed by consumed stdin bytes",
  "seeds": [
    {
      "file": "seed_0000.bin",
      "target": "0x401236",
      "argv": ["61000000"],
      "stdin": "00010203",
      "path_length": 42
    }
  ]
}
```
Per-seed fields:
- `file` — the seed filename
- `target` — the target address reached (hex)
- `argv` — the resolved argument bytes (hex, one entry per argument)
- `stdin` — the consumed stdin bytes (hex)
- `path_length` — the number of basic blocks on the path

These raw binary seeds are directly consumable by coverage-guided fuzzers such as **AFL**, **libFuzzer**, and **honggfuzz** (use them as the initial seed corpus; feed `argv`-driven programs by converting the seed into CLI arguments and/or stdin as appropriate for the harness).

## Coverage Report
After exploration the tool prints a coverage report:
```
=== Coverage Report ===
Targets discovered : <total offsets found>
Targets explored    : <targets after the max_offsets cap>
Targets reached     : <targets with at least one found path>
Targets missed      : <targets with no found path>
Seeds written       : <number of seed files>
Total seed bytes    : <total bytes across all seed files>
Elapsed             : <wall-clock seconds for the run>
  [REACHED] 0x401159
  [MISSED] 0x401204
  ...
Seeds directory     : <output dir>
Manifest            : <manifest.json path>
=======================
```

## Library Loading
`load_libs` (default `true`) loads shared libraries (e.g. libc) via angr so that paths calling library functions do not dead-end at the PLT. Function/basic-block discovery always excludes PLT stubs, simprocedures, and library functions — only functions in the main binary are considered targets.

## Architectures
Supported architectures: MIPS, ARM, x86, x86-64. angr auto-detects the architecture of standard ELF/PE binaries. For **raw/bare binaries** where angr cannot auto-detect the architecture, pass `--arch` (e.g. `--arch x86_64`, `--arch i386`, `--arch arm`, `--arch armel`, `--arch mipsel`).

## Limitations
- **Single-exploration tradeoff:** all targets are explored in a single `simgr.explore()` call. When a state reaches the first target on a path, that state is stashed and its path terminates; later targets on the same linear path may therefore be reported as *missed* even though a state passed through them. For a linear, non-branching program this means targets after the first reached target on the entry path can appear missed.
- Resource guards (`--timeout`, `--max-steps`) bound the exploration; targets not reached within the budget are reported as missed rather than causing the tool to hang.

## Tests
```
python -m pytest tests/ -q
```
The test suite builds tiny C fixtures (`tests/fixtures/branch_prog.c` for the standard pipeline, `tests/fixtures/socket_server.c` for socket mode, `tests/fixtures/libtest.c` for shared-library mode, and `tests/fixtures/complex_paths.c` for the complex-paths end-to-end test) with `gcc` and runs the tool end-to-end. Tests that require `gcc` or `angr` are skipped automatically when those are unavailable: every test file except `tests/test_path_analysis.py` is guarded so the whole module is skipped when angr is unavailable — either via a `pytest.mark.skipif` module mark, or, for modules that import angr-dependent code at import time, via a module-level `pytest.skip(allow_module_level=True)` so the guard fires before those imports run (they import `bincorp_generator`/`corpus_generator` or the analysis modules, which transitively or lazily import angr, or they run the tool via subprocess, which requires angr). `tests/test_path_analysis.py` is angr-free: it exercises the pure-Python static logic in `path_analysis.py` against a fake CFG and only needs `networkx`, which is a direct dev dependency (installed via `pip install -e .[dev]`). The PE/DLL shared-library tests are optional: `tests/fixtures/testlib.dll` is not committed; it can be built by cross-compiling `tests/fixtures/libtest.c` with MinGW (e.g. `x86_64-w64-mingw32-gcc -shared -O0 -o tests/fixtures/testlib.dll tests/fixtures/libtest.c`), and the tests skip automatically when the file is missing.
