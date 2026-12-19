# BinCorp-Generator

[![CodeQL](https://github.com/Xenios91/BinCorp-Generator/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/Xenios91/BinCorp-Generator/actions/workflows/codeql-analysis.yml)

## General Information
- Author: Corey Hartman
- Language: Python 3.10
- Supported Architectures: MIPS, ARM, x86, x86-64
- Description: Analyzes binary executables and generates a test corpus for defined instruction paths, each discovered function, or every basic block detected in non-library/shared-object parts of the binary's text section. Each corpus entry is a raw binary seed (resolved CLI argument bytes followed by consumed stdin bytes) that drives the target program to the corresponding address.

## Setup
- Requires Python 3.10 (tested on 3.10; requires `>=3.10`).
- DevContainer included within the project (installs `angr`, `PyYAML`, `tqdm`, and `gcc` on container create).
- Install requirements ```pip install -r requirements.txt``` (or ```pip install -e .[dev]``` for development, which also installs `pytest` and `ruff`).
- Note: I recommend using a Python virtual environment.

## Utilization
- Set the binary file and argument configuration within a yaml file, use the `--config` flag to set the configuration. ```--config=example.yml``` An example version of this file is available, named ```example.yml```.
- The tool writes one raw binary seed per reached path (```seed_NNNN.bin```) plus a ```manifest.json``` into the output directory (see [Output Format](#output-format) below).
- The `--verbose` flag controls the tool's own logging level: `DEBUG` when set, `INFO` when not (angr/cle loggers follow the same mapping: `DEBUG` when verbose, `WARNING` otherwise).
- All diagnostics, the coverage report, and error messages are emitted through the `logging` module to STDOUT.

### CLI Flags
```
python bincorp_generator.py --config <file> [options]

--config FILE        (required) Config yaml file to use
--verbose            Log at DEBUG instead of INFO (tool + angr + cle)
--output-dir DIR     Directory to write seeds/manifest (default: <binary_name>_corpus next to the binary)
--timeout SECS       Wall-clock timeout for the symbolic exploration (default: 300)
--max-steps N        Maximum number of state steps for the symbolic exploration (default: 100000)
--stdin-size BYTES   Size in bytes of the symbolic stdin buffer (default: 256)
--arch ARCH          CPU architecture hint for angr (e.g. x86_64, i386, arm, armel, mipsel).
                     angr cannot auto-detect the architecture of raw/bare binaries;
                     pass this when auto-detection fails. If omitted, angr auto-detects.
--num-finds N        Cap on how many found paths to extract seeds from (default: all found)
--socket               Enable socket-based analysis (equivalent to `socket: true` in the config)
--socket-mode MODE     Socket analysis mode: reachability | symbolic (default: reachability)
--socket-read-size N   Size in bytes of the symbolic buffer per socket read (default: 1024)
```
CLI flags override the corresponding config values when provided.

The package also installs a `bincorp-generator` console script (`pip install -e .`) that is equivalent to `python bincorp_generator.py`.

## Config File
The config file has the following keys (see ```example.yml``` for a commented example):
```
binaryfile: "myBin" #file name (required; must exist)
arg_count: 2 #number of CLI arguments (required; integer >= 0)
args_size: 256 #size of each CLI argument in BYTES (required; integer > 0; converted to bits internally)
max_offsets: -1 #cap on the number of target offsets to explore; -1 (or 0) == unlimited, otherwise an integer >= 1 (required)
discovery: function #'function', 'basic_block', or an array of integer offsets (required). 'function' returns inputs to reach each function, 'basic_block' returns inputs to reach all basic blocks, and an array of offsets only looks for those defined instruction locations
stdin_size: 256 #size in bytes of the symbolic stdin buffer (default: 256)
load_libs: true #load shared libraries (e.g. libc) so paths that call library functions do not dead-end (default: true)
timeout: 300 #wall-clock timeout in seconds for the symbolic exploration (default: 300)
max_steps: 100000 #maximum number of state steps for the symbolic exploration (default: 100000)
output_dir: null #directory to write seeds and manifest into (null == <binary_name>_corpus next to the binary)
socket: true #enable socket-based analysis (a boolean, or a mapping — see Socket Analysis below)
```

The config is validated before any analysis starts. Missing/invalid required keys produce clear error messages and exit code `2` (runtime errors use exit code `1`). Unknown keys produce a warning and are ignored, so the tool stays forward-compatible with future config keys.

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
```
--socket               Enable socket-based analysis (equivalent to `socket: true` in the config)
--socket-mode MODE     Socket analysis mode: reachability | symbolic (default: reachability)
--socket-read-size N   Size in bytes of the symbolic buffer per socket read (default: 1024)
```
Precedence follows the usual **CLI > config > default** rule: `--socket` forces socket mode on with fully-defaulted settings (any `socket` mapping in the config is ignored), and `--socket-mode` / `--socket-read-size` then override the corresponding fields when provided.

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

In `symbolic` mode the tool also writes:
- **`socket_seed_NNNN.bin`** — one raw file per deduplicated found path, containing the concrete socket stream (the per-state socket reads concatenated in program order). A function may have more than one seed (one per distinct path that reached it); paths that reach no target are not included. Feed these to a network-aware fuzzer (e.g. boofuzz/AFLNet) or replay them over the socket.
- **`manifest.json`** — gains a **`socket_seeds`** section alongside the existing `binary`/`seed_layout`/`seeds` contract, mapping each `socket_seed_NNNN.bin` to its `function`, `target`, `socket_bytes` (hex), and `path_length`.

In `reachability` mode no seed files or manifest are written (the pass is static-only).

### Worked Example
A single-connection TCP server that accepts one connection, performs a single `recv`, and dispatches on the first received byte to `handle_alpha`/`handle_beta`/`handle_gamma` (with a fourth function, `not_reachable`, that is never called from any socket path):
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
- **`read()` ambiguity:** `read(fd, ...)` cannot be statically distinguished as socket vs stdin, so the default `read_syms` is the recv-family only (`recv`/`recvfrom`/`recvmsg`). Add `read` to `read_syms` explicitly if the binary reads socket data via `read`.
- **Direct `syscall` without PLT stubs:** entry detection relies on symbol/PLT resolution; binaries that issue raw `syscall` instructions without PLT stubs are not detected.
- **No TLS/epoll in v1:** encrypted (TLS) protocols and `epoll`-based servers are not modeled; analyze plaintext traffic and avoid `select`/`poll`/`epoll_wait`.
- **Symbolic mode is bounded:** it is bounded by the existing `timeout`/`max_steps` guards plus `max_reads` (reads beyond the cap return concrete zeros) and `max_offsets` (target capping); large servers may not be fully covered within a budget.
- **Blocking `recv` returns immediately:** the symbolic `recv` hook returns immediately with a fresh buffer, so servers that block on `recv` before any input do not hang the exploration.

## Output Format
For every reached target the tool writes a **raw binary seed file** (`seed_NNNN.bin`) into the output directory. The seed layout is:

```
resolved argv[1..N] bytes (concatenated) || consumed stdin bytes
```

A `manifest.json` is written alongside the seeds, mapping each seed file to:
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
  [REACHED] 0x401159
  [missed ] 0x401204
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
The test suite builds tiny C fixtures (`tests/fixtures/branch_prog.c` for the standard pipeline and `tests/fixtures/socket_server.c` for socket mode) with `gcc` and runs the tool end-to-end. Tests that require `gcc` or `angr` are skipped automatically when those are unavailable; `tests/test_config.py` and `tests/test_socket_config.py` are pure Python and always run.
