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
```

The config is validated before any analysis starts. Missing/invalid required keys produce clear error messages and exit code `2` (runtime errors use exit code `1`). Unknown keys produce a warning and are ignored, so the tool stays forward-compatible with future config keys.

## Symbolic Stdin
The entry state is created with a symbolic stdin buffer of `stdin_size` bytes, so programs that call `read(0, ...)` receive real symbolic input. The bytes the program actually consumed from stdin are recovered from each found state and appended to the seed after the resolved argv bytes (see [Output Format](#output-format)).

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
The test suite builds a tiny C fixture (`tests/fixtures/branch_prog.c`) with `gcc` and runs the tool end-to-end. Tests that require `gcc` or `angr` are skipped automatically when those are unavailable; `tests/test_config.py` is pure Python and always runs.
