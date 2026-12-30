# Changelog

All notable changes to this project will be documented in this file.

## 0.2.0 (2026-12-30)

- Added a `--cores` CLI flag to control the number of worker threads used by the parallel seed-extraction phase. The default is `os.cpu_count() + 1` (falling back to 2 when `os.cpu_count()` is unavailable); the value must be an integer >= 1. The per-state solver work (resolving each found path's argv/stdin/socket bytes) now runs on a `ThreadPoolExecutor` sized to `--cores`; seed order and deduplication are unchanged, so the generated corpus is identical regardless of the worker count.
- Bumped the minimum required Python version to 3.13 (`requires-python = ">=3.13"`); updated CI, DevContainer, and docs to match.
- Added a `complex_paths` test fixture (`tests/fixtures/complex_paths.c`) with a nested multi-branch decision tree over three symbolic inputs (`argv[1][0]`, `argv[2][0]`, `stdin[0]`) that yields 12 leaf functions, an `example_complex_paths.yml` example config targeting it, and an end-to-end test (`tests/test_complex_paths.py`) verifying all 12 leaves are reached.

## 0.1.0 (2026-12-27)

- Initial release.
- Four analysis modes: standard corpus generation, socket analysis, shared-library analysis, and start→end address path generation.
- CLI + YAML config support with documented flag/config precedence (CLI > config > default).
- Comprehensive test suite: unit, config-validation, and end-to-end tests.
