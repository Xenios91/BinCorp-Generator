# Changelog

All notable changes to this project will be documented in this file.

## Unreleased

- Bumped the minimum required Python version to 3.13 (`requires-python = ">=3.13"`); updated CI, DevContainer, and docs to match.

## 0.1.0 (2026-12-27)

- Initial release.
- Four analysis modes: standard corpus generation, socket analysis, shared-library analysis, and start→end address path generation.
- CLI + YAML config support with documented flag/config precedence (CLI > config > default).
- Comprehensive test suite: unit, config-validation, and end-to-end tests.
