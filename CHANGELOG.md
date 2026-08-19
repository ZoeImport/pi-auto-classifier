# Changelog

## [0.1.0] - 2026-08-19

Initial release. `pi-auto-classifier` — auto command classifier & safety gate for Pi Agent.

- Model-first, two-stage classifier: regex gate only for clearly-irreversible ops, then model review of every command for destructiveness + compliance.
- Literal-string aware: words inside quotes / heredocs / string literals are not treated as execution (fixes v1 false positives).
- Bugfixes found during self-testing:
  - Do not treat `2>/dev/null`, `> /dev/null` as a system-path overwrite (was blocking nearly every shell command).
  - Cover `git clean -fdx` and `redis-cli FLUSHALL` (earlier regex missed them).
- Debug via `COMMAND_GUARD_DEBUG=1` → `~/command_guard_debug.log`.
- Unit tests for the classifier (`node --test extensions/index.test.mjs`).
