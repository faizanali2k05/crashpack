# Changelog

## 0.1.1 - 2026-12-27

### Fixed

- Apply redaction consistently to panic messages, backtraces, source locations,
  application versions, metadata values and tracing snapshots.
- Recognize common quoted/whitespace-separated secret assignments, authorization
  headers, Windows/UNC paths and absolute URLs while preserving unmatched text.
- Publish complete, synced report files without clobbering existing files and
  use restrictive Unix file/directory permissions for newly created artifacts.
- Reject unsafe and duplicate attachment names; cap attachment counts and bytes.
- Never call arbitrary attachment providers inside the panic hook or for JSON
  output; skip a busy tracing buffer rather than blocking the hook.

### Added

- Configurable `CaptureLimits`, per-event byte limits and non-blocking tracing
  snapshots, plus an observable hook installation result and optional chaining.
- Regression tests for real subprocess panics, concurrent writes, privacy
  filtering, resource limits, ZIP output, and Unix permission modes.
- Public API examples and CI tests for all feature combinations.

### Compatibility notes

- Recognized secret assignments and paths are deliberately redacted more
  conservatively. User-provided metadata keys remain public labels.
- JSON-only writes omit attachments without invoking providers; panic ZIPs
  omit providers as well. Use explicit `capture` or `write_zip` for attachments.
- Zero tracing capacity now disables recording. Non-portable attachment names
  and attachments above the configured limits are rejected.
- Moved the existing test dependency `tempfile` to runtime dependencies for
  safe no-clobber persistence. Rust 1.88 is retained.

## 0.1.0 - 2026-10-11

- Added privacy-controlled panic and explicit diagnostic capture.
- Added JSON and optional ZIP bundle output with safe, non-overwriting paths.
- Added bounded tracing ring buffer and optional tracing-subscriber layer.
- Added user-controlled attachment providers and threat-model documentation.
