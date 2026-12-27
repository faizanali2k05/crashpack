# crashpack

[![crates.io](https://img.shields.io/crates/v/crashpack.svg)](https://crates.io/crates/crashpack)
[![docs.rs](https://docs.rs/crashpack/badge.svg)](https://docs.rs/crashpack)
[![CI](https://github.com/faizanali2k05/crashpack/actions/workflows/ci.yml/badge.svg)](https://github.com/faizanali2k05/crashpack/actions/workflows/ci.yml)

`crashpack` creates privacy-first, local diagnostic bundles for Rust applications.
It captures panic or explicit diagnostic messages, source locations, optional
Rust backtraces, explicit metadata, bounded tracing events, and approved
attachments. There is no upload API, automatic environment or command-line
enumeration, home-directory scanning, or network discovery.

## Quick start

```toml
[dependencies]
crashpack = "0.1.1"
```

```rust,no_run
use crashpack::CrashpackBuilder;

fn main() {
    let crashpack = CrashpackBuilder::new("./crash-reports")
        .application_version(env!("CARGO_PKG_VERSION"))
        .metadata("screen", "settings")
        .build();
    crashpack.install_panic_hook();
}
```

The first installation wins. By default the previous panic hook is still invoked
and may print the original, **unredacted** panic to stderr. Use
`chain_previous_hook(false)` only if you deliberately want to suppress it.
The hook is best-effort and skips arbitrary attachment providers or a busy tracing
buffer to avoid invoking application code during panic handling.

## Features

- `zip` (default): write a ZIP with `report.json` and approved attachments.
- `tracing`: optional `TracingRingBuffer::layer` integration with `tracing-subscriber`.
- JSON output is always available with `Crashpack::write_json`.

Call `Crashpack::capture` to review a report in memory. Explicit capture and
`write_zip` invoke registered attachment providers; JSON-only output and panic
hooks do not invoke them. Attachments are opaque bytes, not automatically redacted.
Duplicate names (ignoring ASCII case), unsafe/non-portable names, and attachments
exceeding limits cause explicit capture/ZIP to fail rather than write a partial report.

## Configure limits and tracing

```rust
use crashpack::{CaptureLimits, CrashpackBuilder, TracingRingBuffer};

let events = TracingRingBuffer::with_max_event_bytes(64, 2048);
events.record("started");
let collector = CrashpackBuilder::new("./reports")
    .include_backtrace(false)
    .tracing_buffer(events)
    .limits(CaptureLimits {
        max_text_bytes: 4096,
        max_tracing_events: 64,
        max_attachment_bytes: 1024 * 1024,
        ..CaptureLimits::default()
    })
    .build();

let report = collector.capture("error password=private").unwrap();
assert_eq!(report.panic_message, "error [REDACTED]");
```

Defaults retain up to 16 KiB per ordinary text field, 64 KiB of backtrace, 128
metadata entries, 256 recent tracing events (4 KiB each, 256 KiB combined), and
16 attachments (4 MiB each, 16 MiB combined). Metadata keys must be public labels
and are limited to 256 bytes. Limits count UTF-8/raw bytes, not JSON or ZIP
encoding overhead. Truncation is UTF-8-safe; zero ring-buffer capacity disables it.
These limits constrain retained data, not allocations made by caller code or
backtrace formatting.

## Privacy and security

The default policy redacts sensitive-looking metadata keys and recognizable
credential assignments (including whitespace, quoted values and authorization
headers), and obvious Unix, Windows, UNC paths and file/HTTP URLs. To avoid
leaking multiword/multiline values, a detected secret assignment removes the
remaining text; a path removes the rest of its line. The policy is applied to
panic messages, source filenames, backtraces, application versions, metadata
values and tracing events at capture. Relative paths, undocumented credential
formats and other sensitive text may still appear.

Reports are written to a temporary file in the output directory, synced, then
persisted without overwriting existing files. This avoids publishing an incomplete
final report during ordinary write errors. New report directories and files use
restrictive modes on Unix; existing directories and Windows ACLs remain the
application's responsibility. Persistence atomicity and crash durability depend
on the filesystem. An abrupt termination may leave a temporary file.

Redaction is defense in depth, **not a proof that a report is safe**. Review
reports and attachments before sharing. See [privacy model](docs/privacy.md)
and [threat model](docs/threat-model.md).

## Development

```sh
cargo test --all-features --locked
cargo test --no-default-features --locked
cargo test --no-default-features --features tracing --locked
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo fmt --all --check
```

The MSRV is Rust 1.88. CI checks Linux, macOS, Windows, feature combinations,
documentation, and package verification. The library forbids unsafe code.

## When not to use crashpack

Use a dedicated crash-reporting service for managed ingestion, alerting or
fleet-wide aggregation. Crashpack deliberately stops at local artifact creation.
It cannot guarantee capture during process aborts, out-of-memory failures, or
deadlocks elsewhere in the application.

## License

Licensed under MIT or Apache-2.0 at your option.
