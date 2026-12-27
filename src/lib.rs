//! Privacy-first local diagnostic bundles for Rust applications.
//!
//! `crashpack` captures only the data an application explicitly makes available:
//! panic information, a backtrace, build/runtime facts, bounded tracing events,
//! and attachments supplied by an [`AttachmentProvider`]. It never uploads a
//! report and never scans the environment, command line, home directory, or
//! network on its own.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::backtrace::Backtrace;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A provider of a user-approved diagnostic attachment.
pub trait AttachmentProvider: Send + Sync {
    /// A stable, portable file basename (ASCII alphanumeric, dot, hyphen,
    /// underscore or space; no leading/trailing spaces or reserved names).
    fn name(&self) -> &str;
    /// Produce the attachment bytes. Implementations should apply their own
    /// privacy filtering before returning data.
    fn collect(&self) -> Result<Vec<u8>, AttachmentError>;
}

/// Errors returned by an attachment provider.
#[derive(Debug, Error)]
pub enum AttachmentError {
    /// The provider could not collect its data.
    #[error("attachment collection failed: {0}")]
    Collection(String),
    /// The provider supplied an unsafe file name.
    #[error("unsafe or non-portable attachment name: {0}")]
    UnsafeName(String),
}

/// A conservative policy for removing values that look like secrets or paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactionPolicy {
    replacement: String,
    blocked_keys: Vec<String>,
    redact_paths: bool,
}

impl Default for RedactionPolicy {
    fn default() -> Self {
        Self {
            replacement: "[REDACTED]".to_owned(),
            blocked_keys: [
                "password",
                "passwd",
                "secret",
                "token",
                "api_key",
                "apikey",
                "authorization",
                "credential",
                "private_key",
                "access_key",
                "cookie",
                "session_id",
                "client_secret",
            ]
            .into_iter()
            .map(normalized_key)
            .collect(),
            redact_paths: true,
        }
    }
}

impl RedactionPolicy {
    /// Construct the default conservative policy.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a case-insensitive metadata key that must be redacted.
    pub fn block_key(mut self, key: impl Into<String>) -> Self {
        let key = normalized_key(&key.into());
        if !key.is_empty() {
            self.blocked_keys.push(key);
        }
        self
    }

    /// Set the replacement marker used for redacted values.
    pub fn replacement(mut self, marker: impl Into<String>) -> Self {
        self.replacement = marker.into();
        self
    }

    /// Enable or disable conservative path redaction in free-form text.
    pub fn redact_paths(mut self, enabled: bool) -> Self {
        self.redact_paths = enabled;
        self
    }

    fn key_is_blocked(&self, key: &str) -> bool {
        let normalized = normalized_key(key);
        self.blocked_keys
            .iter()
            .any(|blocked| normalized.contains(blocked))
    }

    /// Redact a metadata map without mutating the caller's values.
    pub fn metadata(&self, values: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        values
            .iter()
            .map(|(key, value)| {
                let value = if self.key_is_blocked(key) {
                    self.replacement.clone()
                } else {
                    self.text(value)
                };
                (key.clone(), value)
            })
            .collect()
    }

    /// Conservatively redact secret assignments, authorization credentials,
    /// and (by default) recognizable absolute paths and URLs.
    ///
    /// A recognized secret assignment redacts the remaining text, including
    /// later lines, to avoid leaking quoted or multiline values. Path matches
    /// redact the remainder of their line so paths containing spaces are hidden.
    /// Unmatched text keeps its whitespace. This is heuristic, not a guarantee
    /// that arbitrary text is safe to share.
    ///
    /// ```
    /// use crashpack::RedactionPolicy;
    /// let policy = RedactionPolicy::default();
    /// assert_eq!(policy.text("error token=secret"), "error [REDACTED]");
    /// assert_eq!(policy.text("at /home/me/private file"), "at [REDACTED]");
    /// ```
    pub fn text(&self, value: &str) -> String {
        let mut output = String::new();
        for line in value.split_inclusive('\n') {
            let line_body = line.strip_suffix('\n').unwrap_or(line);
            match self.redaction_start(line_body) {
                Some((index, true)) => {
                    output.push_str(&line_body[..index]);
                    output.push_str(&self.replacement);
                    // Stop rather than risk exposing a multiline secret.
                    return output;
                }
                Some((index, false)) => {
                    output.push_str(&line_body[..index]);
                    output.push_str(&self.replacement);
                    if line.ends_with('\n') {
                        output.push('\n');
                    }
                }
                None => output.push_str(line),
            }
        }
        output
    }

    // Return the first sensitive byte offset and whether the remaining text
    // (rather than just the remainder of this line) needs to be removed.
    fn redaction_start(&self, line: &str) -> Option<(usize, bool)> {
        let mut first_path = None;
        for (i, ch) in line.char_indices() {
            let rest = &line[i..];
            let before = line[..i].chars().next_back();
            let boundary = before.is_none_or(|c| !key_char(c));
            if boundary {
                if ch == '"' || ch == '\'' {
                    if let Some(end) = rest[1..].find(ch) {
                        let key = &rest[1..end + 1];
                        let suffix = rest[end + 2..].trim_start();
                        if self.key_is_blocked(key) && is_assignment(suffix) {
                            return Some((first_path.unwrap_or(i), true));
                        }
                    }
                } else if key_char(ch) {
                    let end = rest.find(|c| !key_char(c)).unwrap_or(rest.len());
                    let key = &rest[..end];
                    let suffix = rest[end..].trim_start();
                    if (self.key_is_blocked(key) && is_assignment(suffix))
                        || (key.eq_ignore_ascii_case("bearer")
                            && rest[end..].starts_with(char::is_whitespace)
                            && !suffix.is_empty())
                    {
                        return Some((first_path.unwrap_or(i), true));
                    }
                }

                if self.redact_paths && path_start(rest) {
                    first_path.get_or_insert(i);
                }
            }
        }
        first_path.map(|i| (i, false))
    }
}

fn normalized_key(key: &str) -> String {
    key.chars()
        .filter(|c| !matches!(c, '-' | '_' | ' ' | '\t'))
        .flat_map(char::to_lowercase)
        .collect()
}

fn key_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.')
}

fn is_assignment(suffix: &str) -> bool {
    suffix.starts_with('=') || suffix.starts_with(':')
}

fn path_start(rest: &str) -> bool {
    if rest.starts_with('/') || rest.starts_with("\\\\") {
        return true;
    }
    let bytes = rest.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
    {
        return true;
    }
    ["file://", "https://", "http://"].iter().any(|prefix| {
        rest.get(..prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
    })
}

// Truncate at a UTF-8 boundary, keeping the requested limit in bytes.
fn truncate_text(mut text: String, max_bytes: usize) -> String {
    if text.len() > max_bytes {
        let mut end = max_bytes;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// Limits for data retained in a diagnostic report.
///
/// Text limits are measured in UTF-8 bytes after redaction. Attachment limits
/// apply after providers return their bytes, and cannot constrain allocations
/// within a provider. Zero text/event limits omit or empty that data; a
/// zero attachment limit rejects attachments that exceed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureLimits {
    /// Maximum bytes in the message, source filename, application version,
    /// and each metadata value.
    pub max_text_bytes: usize,
    /// Maximum bytes retained from a redacted backtrace.
    pub max_backtrace_bytes: usize,
    /// Maximum number of metadata entries; excess entries are omitted.
    pub max_metadata_entries: usize,
    /// Maximum bytes in a metadata key; longer keys are omitted.
    pub max_metadata_key_bytes: usize,
    /// Maximum number of recent tracing events included.
    pub max_tracing_events: usize,
    /// Maximum bytes retained per tracing event.
    pub max_event_bytes: usize,
    /// Maximum total retained tracing text, excluding JSON encoding overhead.
    pub max_tracing_bytes: usize,
    /// Maximum number of attachments accepted for explicit capture or ZIP.
    pub max_attachments: usize,
    /// Maximum size of each attachment in bytes.
    pub max_attachment_bytes: usize,
    /// Maximum sum of attachment bytes in a report.
    pub max_total_attachment_bytes: usize,
}

impl Default for CaptureLimits {
    fn default() -> Self {
        Self {
            max_text_bytes: 16 * 1024,
            max_backtrace_bytes: 64 * 1024,
            max_metadata_entries: 128,
            max_metadata_key_bytes: 256,
            max_tracing_events: 256,
            max_event_bytes: 4 * 1024,
            max_tracing_bytes: 256 * 1024,
            max_attachments: 16,
            max_attachment_bytes: 4 * 1024 * 1024,
            max_total_attachment_bytes: 16 * 1024 * 1024,
        }
    }
}

/// A bounded, thread-safe ring buffer for recent diagnostic events.
#[derive(Clone)]
pub struct TracingRingBuffer {
    inner: Arc<Mutex<VecDeque<String>>>,
    capacity: usize,
    max_event_bytes: usize,
}

impl fmt::Debug for TracingRingBuffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TracingRingBuffer")
            .field("capacity", &self.capacity)
            .field("max_event_bytes", &self.max_event_bytes)
            .finish_non_exhaustive()
    }
}

impl TracingRingBuffer {
    /// Create a buffer retaining at most `capacity` events, each at most 4 KiB.
    /// A capacity of zero disables event retention.
    pub fn new(capacity: usize) -> Self {
        Self::with_max_event_bytes(capacity, 4 * 1024)
    }

    /// Create a buffer with an event count and UTF-8 byte limit.
    pub fn with_max_event_bytes(capacity: usize, max_event_bytes: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(VecDeque::new())),
            capacity,
            max_event_bytes,
        }
    }

    /// Add an already-redacted event; excess bytes are truncated at a UTF-8
    /// boundary. The collector also applies its own policy at capture time.
    pub fn record(&self, event: impl Into<String>) {
        if self.capacity == 0 || self.max_event_bytes == 0 {
            return;
        }
        // Conversion happens outside the mutex (including user Into impls).
        let event = truncate_text(event.into(), self.max_event_bytes);
        let Ok(mut events) = self.inner.lock() else {
            return;
        };
        if events.len() == self.capacity {
            events.pop_front();
        }
        events.push_back(event);
    }

    /// Return a stable snapshot in chronological order.
    pub fn snapshot(&self) -> Vec<String> {
        self.recent(usize::MAX, false)
    }

    /// Return a snapshot without waiting for another thread holding the lock.
    /// Returns `None` if the lock is busy or poisoned.
    pub fn try_snapshot(&self) -> Option<Vec<String>> {
        self.inner
            .try_lock()
            .ok()
            .map(|events| events.iter().cloned().collect())
    }

    fn recent(&self, count: usize, nonblocking: bool) -> Vec<String> {
        let guard = if nonblocking {
            self.inner.try_lock().ok()
        } else {
            self.inner.lock().ok()
        };
        let Some(events) = guard else {
            return Vec::new();
        };
        let start = events.len().saturating_sub(count);
        events.iter().skip(start).cloned().collect()
    }

    /// Return the configured event capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Return the configured maximum bytes per stored event.
    pub fn max_event_bytes(&self) -> usize {
        self.max_event_bytes
    }

    /// Create an optional tracing layer with the supplied redaction policy.
    #[cfg(feature = "tracing")]
    pub fn layer(&self, policy: RedactionPolicy) -> TracingLayer {
        TracingLayer {
            buffer: self.clone(),
            policy,
        }
    }
}

#[cfg(feature = "tracing")]
/// A `tracing-subscriber` layer backed by a [`TracingRingBuffer`].
pub struct TracingLayer {
    buffer: TracingRingBuffer,
    policy: RedactionPolicy,
}

#[cfg(feature = "tracing")]
impl<S> tracing_subscriber::Layer<S> for TracingLayer
where
    S: tracing::Subscriber,
{
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        struct Visitor<'a> {
            policy: &'a RedactionPolicy,
            fields: String,
        }
        impl tracing::field::Visit for Visitor<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
                if self.policy.key_is_blocked(field.name()) {
                    self.fields.push_str(field.name());
                    self.fields.push('=');
                    self.fields.push_str(&self.policy.replacement);
                    self.fields.push(' ');
                } else {
                    self.fields.push_str(field.name());
                    self.fields.push('=');
                    self.fields
                        .push_str(&self.policy.text(&format!("{value:?}")));
                    self.fields.push(' ');
                }
            }
        }
        let mut visitor = Visitor {
            policy: &self.policy,
            fields: String::new(),
        };
        event.record(&mut visitor);
        self.buffer.record(format!(
            "{} {}",
            self.policy.text(event.metadata().name()),
            visitor.fields.trim()
        ));
    }
}

/// A user-supplied attachment included in a report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attachment {
    /// Validated portable file name inside the bundle.
    pub name: String,
    /// Collected bytes.
    #[serde(skip)]
    pub data: Vec<u8>,
}

/// Serializable crash report data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashReport {
    /// Panic message or explicit diagnostic message.
    pub panic_message: String,
    /// Source location when the panic supplied one.
    pub source: Option<SourceLocation>,
    /// Captured Rust backtrace, if enabled.
    pub backtrace: Option<String>,
    /// Application version supplied by the caller.
    pub application_version: Option<String>,
    /// Compile-time target operating system.
    pub os: String,
    /// Compile-time target architecture.
    pub architecture: String,
    /// Target triple when Cargo supplied one at compile time.
    pub target: Option<String>,
    /// Explicit, redacted runtime metadata.
    pub metadata: BTreeMap<String, String>,
    /// Recent tracing events, if a buffer was configured.
    pub tracing_events: Vec<String>,
    /// User-supplied attachments, retained only in memory and ZIP output.
    #[serde(skip)]
    pub attachments: Vec<Attachment>,
    /// Unix timestamp in seconds when capture started.
    pub captured_at_unix: u64,
}

/// Source location associated with a panic.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceLocation {
    /// Source file path reported by Rust.
    pub file: String,
    /// One-based source line.
    pub line: u32,
    /// One-based source column.
    pub column: u32,
}

/// Errors returned while collecting or writing a crash report.
#[derive(Debug, Error)]
pub enum CrashpackError {
    /// Filesystem failure.
    #[error("filesystem error: {0}")]
    Io(#[from] io::Error),
    /// JSON serialization failure.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    /// Attachment provider failure.
    #[error("attachment provider `{name}` failed: {source}")]
    Attachment {
        /// Provider name.
        name: String,
        /// Provider error.
        source: AttachmentError,
    },
    /// ZIP output was requested without enabling the `zip` feature.
    #[error("ZIP support requires the `zip` feature")]
    ZipFeatureDisabled,
    /// ZIP writer failure.
    #[cfg(feature = "zip")]
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
}

/// Builder for privacy-controlled crash reports and panic hooks.
pub struct CrashpackBuilder {
    output_dir: PathBuf,
    application_version: Option<String>,
    policy: RedactionPolicy,
    include_backtrace: bool,
    limits: CaptureLimits,
    chain_previous_hook: bool,
    metadata: BTreeMap<String, String>,
    tracing: Option<TracingRingBuffer>,
    attachments: Vec<Box<dyn AttachmentProvider>>,
}

impl fmt::Debug for CrashpackBuilder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CrashpackBuilder")
            .field("include_backtrace", &self.include_backtrace)
            .finish_non_exhaustive()
    }
}

impl CrashpackBuilder {
    /// Start a builder writing reports under `output_dir`.
    pub fn new(output_dir: impl Into<PathBuf>) -> Self {
        Self {
            output_dir: output_dir.into(),
            application_version: None,
            policy: RedactionPolicy::default(),
            include_backtrace: true,
            limits: CaptureLimits::default(),
            chain_previous_hook: true,
            metadata: BTreeMap::new(),
            tracing: None,
            attachments: Vec::new(),
        }
    }

    /// Set the application version shown in reports.
    pub fn application_version(mut self, version: impl Into<String>) -> Self {
        self.application_version = Some(version.into());
        self
    }

    /// Set the redaction policy.
    pub fn redaction_policy(mut self, policy: RedactionPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Include or omit the Rust backtrace.
    pub fn include_backtrace(mut self, include: bool) -> Self {
        self.include_backtrace = include;
        self
    }

    /// Configure retained report size and attachment limits.
    pub fn limits(mut self, limits: CaptureLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Whether the panic hook invokes the previous hook (default: true).
    /// Previous hooks may print or otherwise process the original panic data.
    pub fn chain_previous_hook(mut self, enabled: bool) -> Self {
        self.chain_previous_hook = enabled;
        self
    }

    /// Add explicit runtime metadata. No process environment is read.
    pub fn metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    /// Attach a bounded tracing ring buffer.
    pub fn tracing_buffer(mut self, buffer: TracingRingBuffer) -> Self {
        self.tracing = Some(buffer);
        self
    }

    /// Add a user-approved attachment provider.
    pub fn attachment(mut self, provider: impl AttachmentProvider + 'static) -> Self {
        self.attachments.push(Box::new(provider));
        self
    }

    /// Build an immutable report collector.
    pub fn build(self) -> Crashpack {
        Crashpack {
            output_dir: self.output_dir,
            application_version: self.application_version,
            policy: self.policy,
            include_backtrace: self.include_backtrace,
            limits: self.limits,
            chain_previous_hook: self.chain_previous_hook,
            metadata: self.metadata,
            tracing: self.tracing,
            attachments: Arc::new(self.attachments),
        }
    }
}

/// A reusable collector that can capture explicit reports or install a panic hook.
#[derive(Clone)]
pub struct Crashpack {
    output_dir: PathBuf,
    application_version: Option<String>,
    policy: RedactionPolicy,
    include_backtrace: bool,
    limits: CaptureLimits,
    chain_previous_hook: bool,
    metadata: BTreeMap<String, String>,
    tracing: Option<TracingRingBuffer>,
    attachments: Arc<Vec<Box<dyn AttachmentProvider>>>,
}

impl fmt::Debug for Crashpack {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Crashpack").finish_non_exhaustive()
    }
}

impl Crashpack {
    /// Capture an explicit diagnostic report with a message and approved
    /// attachments. Attachment providers are invoked here and in ZIP output,
    /// but never in the panic hook or JSON-only output.
    ///
    /// ```
    /// use crashpack::CrashpackBuilder;
    /// let collector = CrashpackBuilder::new("reports")
    ///     .include_backtrace(false)
    ///     .build();
    /// let report = collector.capture("request token=private").unwrap();
    /// assert_eq!(report.panic_message, "request [REDACTED]");
    /// ```
    pub fn capture(&self, message: impl AsRef<str>) -> Result<CrashReport, CrashpackError> {
        self.capture_inner(message.as_ref(), None, true, false)
    }

    /// Capture a JSON-only report and publish it after a complete write.
    /// Attachments are not included and their providers are not called.
    /// Existing report files are never overwritten.
    pub fn write_json(&self, message: impl AsRef<str>) -> Result<PathBuf, CrashpackError> {
        let report = self.capture_inner(message.as_ref(), None, false, false)?;
        self.write_report_json(&report)
    }

    /// Capture and publish a ZIP containing report.json and approved attachments.
    #[cfg(feature = "zip")]
    pub fn write_zip(&self, message: impl AsRef<str>) -> Result<PathBuf, CrashpackError> {
        let report = self.capture(message)?;
        self.write_report_zip(&report)
    }

    /// Return the configured output directory.
    pub fn output_dir(&self) -> &Path {
        &self.output_dir
    }

    /// Return the configured limits.
    pub fn limits(&self) -> CaptureLimits {
        self.limits
    }

    /// Install a process-wide panic hook. The first installation wins.
    ///
    /// The hook writes a local ZIP (or JSON without the feature), then calls
    /// the previous hook unless chaining was disabled. It never invokes
    /// user-supplied attachment providers. Busy tracing buffers are skipped.
    /// This is best-effort: ordinary output failures do not replace the panic,
    /// and process aborts or resource exhaustion may prevent capture.
    pub fn install_panic_hook(&self) {
        let _ = self.install_panic_hook_once();
    }

    /// Attempt to install the process-wide hook, returning `true` on the
    /// first installation and `false` on subsequent calls.
    ///
    /// Call during application initialization, before sharing with other threads.
    pub fn install_panic_hook_once(&self) -> bool {
        static INSTALLED: OnceLock<()> = OnceLock::new();
        if INSTALLED.set(()).is_err() {
            return false;
        }
        let collector = self.clone();
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            use std::sync::atomic::{AtomicBool, Ordering};

            static IN_HOOK: AtomicBool = AtomicBool::new(false);
            if IN_HOOK
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                struct Reset<'a>(&'a AtomicBool);
                impl Drop for Reset<'_> {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Release);
                    }
                }
                let _reset = Reset(&IN_HOOK);
                let message = panic_message(info);
                if let Ok(report) = collector.capture_panic(info, message) {
                    #[cfg(feature = "zip")]
                    let _ = collector.write_report_zip(&report);
                    #[cfg(not(feature = "zip"))]
                    let _ = collector.write_report_json(&report);
                }
            }
            if collector.chain_previous_hook {
                previous(info);
            }
        }));
        true
    }

    fn capture_panic(
        &self,
        info: &std::panic::PanicHookInfo<'_>,
        message: &str,
    ) -> Result<CrashReport, CrashpackError> {
        let source = info.location().map(|location| SourceLocation {
            file: location.file().to_owned(),
            line: location.line(),
            column: location.column(),
        });
        self.capture_inner(message, source, false, true)
    }

    fn sanitized(&self, value: &str, max_bytes: usize) -> String {
        truncate_text(self.policy.text(value), max_bytes)
    }

    fn capture_inner(
        &self,
        message: &str,
        mut source: Option<SourceLocation>,
        attachments: bool,
        nonblocking: bool,
    ) -> Result<CrashReport, CrashpackError> {
        let captured_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if let Some(source) = &mut source {
            source.file = self.sanitized(&source.file, self.limits.max_text_bytes);
        }
        let mut metadata = BTreeMap::new();
        for (key, value) in self
            .metadata
            .iter()
            .filter(|(key, _)| key.len() <= self.limits.max_metadata_key_bytes)
            .take(self.limits.max_metadata_entries)
        {
            // Keys are caller-defined public labels. Values are always redacted.
            let value = if self.policy.key_is_blocked(key) {
                truncate_text(self.policy.replacement.clone(), self.limits.max_text_bytes)
            } else {
                self.sanitized(value, self.limits.max_text_bytes)
            };
            metadata.insert(key.clone(), value);
        }

        let mut tracing_events = Vec::new();
        let mut remaining = self.limits.max_tracing_bytes;
        if let Some(buffer) = &self.tracing {
            for event in buffer
                .recent(self.limits.max_tracing_events, nonblocking)
                .into_iter()
                .rev()
            {
                if remaining == 0 || self.limits.max_event_bytes == 0 {
                    break;
                }
                let event = self.sanitized(&event, self.limits.max_event_bytes.min(remaining));
                remaining -= event.len();
                tracing_events.push(event);
            }
            tracing_events.reverse();
        }

        Ok(CrashReport {
            panic_message: self.sanitized(message, self.limits.max_text_bytes),
            source,
            backtrace: (self.include_backtrace && self.limits.max_backtrace_bytes > 0).then(|| {
                self.sanitized(
                    &Backtrace::force_capture().to_string(),
                    self.limits.max_backtrace_bytes,
                )
            }),
            application_version: self
                .application_version
                .as_deref()
                .map(|version| self.sanitized(version, self.limits.max_text_bytes)),
            os: std::env::consts::OS.to_owned(),
            architecture: std::env::consts::ARCH.to_owned(),
            target: option_env!("TARGET")
                .map(|target| self.sanitized(target, self.limits.max_text_bytes)),
            metadata,
            tracing_events,
            attachments: if attachments {
                self.collect_attachments()?
            } else {
                Vec::new()
            },
            captured_at_unix,
        })
    }

    fn collect_attachments(&self) -> Result<Vec<Attachment>, CrashpackError> {
        if self.attachments.len() > self.limits.max_attachments {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many attachment providers",
            )
            .into());
        }
        let mut names = BTreeSet::new();
        let mut total = 0usize;
        let mut attachments = Vec::new();
        for provider in self.attachments.iter() {
            let name = provider.name().to_owned();
            if !safe_attachment_name(&name) {
                return Err(CrashpackError::Attachment {
                    name: name.clone(),
                    source: AttachmentError::UnsafeName(name),
                });
            }
            if !names.insert(name.to_ascii_lowercase()) {
                return Err(CrashpackError::Attachment {
                    name,
                    source: AttachmentError::Collection("duplicate attachment name".into()),
                });
            }
            let data = provider
                .collect()
                .map_err(|source| CrashpackError::Attachment {
                    name: name.clone(),
                    source,
                })?;
            if data.len() > self.limits.max_attachment_bytes
                || data.len() > self.limits.max_total_attachment_bytes.saturating_sub(total)
            {
                return Err(CrashpackError::Attachment {
                    name,
                    source: AttachmentError::Collection("attachment byte limit exceeded".into()),
                });
            }
            total += data.len();
            attachments.push(Attachment { name, data });
        }
        Ok(attachments)
    }

    fn temporary_report(&self) -> Result<NamedTempFile, CrashpackError> {
        let mut directory = fs::DirBuilder::new();
        directory.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            directory.mode(0o700);
        }
        directory.create(&self.output_dir)?;
        // tempfile uses restrictive file permissions on Unix and cleans up
        // temporary files on ordinary errors.
        Ok(tempfile::Builder::new()
            .prefix(".crashpack-")
            .suffix(".tmp")
            .tempfile_in(&self.output_dir)?)
    }

    fn publish_report(
        &self,
        mut temp: NamedTempFile,
        extension: &str,
    ) -> Result<PathBuf, CrashpackError> {
        temp.as_file_mut().flush()?;
        temp.as_file().sync_all()?;
        let base = format!("crash-{}-{}", std::process::id(), unix_nanos());
        for suffix in 0..1000_u32 {
            let name = if suffix == 0 {
                format!("{base}.{extension}")
            } else {
                format!("{base}-{suffix}.{extension}")
            };
            let path = self.output_dir.join(name);
            match temp.persist_noclobber(&path) {
                Ok(_) => return Ok(path),
                Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                    temp = error.file;
                }
                Err(error) => return Err(error.error.into()),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not find a unique crash report path",
        )
        .into())
    }

    fn write_report_json(&self, report: &CrashReport) -> Result<PathBuf, CrashpackError> {
        let mut temp = self.temporary_report()?;
        serde_json::to_writer_pretty(temp.as_file_mut(), report)?;
        self.publish_report(temp, "json")
    }

    #[cfg(feature = "zip")]
    fn write_report_zip(&self, report: &CrashReport) -> Result<PathBuf, CrashpackError> {
        let mut temp = self.temporary_report()?;
        {
            let mut archive = zip::ZipWriter::new(temp.as_file_mut());
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .unix_permissions(0o600);
            archive.start_file("report.json", options)?;
            serde_json::to_writer_pretty(&mut archive, report)?;
            for attachment in &report.attachments {
                archive.start_file(format!("attachments/{}", attachment.name), options)?;
                archive.write_all(&attachment.data)?;
            }
            archive.finish()?;
        }
        self.publish_report(temp, "zip")
    }
}

fn safe_attachment_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 128
        || !name.as_bytes()[0].is_ascii_alphanumeric()
        || name.ends_with(['.', ' '])
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' '))
    {
        return false;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return false;
    }
    for prefix in ["COM", "LPT"] {
        if stem
            .strip_prefix(prefix)
            .is_some_and(|n| n.len() == 1 && matches!(n.as_bytes()[0], b'1'..=b'9'))
        {
            return false;
        }
    }
    true
}

fn unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

fn panic_message<'a>(info: &'a std::panic::PanicHookInfo<'_>) -> &'a str {
    if let Some(message) = info.payload().downcast_ref::<&str>() {
        return message;
    }
    if let Some(message) = info.payload().downcast_ref::<String>() {
        return message.as_str();
    }
    "panic payload was not a string"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct StaticAttachment;
    impl AttachmentProvider for StaticAttachment {
        fn name(&self) -> &str {
            "context.txt"
        }
        fn collect(&self) -> Result<Vec<u8>, AttachmentError> {
            Ok(b"approved context".to_vec())
        }
    }

    #[test]
    fn redaction_does_not_collect_environment() {
        let policy = RedactionPolicy::default();
        let mut metadata = BTreeMap::new();
        metadata.insert("api_token".into(), "secret-value".into());
        metadata.insert("safe".into(), "/home/user/private".into());
        let output = policy.metadata(&metadata);
        assert_eq!(output["api_token"], "[REDACTED]");
        assert_eq!(output["safe"], "[REDACTED]");
    }

    #[test]
    fn nonblocking_capture_skips_busy_buffer() {
        let buffer = TracingRingBuffer::new(2);
        buffer.record("event");
        let collector = CrashpackBuilder::new("unused")
            .include_backtrace(false)
            .tracing_buffer(buffer.clone())
            .build();
        let _locked = buffer.inner.lock().unwrap();
        assert!(buffer.try_snapshot().is_none());
        let report = collector
            .capture_inner("message", None, false, true)
            .unwrap();
        assert!(report.tracing_events.is_empty());
    }

    #[test]
    fn ring_buffer_is_bounded() {
        let buffer = TracingRingBuffer::new(2);
        buffer.record("one");
        buffer.record("two");
        buffer.record("three");
        assert_eq!(buffer.snapshot(), vec!["two", "three"]);
    }

    #[test]
    fn json_report_omits_attachment_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let collector = CrashpackBuilder::new(directory.path())
            .application_version("1.2.3")
            .attachment(StaticAttachment)
            .build();
        let path = collector.write_json("panic token=secret").unwrap();
        let json = fs::read_to_string(path).unwrap();
        assert!(json.contains("panic [REDACTED]"));
        assert!(json.contains("application_version"));
        assert!(!json.contains("approved context"));
    }

    #[test]
    fn reports_never_overwrite_existing_files() {
        let directory = tempfile::tempdir().unwrap();
        let collector = CrashpackBuilder::new(directory.path()).build();
        let first = collector.write_json("one").unwrap();
        let second = collector.write_json("two").unwrap();
        assert_ne!(first, second);
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }
}
