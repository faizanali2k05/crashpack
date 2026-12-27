//! End-to-end privacy, report-writing and resource-limit regression tests.

use crashpack::{
    AttachmentError, AttachmentProvider, CaptureLimits, CrashReport, CrashpackBuilder,
    RedactionPolicy, TracingRingBuffer,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

struct Bytes {
    name: String,
    data: Vec<u8>,
}

impl AttachmentProvider for Bytes {
    fn name(&self) -> &str {
        &self.name
    }

    fn collect(&self) -> Result<Vec<u8>, AttachmentError> {
        Ok(self.data.clone())
    }
}

struct Counted(Arc<AtomicUsize>);

impl AttachmentProvider for Counted {
    fn name(&self) -> &str {
        "context.txt"
    }

    fn collect(&self) -> Result<Vec<u8>, AttachmentError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(b"approved context".to_vec())
    }
}

struct NeverCall;

impl AttachmentProvider for NeverCall {
    fn name(&self) -> &str {
        panic!("panic hook must not call attachment name")
    }

    fn collect(&self) -> Result<Vec<u8>, AttachmentError> {
        panic!("panic hook must not collect attachments")
    }
}

#[test]
fn redaction_handles_common_credentials_and_paths() {
    let policy = RedactionPolicy::default();
    for input in [
        "error password=sample-secret",
        "error PASSWORD = \"sample-secret multi word\"",
        "error {\"api-key\": \"sample-secret\"}",
        "Authorization: Bearer sample-secret",
        "Bearer sample-secret",
        "client_secret: sample-secret",
        "Cookie: session=sample-secret",
        "error private-key = \"line\nsample-secret\"",
        "error /home/sample-secret/my file.txt",
        "path=/home/sample-secret/my file.txt",
        "error C:\\Users\\sample-secret\\private data.txt",
        "error \\\\server\\sample-secret\\file",
        "fetch https://sample-secret@example.invalid",
    ] {
        let safe = policy.text(input);
        assert!(!safe.contains("sample-secret"), "{input}: {safe}");
        assert!(safe.contains("[REDACTED]"), "{input}: {safe}");
    }
    assert_eq!(
        policy.text("first\nat /home/me/secret file\nthird"),
        "first\nat [REDACTED]\nthird"
    );
    assert_eq!(
        policy.text("  ordinary text\n second line  "),
        "  ordinary text\n second line  "
    );
    assert_eq!(
        policy.text("ordinary /tmp password=\"hello\nsample-secret"),
        "ordinary [REDACTED]"
    );
    let custom = RedactionPolicy::new()
        .block_key("CUSTOM_KEY")
        .replacement("<hidden>");
    assert_eq!(custom.text("custom-key: sample-secret"), "<hidden>");
    assert_eq!(
        RedactionPolicy::new()
            .redact_paths(false)
            .text("at C:\\Users\\me"),
        "at C:\\Users\\me"
    );
}

#[test]
fn explicit_capture_reapplies_policy_to_trace_and_version() {
    let ring = TracingRingBuffer::new(16);
    ring.record("safe event");
    ring.record("warning authorization: Bearer sample-secret");
    ring.record("warning at C:\\Users\\sample-secret\\file");
    let directory = tempfile::tempdir().unwrap();
    let report = CrashpackBuilder::new(directory.path())
        .application_version("token=sample-secret")
        .include_backtrace(false)
        .metadata("api-key", "sample-secret")
        .metadata("debug_path", "/home/sample-secret/file")
        .tracing_buffer(ring.clone())
        .build()
        .capture("panic password=sample-secret")
        .unwrap();

    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("sample-secret"));
    assert!(!format!("{ring:?}").contains("sample-secret"));
    assert_eq!(report.application_version.as_deref(), Some("[REDACTED]"));
    assert_eq!(report.metadata["api-key"], "[REDACTED]");
    assert_eq!(report.tracing_events.len(), 3);
    assert_eq!(report.tracing_events[0], "safe event");
}

#[test]
fn limits_are_utf8_safe_and_recent_events_are_retained() {
    let disabled = TracingRingBuffer::new(0);
    disabled.record("ignore");
    assert!(disabled.snapshot().is_empty());
    let ring = TracingRingBuffer::with_max_event_bytes(3, 7);
    ring.record("abcdefghi");
    ring.record("你好🙂");
    ring.record("123456");
    assert_eq!(ring.snapshot(), ["abcdefg", "你好", "123456"]);
    assert_eq!(ring.try_snapshot().unwrap(), ring.snapshot());

    let limits = CaptureLimits {
        max_text_bytes: 6,
        max_metadata_entries: 1,
        max_metadata_key_bytes: 2,
        max_tracing_events: 2,
        max_event_bytes: 5,
        max_tracing_bytes: 8,
        ..CaptureLimits::default()
    };
    let report = CrashpackBuilder::new("unused")
        .include_backtrace(false)
        .limits(limits)
        .metadata("a", "abcdefghi")
        .metadata("b", "not retained")
        .metadata("long", "not retained")
        .tracing_buffer(ring)
        .build()
        .capture("你好🙂")
        .unwrap();
    assert_eq!(report.panic_message, "你好");
    assert_eq!(report.metadata.len(), 1);
    assert_eq!(report.metadata["a"], "abcdef");
    assert_eq!(report.tracing_events, ["你", "12345"]);
    assert_eq!(
        report.tracing_events.iter().map(String::len).sum::<usize>(),
        8
    );
}

#[test]
fn rejects_unsafe_and_duplicate_attachment_names() {
    for name in [
        "",
        ".",
        "..",
        "../context.txt",
        "C:secret",
        "a/b",
        "a\\b",
        "CON.txt",
        "LPT1.log",
        "a.",
        "a ",
        "a\nb",
        "a?b",
        "a:b",
        "名前.txt",
    ] {
        let result = CrashpackBuilder::new("unused")
            .include_backtrace(false)
            .attachment(Bytes {
                name: name.into(),
                data: vec![1],
            })
            .build()
            .capture("test");
        assert!(result.is_err(), "accepted {name:?}");
    }
    let result = CrashpackBuilder::new("unused")
        .include_backtrace(false)
        .attachment(Bytes {
            name: "Report.txt".into(),
            data: vec![],
        })
        .attachment(Bytes {
            name: "report.TXT".into(),
            data: vec![],
        })
        .build()
        .capture("test");
    assert!(result.is_err());
}

#[test]
fn attachment_limits_and_json_do_not_call_providers() {
    let calls = Arc::new(AtomicUsize::new(0));
    let directory = tempfile::tempdir().unwrap();
    let collector = CrashpackBuilder::new(directory.path())
        .include_backtrace(false)
        .attachment(Counted(Arc::clone(&calls)))
        .build();
    let path = collector.write_json("test").unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let report: CrashReport = serde_json::from_reader(fs::File::open(path).unwrap()).unwrap();
    assert!(report.attachments.is_empty());
    assert_eq!(collector.capture("test").unwrap().attachments.len(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let limits = CaptureLimits {
        max_attachments: 2,
        max_attachment_bytes: 3,
        max_total_attachment_bytes: 5,
        ..CaptureLimits::default()
    };
    let make = |data_a: Vec<u8>, data_b: Vec<u8>| {
        CrashpackBuilder::new(directory.path())
            .include_backtrace(false)
            .limits(limits)
            .attachment(Bytes {
                name: "a.txt".into(),
                data: data_a,
            })
            .attachment(Bytes {
                name: "b.txt".into(),
                data: data_b,
            })
            .build()
    };
    assert!(make(vec![0; 4], vec![0; 1]).capture("test").is_err());
    assert!(make(vec![0; 3], vec![0; 3]).capture("test").is_err());
    assert!(make(vec![0; 3], vec![0; 2]).capture("test").is_ok());

    let collector = CrashpackBuilder::new(directory.path())
        .include_backtrace(false)
        .limits(CaptureLimits {
            max_attachments: 0,
            ..limits
        })
        .attachment(NeverCall)
        .build();
    assert!(collector.capture("test").is_err());
    assert!(collector.write_json("test").is_ok());
}

#[test]
fn concurrent_writes_publish_complete_distinct_files() {
    let directory = tempfile::tempdir().unwrap();
    let collector = CrashpackBuilder::new(directory.path())
        .include_backtrace(false)
        .build();
    let threads: Vec<_> = (0..16)
        .map(|i| {
            let collector = collector.clone();
            std::thread::spawn(move || collector.write_json(format!("message {i}")).unwrap())
        })
        .collect();
    let paths: BTreeSet<_> = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect();
    assert_eq!(paths.len(), 16);
    for path in paths {
        let report: CrashReport = serde_json::from_reader(fs::File::open(path).unwrap()).unwrap();
        assert!(report.panic_message.starts_with("message "));
    }
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 16);
    assert!(fs::read_dir(directory.path()).unwrap().all(|entry| {
        entry
            .unwrap()
            .path()
            .extension()
            .is_some_and(|ext| ext == "json")
    }));
}

#[cfg(unix)]
#[test]
fn newly_created_reports_and_directory_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("reports");
    let collector = CrashpackBuilder::new(&dir).include_backtrace(false).build();
    let path = collector.write_json("test").unwrap();
    assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o077, 0);
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
}

#[test]
fn output_error_does_not_overwrite_existing_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("not-a-directory");
    fs::write(&path, "keep me").unwrap();
    let collector = CrashpackBuilder::new(&path)
        .include_backtrace(false)
        .build();
    assert!(collector.write_json("test").is_err());
    assert_eq!(fs::read_to_string(path).unwrap(), "keep me");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[cfg(feature = "zip")]
#[test]
fn zip_has_only_report_and_approved_attachment() {
    use std::io::Read;
    let directory = tempfile::tempdir().unwrap();
    let collector = CrashpackBuilder::new(directory.path())
        .include_backtrace(false)
        .attachment(Bytes {
            name: "context.txt".into(),
            data: b"approved".to_vec(),
        })
        .build();
    let path = collector.write_zip("token=sample-secret").unwrap();
    let mut archive = zip::ZipArchive::new(fs::File::open(path).unwrap()).unwrap();
    assert_eq!(archive.len(), 2);
    let report: CrashReport =
        serde_json::from_reader(archive.by_name("report.json").unwrap()).unwrap();
    assert_eq!(report.panic_message, "[REDACTED]");
    let mut data = String::new();
    archive
        .by_name("attachments/context.txt")
        .unwrap()
        .read_to_string(&mut data)
        .unwrap();
    assert_eq!(data, "approved");
}

#[cfg(feature = "tracing")]
#[test]
fn tracing_layer_redacts_sensitive_fields_and_custom_marker() {
    use tracing_subscriber::prelude::*;
    let ring = TracingRingBuffer::new(10);
    let subscriber = tracing_subscriber::registry()
        .with(ring.layer(RedactionPolicy::new().replacement("<hidden>")));
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            authorization = "sample-secret",
            path = "C:\\Users\\sample-secret\\doc"
        );
    });
    let events = ring.snapshot().join("\n");
    assert!(!events.contains("sample-secret"));
    assert!(events.contains("<hidden>"));
}

#[test]
fn panic_hook_child() {
    let Some(dir) = std::env::var_os("CRASHPACK_TEST_CHILD_DIR") else {
        return;
    };
    let chain = std::env::var("CRASHPACK_TEST_CHAIN").unwrap() == "yes";
    let previous_called = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&previous_called);
    std::panic::set_hook(Box::new(move |_| {
        flag.store(true, Ordering::SeqCst);
    }));

    let collector = CrashpackBuilder::new(dir)
        .include_backtrace(true)
        .attachment(NeverCall)
        .chain_previous_hook(chain)
        .build();
    assert!(collector.install_panic_hook_once());
    assert!(!collector.install_panic_hook_once());
    let outcome = std::panic::catch_unwind(|| panic!("oops password=sample-secret"));
    assert!(outcome.is_err());
    assert_eq!(previous_called.load(Ordering::SeqCst), chain);
}

fn read_report(path: &Path) -> CrashReport {
    #[cfg(feature = "zip")]
    {
        let mut archive = zip::ZipArchive::new(fs::File::open(path).unwrap()).unwrap();
        assert_eq!(archive.len(), 1, "panic hook must not collect attachments");
        serde_json::from_reader(archive.by_name("report.json").unwrap()).unwrap()
    }
    #[cfg(not(feature = "zip"))]
    {
        serde_json::from_reader(fs::File::open(path).unwrap()).unwrap()
    }
}

#[test]
fn real_panic_in_child_is_redacted_with_optional_chaining() {
    for chain in ["yes", "no"] {
        let directory = tempfile::tempdir().unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "panic_hook_child", "--nocapture"])
            .env("CRASHPACK_TEST_CHILD_DIR", directory.path())
            .env("CRASHPACK_TEST_CHAIN", chain)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "child failed: {}",
            String::from_utf8_lossy(&child.stderr)
        );
        let paths: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(paths.len(), 1);
        let report = read_report(&paths[0]);
        assert_eq!(report.panic_message, "oops [REDACTED]");
        assert!(report.source.is_some());
        assert!(report.backtrace.is_some());
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("sample-secret")
        );
    }
}
