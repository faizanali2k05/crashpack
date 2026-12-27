# Privacy model

Crashpack collects only explicitly supplied diagnostic inputs, panic data,
compile-time platform facts and optional backtraces. It does not enumerate
environment variables, command-line arguments, local files, credentials,
sockets, or network interfaces. It has no upload API.

The default redaction policy is heuristic. Recognized sensitive assignments or
authorization credentials redact the remaining text to avoid leaking quoted or
multiline values. Recognized absolute paths and HTTP/file URLs redact the rest of
their line. Capture reapplies the policy to panic and explicit messages, source
filenames, backtraces, versions, metadata values and tracing events. Caller-defined
metadata keys are public labels; relative paths, unrecognized secrets and opaque
attachment bytes can still be sensitive.

The default panic hook does not invoke attachment providers and skips a busy
tracing buffer. Explicit capture and ZIP output call trusted registered providers;
JSON-only writes do not. Attachment size/count limits apply after collection and
do not constrain allocation or work inside providers.

Previous panic hooks are invoked by default. They may print or otherwise handle
the original panic, independent of the redacted report. Disable chaining explicitly
only if appropriate for the application.

Review reports before sharing. Keep them in a trusted directory, configure
retention and permissions, and do not treat heuristic redaction as a guarantee
that any diagnostic artifact is safe to disclose.
