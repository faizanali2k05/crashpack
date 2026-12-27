# Threat model

The output directory, including its parent directories, must be controlled by
the application or user. A local attacker who can read that directory can read
the bundle; an attacker who can swap or modify it can interfere with output.
On Unix new directories are created with mode 0700 (subject to umask) and
temporary report files use restrictive permissions. Existing permissions are
not changed and Windows access controls depend on the configured directory.

Reports are written and synced in a same-directory temporary file before a
no-clobber persistence operation. Normal errors clean up the temporary file;
filesystem-specific semantics limit atomicity and durability guarantees.
Abrupt termination may leave a temporary artifact.

Explicit attachments come from trusted application code. The collector checks
portable ASCII basenames and rejects duplicates ignoring ASCII case, path
separators, reserved device names, unsafe characters, and over-limit attachments.
It does not inspect or sanitize attachment content. Providers can allocate memory,
block or fail before returning; register only trusted providers.

The panic hook never calls attachment providers, avoids waiting for its tracing
mutex, captures at most one simultaneous panic, ignores ordinary output errors,
and optionally chains the previous hook (which may expose raw panic text).
This is not recovery from arbitrary process aborts, allocator failures,
backtrace capture deadlocks, or hostile filesystems.

Limits cap retained text and attachments, not all intermediate allocations,
CPU use, encoded file size, or disk accumulation across reports. Use operating
system permissions, explicit user review and a retention strategy.
