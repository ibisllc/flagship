//! Go's wording for OS errors (`*fs.PathError`, `*os.LinkError`), so the Rust helper's stderr is the Go helper's.

use std::path::Path;

/// Go's text for an OS error (`syscall.Errno.Error()`), for the common cases.
pub fn errno_text(e: &std::io::Error) -> String {
    let go = match e.raw_os_error() {
        Some(1) => Some("operation not permitted"),
        Some(2) => Some("no such file or directory"),
        Some(5) => Some("input/output error"),
        Some(6) => Some("no such device or address"),
        Some(12) => Some("cannot allocate memory"),
        Some(13) => Some("permission denied"),
        Some(20) => Some("not a directory"),
        Some(21) => Some("is a directory"),
        Some(17) => Some("file exists"),
        Some(24) => Some("too many open files"),
        _ => None,
    };
    if let Some(t) = go {
        return t.to_owned();
    }
    let s = e.to_string();
    let s = s.split(" (os error").next().unwrap_or_default();
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().chain(c).collect(),
        None => String::new(),
    }
}

/// `<op> <path>: <errno>`, Go's `*fs.PathError`.
#[must_use]
pub fn path_error(op: &str, path: &Path, e: &std::io::Error) -> String {
    format!("{op} {}: {}", path.display(), errno_text(e))
}

/// `rename <old> <new>: <errno>`, Go's `*os.LinkError`.
#[must_use]
pub fn link_error(op: &str, old: &Path, new: &Path, e: &std::io::Error) -> String {
    format!(
        "{op} {} {}: {}",
        old.display(),
        new.display(),
        errno_text(e)
    )
}
