//! JNI exports of the overlay's QUIC dialer for `com.flagshipserver.app.core.overlay.QuinnQuic` (Android). Each export
//! is a thin shell over [`dialer`]; handles are registry numbers, so a stale one is refused, never dereferenced.

pub mod dialer;

use jni_sys::{JNI_FALSE, JNI_TRUE, JNIEnv, jboolean, jbyteArray, jclass, jint, jlong, jsize};
use std::os::fd::BorrowedFd;
use std::ptr;

/// # Safety
/// `env` must be the current thread's JNIEnv and `array` a live local reference to a byte[] or null.
unsafe fn array_len(env: *mut JNIEnv, array: jbyteArray) -> Option<usize> {
    if array.is_null() {
        return None;
    }
    // SAFETY: a JNIEnv from the JVM always carries its function table.
    let f = unsafe { &**env };
    // SAFETY: valid env and array, per the caller.
    usize::try_from(unsafe { (f.GetArrayLength?)(env, array) }).ok()
}

/// `len` bytes of `array` from `off`, after checking the range.
///
/// # Safety
/// As [`array_len`].
unsafe fn read(env: *mut JNIEnv, array: jbyteArray, off: jint, len: jint) -> Option<Vec<u8>> {
    // SAFETY: forwarded from the caller.
    let total = unsafe { array_len(env, array) }?;
    let (o, n) = (usize::try_from(off).ok()?, usize::try_from(len).ok()?);
    if o.checked_add(n)? > total {
        return None;
    }
    let mut out = vec![0u8; n];
    // SAFETY: a JNIEnv from the JVM always carries its function table.
    let f = unsafe { &**env };
    // SAFETY: the range is inside the array and `out` holds `len` bytes.
    unsafe { (f.GetByteArrayRegion?)(env, array, off, len, out.as_mut_ptr().cast()) };
    // SAFETY: as above.
    if unsafe { (f.ExceptionCheck?)(env) } != 0 {
        return None;
    }
    Some(out)
}

/// The whole of `array` as UTF-8.
///
/// # Safety
/// As [`array_len`].
unsafe fn text(env: *mut JNIEnv, array: jbyteArray) -> Option<String> {
    // SAFETY: forwarded from the caller.
    let n = jint::try_from(unsafe { array_len(env, array) }?).ok()?;
    // SAFETY: forwarded from the caller.
    String::from_utf8(unsafe { read(env, array, 0, n) }?).ok()
}

/// # Safety
/// `env` must be the current thread's JNIEnv.
unsafe fn new_array(env: *mut JNIEnv, bytes: &[u8]) -> jbyteArray {
    let Ok(len) = jsize::try_from(bytes.len()) else {
        return ptr::null_mut();
    };
    // SAFETY: a JNIEnv from the JVM always carries its function table.
    let f = unsafe { &**env };
    let (Some(new), Some(set)) = (f.NewByteArray, f.SetByteArrayRegion) else {
        return ptr::null_mut();
    };
    // SAFETY: valid env, per the caller.
    let array = unsafe { new(env, len) };
    if !array.is_null() {
        // SAFETY: `array` has `len` elements.
        unsafe { set(env, array, 0, len, bytes.as_ptr().cast()) };
    }
    array
}

/// Dial from a duplicate of `fd` (the caller keeps and closes its own): a connection handle or a negative code.
///
/// # Safety
/// Called by the JVM with valid arguments; `fd` must be an open UDP socket the caller owns for this call.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_flagshipserver_app_core_overlay_QuinnQuic_nativeDial(
    env: *mut JNIEnv,
    _class: jclass,
    fd: jint,
    targets: jbyteArray,
    alpn: jbyteArray,
    spki_sha256: jbyteArray,
    window_ms: jlong,
) -> jlong {
    // SAFETY: called by the JVM.
    let (Some(targets), Some(alpn), Some(spki)) =
        (unsafe { (text(env, targets), text(env, alpn), text(env, spki_sha256)) })
    else {
        return dialer::ERR_ARGUMENT.into();
    };
    if fd < 0 {
        return dialer::ERR_ARGUMENT.into();
    }
    // SAFETY: the caller keeps `fd` open for this call; only a duplicate is kept.
    let Ok(owned) = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned() else {
        return dialer::ERR_SOCKET.into();
    };
    let socket = std::net::UdpSocket::from(owned);
    if socket.local_addr().is_err() {
        return dialer::ERR_SOCKET.into();
    }
    dialer::dial(socket, &targets, &alpn, &spki, window_ms)
}

/// # Safety
/// Called by the JVM.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_flagshipserver_app_core_overlay_QuinnQuic_nativeCertificate(
    env: *mut JNIEnv,
    _class: jclass,
    conn: jlong,
) -> jbyteArray {
    match dialer::certificate(conn) {
        // SAFETY: called by the JVM.
        Some(der) => unsafe { new_array(env, &der) },
        None => ptr::null_mut(),
    }
}

/// # Safety
/// Called by the JVM.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_flagshipserver_app_core_overlay_QuinnQuic_nativeIsOpen(
    _env: *mut JNIEnv,
    _class: jclass,
    conn: jlong,
) -> jboolean {
    if dialer::is_open(conn) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// # Safety
/// Called by the JVM.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_flagshipserver_app_core_overlay_QuinnQuic_nativeOpenStream(
    _env: *mut JNIEnv,
    _class: jclass,
    conn: jlong,
) -> jlong {
    dialer::open_stream(conn)
}

/// Blocks until bytes arrive; writes them into `buf` from `off`: the count, -1 at the end, or a negative code.
///
/// # Safety
/// Called by the JVM.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_flagshipserver_app_core_overlay_QuinnQuic_nativeRead(
    env: *mut JNIEnv,
    _class: jclass,
    stream: jlong,
    buf: jbyteArray,
    off: jint,
    len: jint,
) -> jint {
    // SAFETY: called by the JVM.
    let Some(total) = (unsafe { array_len(env, buf) }) else {
        return dialer::ERR_ARGUMENT;
    };
    let (Ok(o), Ok(n)) = (usize::try_from(off), usize::try_from(len)) else {
        return dialer::ERR_ARGUMENT;
    };
    if n == 0 || o.checked_add(n).is_none_or(|end| end > total) {
        return dialer::ERR_ARGUMENT;
    }
    let mut tmp = vec![0u8; n.min(dialer::MAX_READ)];
    let got = dialer::read(stream, &mut tmp);
    let Some(chunk) = usize::try_from(got).ok().and_then(|g| tmp.get(..g)) else {
        return got;
    };
    // SAFETY: a JNIEnv from the JVM always carries its function table.
    let f = unsafe { &**env };
    let Some(set) = f.SetByteArrayRegion else {
        return dialer::ERR_IO;
    };
    // SAFETY: `off + got` is inside the array (got <= len).
    unsafe { set(env, buf, off, got, chunk.as_ptr().cast()) };
    got
}

/// Writes `len` bytes of `buf` from `off`: 0 or a negative code.
///
/// # Safety
/// Called by the JVM.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_flagshipserver_app_core_overlay_QuinnQuic_nativeWrite(
    env: *mut JNIEnv,
    _class: jclass,
    stream: jlong,
    buf: jbyteArray,
    off: jint,
    len: jint,
) -> jint {
    // SAFETY: called by the JVM.
    match unsafe { read(env, buf, off, len) } {
        Some(data) => dialer::write(stream, &data),
        None => dialer::ERR_ARGUMENT,
    }
}

/// # Safety
/// Called by the JVM.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_flagshipserver_app_core_overlay_QuinnQuic_nativeFinish(
    _env: *mut JNIEnv,
    _class: jclass,
    stream: jlong,
) -> jint {
    dialer::finish(stream)
}

/// # Safety
/// Called by the JVM.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_flagshipserver_app_core_overlay_QuinnQuic_nativeCloseStream(
    _env: *mut JNIEnv,
    _class: jclass,
    stream: jlong,
) {
    dialer::close_stream(stream);
}

/// # Safety
/// Called by the JVM.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_flagshipserver_app_core_overlay_QuinnQuic_nativeClose(
    _env: *mut JNIEnv,
    _class: jclass,
    conn: jlong,
) {
    dialer::close(conn);
}
