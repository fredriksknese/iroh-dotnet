//! Turning C pointers into Rust values, and Rust values into handles.
//!
//! Everything the managed side passes is checked here rather than at each call site, so a null or
//! a bad length becomes a status code instead of undefined behaviour.
//!
//! Handles are `Arc` pointers. The managed side holds one strong reference per handle and returns
//! it by calling the matching free function, while operations in flight hold their own — so a
//! handle freed while a read is outstanding frees the memory only once the read is finished.

use std::ffi::{CStr, c_char};
use std::sync::Arc;

use crate::error::Status;

/// A borrowed byte string.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IrohBytes {
    /// Start of the bytes.
    pub ptr: *const u8,
    /// How many bytes.
    pub len: usize,
}

/// Borrows `len` bytes, treating a null pointer with zero length as empty.
///
/// # Safety
///
/// `ptr` must be valid for `len` bytes.
pub unsafe fn read_slice<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    match (ptr.is_null(), len) {
        (true, 0) => Some(&[]),
        (true, _) => None,
        (false, _) => Some(unsafe { std::slice::from_raw_parts(ptr, len) }),
    }
}

/// Copies a fixed-size array out of the caller's memory.
///
/// # Safety
///
/// `ptr` must be valid for `N` bytes.
pub unsafe fn read_array<const N: usize>(ptr: *const u8) -> Option<[u8; N]> {
    let slice = unsafe { read_slice(ptr, N) }?;
    slice.try_into().ok()
}

/// Copies an array of byte strings.
///
/// # Safety
///
/// `ptr` must be valid for `count` entries, each describing valid memory.
pub unsafe fn read_byte_strings(ptr: *const IrohBytes, count: usize) -> Option<Vec<Vec<u8>>> {
    if count == 0 {
        return Some(Vec::new());
    }

    if ptr.is_null() {
        return None;
    }

    let entries = unsafe { std::slice::from_raw_parts(ptr, count) };
    entries
        .iter()
        .map(|entry| unsafe { read_slice(entry.ptr, entry.len) }.map(<[u8]>::to_vec))
        .collect()
}

/// Copies an array of nul-terminated strings.
///
/// # Safety
///
/// `ptr` must be valid for `count` entries, each a nul-terminated string.
pub unsafe fn read_strings(ptr: *const *const c_char, count: usize) -> Option<Vec<String>> {
    if count == 0 {
        return Some(Vec::new());
    }

    if ptr.is_null() {
        return None;
    }

    let entries = unsafe { std::slice::from_raw_parts(ptr, count) };
    entries
        .iter()
        .map(|&entry| {
            if entry.is_null() {
                return None;
            }

            unsafe { CStr::from_ptr(entry) }.to_str().ok().map(str::to_owned)
        })
        .collect()
}

/// Copies `source` into the caller's buffer, reporting the length it needed either way.
///
/// # Safety
///
/// `out` must be valid for `capacity` bytes and `needed` must be a valid reference.
pub unsafe fn write_slice(
    source: &[u8],
    out: *mut u8,
    capacity: usize,
    needed: &mut usize,
) -> i32 {
    *needed = source.len();

    if capacity < source.len() {
        return Status::BufferTooSmall as i32;
    }

    if out.is_null() {
        return Status::InvalidArgument as i32;
    }

    unsafe { std::ptr::copy_nonoverlapping(source.as_ptr(), out, source.len()) };
    Status::Ok as i32
}

/// Turns an owned value into a handle the caller is responsible for freeing.
pub fn into_handle<T>(value: T) -> u64 {
    into_handle_arc(Arc::new(value))
}

/// Turns an already shared value into a handle.
pub fn into_handle_arc<T>(value: Arc<T>) -> u64 {
    Arc::into_raw(value) as usize as u64
}

/// Takes another reference to the value behind a handle, so it can outlive the call.
///
/// # Safety
///
/// `handle` must have come from [`into_handle`] and must not have been freed.
pub unsafe fn clone_handle<T>(handle: *const T) -> Option<Arc<T>> {
    if handle.is_null() {
        return None;
    }

    let arc = unsafe { Arc::from_raw(handle) };
    let cloned = Arc::clone(&arc);

    // The handle keeps its own reference; this one was only borrowed to clone from.
    std::mem::forget(arc);
    Some(cloned)
}

/// Releases the reference a handle holds.
///
/// # Safety
///
/// `handle` must have come from [`into_handle`] and must not be freed twice.
pub unsafe fn free_handle<T>(handle: *const T) {
    if !handle.is_null() {
        drop(unsafe { Arc::from_raw(handle) });
    }
}
