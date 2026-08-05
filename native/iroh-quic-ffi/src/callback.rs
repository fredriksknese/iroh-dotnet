//! How an asynchronous operation reports back.
//!
//! Everything here is async and .NET wants a `Task`, so the ABI is callback-shaped: the caller
//! hands over a function pointer and an opaque pointer identifying the operation, and exactly one
//! of them fires exactly once when the work finishes. The managed side turns that into a
//! completion source.
//!
//! The message pointer is only valid for the duration of the call. The caller copies what it needs
//! and the string is freed on return, which spares both sides an ownership rule to get wrong.

use std::ffi::{CString, c_char, c_void};
use std::fmt::Display;
use std::ptr;

use crate::error::Status;

/// Signature of the function invoked when an operation completes.
///
/// `value` is a handle for operations that produce one and a count for operations that transfer
/// bytes. `message` is null unless `status` is an error.
pub type IrohCallback = unsafe extern "C" fn(
    user_data: *mut c_void,
    status: i32,
    value: u64,
    message: *const c_char,
);

/// One pending operation's right to report back, exactly once.
pub struct Completion {
    callback: IrohCallback,
    user_data: usize,
}

// The pointer is opaque to us: we never dereference it, we only hand it back. The managed side is
// what decides whether the thing behind it can be touched from another thread, and it makes that
// true by pinning a completion source.
unsafe impl Send for Completion {}

impl Completion {
    /// Captures a callback and the caller's identifier for the operation.
    pub fn new(callback: IrohCallback, user_data: *mut c_void) -> Self {
        Self {
            callback,
            user_data: user_data as usize,
        }
    }

    /// Reports success, with a handle or a count.
    pub fn ok(self, value: u64) {
        unsafe {
            (self.callback)(self.user_data as *mut c_void, Status::Ok as i32, value, ptr::null());
        }
    }

    /// Reports failure.
    pub fn fail(self, status: Status, message: impl Display) {
        // A message with an interior nul would be the one case where this allocation fails, and
        // losing the text of an error is not worth failing an otherwise complete operation over.
        let text = CString::new(message.to_string())
            .unwrap_or_else(|_| c"error message contained a nul byte".to_owned());

        unsafe {
            (self.callback)(self.user_data as *mut c_void, status as i32, 0, text.as_ptr());
        }
    }
}
