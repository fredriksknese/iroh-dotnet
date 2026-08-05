//! A bidirectional stream, presented to the managed side as one handle.
//!
//! QUIC gives a send half and a receive half, and .NET wants a single duplex `Stream`, so the two
//! halves live behind one handle. Each half has its own lock: a read and a write on the same
//! stream run at the same time, which is what a `Stream` that is being copied in both directions
//! needs, but two concurrent reads are serialized rather than interleaved into nonsense.

use std::ffi::c_void;

use iroh::endpoint::{RecvStream, SendStream, VarInt};
use tokio::sync::Mutex;

use crate::callback::{Completion, IrohCallback};
use crate::error::Status;
use crate::ffi;
use crate::runtime::runtime;

/// A bidirectional stream.
pub struct IrohStream {
    send: Mutex<SendStream>,
    recv: Mutex<RecvStream>,
}

impl IrohStream {
    pub(crate) fn new(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send: Mutex::new(send),
            recv: Mutex::new(recv),
        }
    }
}

/// Reads into `buf`, completing with the number of bytes read, or zero at the end of the stream.
///
/// # Safety
///
/// `stream` must be a live handle, and `buf` must stay valid and unmoved until the callback fires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_stream_read(
    stream: *const IrohStream,
    buf: *mut u8,
    len: usize,
    callback: IrohCallback,
    user_data: *mut c_void,
) {
    let completion = Completion::new(callback, user_data);

    let Some(stream) = (unsafe { ffi::clone_handle(stream) }) else {
        return completion.fail(Status::InvalidArgument, "stream must not be null");
    };

    if buf.is_null() && len != 0 {
        return completion.fail(Status::InvalidArgument, "buf must not be null");
    }

    // The caller pins the buffer for the lifetime of the operation, which is what lets this be
    // read into from another thread.
    let buf = Buffer { ptr: buf, len };

    runtime().spawn(async move {
        let buf = buf;
        let slice = unsafe { std::slice::from_raw_parts_mut(buf.ptr, buf.len) };

        match stream.recv.lock().await.read(slice).await {
            // `None` is a clean end of stream, which is a successful read of nothing rather than
            // an error — the same shape .NET's `Stream.ReadAsync` reports it in.
            Ok(read) => completion.ok(read.unwrap_or(0) as u64),
            Err(err) => completion.fail(Status::StreamClosed, format!("{err:#}")),
        }
    });
}

/// Writes all of `buf`, completing with the number of bytes written.
///
/// # Safety
///
/// `stream` must be a live handle, and `buf` must stay valid and unmoved until the callback fires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_stream_write(
    stream: *const IrohStream,
    buf: *const u8,
    len: usize,
    callback: IrohCallback,
    user_data: *mut c_void,
) {
    let completion = Completion::new(callback, user_data);

    let Some(stream) = (unsafe { ffi::clone_handle(stream) }) else {
        return completion.fail(Status::InvalidArgument, "stream must not be null");
    };

    if buf.is_null() && len != 0 {
        return completion.fail(Status::InvalidArgument, "buf must not be null");
    }

    let buf = Buffer {
        ptr: buf as *mut u8,
        len,
    };

    runtime().spawn(async move {
        let buf = buf;
        let slice = unsafe { std::slice::from_raw_parts(buf.ptr as *const u8, buf.len) };

        match stream.send.lock().await.write_all(slice).await {
            Ok(()) => completion.ok(buf.len as u64),
            Err(err) => completion.fail(Status::StreamClosed, format!("{err:#}")),
        }
    });
}

/// Finishes the send half, telling the peer no more data is coming.
///
/// # Safety
///
/// `stream` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_stream_finish(
    stream: *const IrohStream,
    callback: IrohCallback,
    user_data: *mut c_void,
) {
    let completion = Completion::new(callback, user_data);

    let Some(stream) = (unsafe { ffi::clone_handle(stream) }) else {
        return completion.fail(Status::InvalidArgument, "stream must not be null");
    };

    runtime().spawn(async move {
        match stream.send.lock().await.finish() {
            // Finishing a stream the peer already tore down is what was wanted anyway.
            Ok(()) | Err(_) => completion.ok(0),
        }
    });
}

/// Abandons both halves, unblocking anything waiting on them.
///
/// This is how a cancelled read or write is made to return: there is no way to cancel one
/// operation, so the stream it belongs to is torn down instead.
///
/// # Safety
///
/// `stream` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_stream_abort(stream: *const IrohStream, error_code: u32) -> i32 {
    let Some(stream) = (unsafe { ffi::clone_handle(stream) }) else {
        return Status::InvalidArgument as i32;
    };

    runtime().spawn(async move {
        let code = VarInt::from_u32(error_code);
        let _ = stream.send.lock().await.reset(code);
        let _ = stream.recv.lock().await.stop(code);
    });

    Status::Ok as i32
}

/// Releases a stream handle.
///
/// # Safety
///
/// The handle must not be used again, and must not be freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_stream_free(stream: *const IrohStream) {
    unsafe { ffi::free_handle(stream) };
}

/// A caller-owned buffer, carried onto a task.
///
/// The caller guarantees it stays put until the operation completes, which is exactly what pinning
/// it on the managed side provides.
struct Buffer {
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for Buffer {}
