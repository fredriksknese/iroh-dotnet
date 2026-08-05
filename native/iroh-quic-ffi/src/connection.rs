//! An established connection, and the streams opened on it.

use std::ffi::c_void;

use iroh::endpoint::{Connection, VarInt};

use crate::callback::{Completion, IrohCallback};
use crate::error::Status;
use crate::ffi;
use crate::runtime::runtime;
use crate::stream::IrohStream;

/// A connection to a peer, authenticated by its endpoint id.
pub struct IrohConnection {
    connection: Connection,
}

impl IrohConnection {
    pub(crate) fn new(connection: Connection) -> Self {
        Self { connection }
    }
}

/// Opens a bidirectional stream. The callback receives an [`IrohStream`] handle.
///
/// # Safety
///
/// `connection` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_connection_open_bi(
    connection: *const IrohConnection,
    callback: IrohCallback,
    user_data: *mut c_void,
) {
    let completion = Completion::new(callback, user_data);

    let Some(connection) = (unsafe { ffi::clone_handle(connection) }) else {
        return completion.fail(Status::InvalidArgument, "connection must not be null");
    };

    runtime().spawn(async move {
        match connection.connection.open_bi().await {
            Ok((send, recv)) => completion.ok(ffi::into_handle(IrohStream::new(send, recv))),
            Err(err) => completion.fail(Status::ConnectionLost, format!("{err:#}")),
        }
    });
}

/// Waits for the peer to open a bidirectional stream.
///
/// # Safety
///
/// `connection` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_connection_accept_bi(
    connection: *const IrohConnection,
    callback: IrohCallback,
    user_data: *mut c_void,
) {
    let completion = Completion::new(callback, user_data);

    let Some(connection) = (unsafe { ffi::clone_handle(connection) }) else {
        return completion.fail(Status::InvalidArgument, "connection must not be null");
    };

    runtime().spawn(async move {
        match connection.connection.accept_bi().await {
            Ok((send, recv)) => completion.ok(ffi::into_handle(IrohStream::new(send, recv))),
            Err(err) => completion.fail(Status::ConnectionLost, format!("{err:#}")),
        }
    });
}

/// Waits for the connection to end, reporting why.
///
/// A connection the application closed itself completes this successfully; anything else is an
/// error carrying the reason.
///
/// # Safety
///
/// `connection` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_connection_closed(
    connection: *const IrohConnection,
    callback: IrohCallback,
    user_data: *mut c_void,
) {
    let completion = Completion::new(callback, user_data);

    let Some(connection) = (unsafe { ffi::clone_handle(connection) }) else {
        return completion.fail(Status::InvalidArgument, "connection must not be null");
    };

    runtime().spawn(async move {
        let reason = connection.connection.closed().await;
        completion.fail(Status::ConnectionLost, format!("{reason:#}"));
    });
}

/// Writes the peer's 32-byte identity into `out`.
///
/// # Safety
///
/// `connection` must be a live handle and `out` must have room for 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_connection_remote_id(
    connection: *const IrohConnection,
    out: *mut u8,
) -> i32 {
    let Some(connection) = (unsafe { connection.as_ref() }) else {
        return Status::InvalidArgument as i32;
    };

    unsafe { ffi::write_slice(connection.connection.remote_id().as_bytes(), out, 32, &mut 0) }
}

/// Writes the ALPN this connection negotiated.
///
/// # Safety
///
/// `connection` must be a live handle and `out` must have room for `capacity` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_connection_alpn(
    connection: *const IrohConnection,
    out: *mut u8,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    let Some(connection) = (unsafe { connection.as_ref() }) else {
        return Status::InvalidArgument as i32;
    };

    let Some(needed) = (unsafe { needed.as_mut() }) else {
        return Status::InvalidArgument as i32;
    };

    unsafe { ffi::write_slice(connection.connection.alpn(), out, capacity, needed) }
}

/// Closes the connection, telling the peer why.
///
/// # Safety
///
/// `connection` must be a live handle, and `reason` valid for `reason_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_connection_close(
    connection: *const IrohConnection,
    error_code: u32,
    reason: *const u8,
    reason_len: usize,
) -> i32 {
    let Some(connection) = (unsafe { connection.as_ref() }) else {
        return Status::InvalidArgument as i32;
    };

    let Some(reason) = (unsafe { ffi::read_slice(reason, reason_len) }) else {
        return Status::InvalidArgument as i32;
    };

    connection.connection.close(VarInt::from_u32(error_code), reason);
    Status::Ok as i32
}

/// Releases a connection handle.
///
/// # Safety
///
/// The handle must not be used again, and must not be freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_connection_free(connection: *const IrohConnection) {
    unsafe { ffi::free_handle(connection) };
}
