//! Status codes carried across the ABI.
//!
//! Rust error types do not survive the boundary, so every failure becomes a code plus a message.
//! The code is what the managed side branches on and the message is what it puts in the exception,
//! which means the codes only need to be as fine-grained as the decisions above them.

/// The result of an operation.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Succeeded.
    Ok = 0,
    /// Failed for a reason with no more specific code.
    Other = 1,
    /// A pointer was null, or a buffer was not the length it had to be.
    InvalidArgument = 2,
    /// The endpoint could not be bound.
    BindFailed = 3,
    /// The peer could not be reached, or refused the connection.
    ConnectFailed = 4,
    /// The connection ended.
    ConnectionLost = 5,
    /// The stream ended, or was reset by the peer.
    StreamClosed = 6,
    /// The endpoint has been closed and will not do any more work.
    EndpointClosed = 7,
    /// The caller's buffer was too small; the required length is returned alongside.
    BufferTooSmall = 8,
    /// An address, url or key could not be parsed.
    MalformedInput = 9,
}
