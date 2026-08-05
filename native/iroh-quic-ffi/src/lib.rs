//! The iroh transport, behind a C ABI.
//!
//! `System.Net.Quic` cannot be made to speak iroh. It has no way to express RFC 7250 raw public
//! keys, on Windows it runs on Schannel which will not touch an Ed25519 certificate, and it cannot
//! negotiate the QUIC extensions iroh relies on for moving a connection between paths. So the
//! transport is iroh's own, and this crate is the seam.
//!
//! What lives here is only the transport: binding, dialling, accepting, and streams. Everything
//! above a connection — ALPN routing, blobs, gossip, tickets, the relay server — stays in C#,
//! where it can be read, tested and debugged as .NET code.
//!
//! # The shape of the ABI
//!
//! Anything that can block takes a callback and an opaque pointer, and fires exactly once. Handles
//! are reference-counted: the caller holds one, in-flight operations hold their own, so freeing a
//! handle while a read is outstanding is safe. Addresses cross the boundary as postcard bytes,
//! which is the same encoding tickets use, so there is only one way to describe where a peer is.

mod callback;
mod connection;
mod endpoint;
mod error;
mod ffi;
pub mod name;
mod runtime;
mod stream;

pub use callback::IrohCallback;
pub use connection::IrohConnection;
pub use endpoint::{IrohEndpoint, IrohEndpointOptions};
pub use error::Status;
pub use ffi::IrohBytes;
pub use stream::IrohStream;

/// The ABI version this build implements.
///
/// The managed side checks this on load. A mismatch means the native library and the assembly came
/// from different builds, which is worth failing on immediately rather than at the first call that
/// reads a struct field that moved.
pub const ABI_VERSION: u32 = 1;

/// Returns [`ABI_VERSION`].
#[unsafe(no_mangle)]
pub extern "C" fn iroh_abi_version() -> u32 {
    ABI_VERSION
}
