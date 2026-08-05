//! The tokio runtime everything runs on.
//!
//! One runtime for the process, created on first use. Giving each endpoint its own would mean each
//! endpoint carrying its own thread pool, and the managed side has no reason to think about how
//! many of those exist.

use std::sync::OnceLock;

use tokio::runtime::Runtime;

/// Returns the shared runtime, starting it if this is the first call.
pub fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();

    RUNTIME.get_or_init(|| {
        Runtime::new().expect("the tokio runtime could not be started")
    })
}
