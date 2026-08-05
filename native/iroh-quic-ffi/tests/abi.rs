//! Drives the C ABI the way the managed side will, from Rust.
//!
//! These go through the exported functions rather than the types behind them, so they exercise the
//! pointer handling, the callback contract and the handle lifetimes — the parts that have no
//! compiler checking them once the caller is on the other side of the boundary.

use std::ffi::{c_char, c_void};
use std::sync::mpsc;

use iroh_quic_ffi::*;

unsafe extern "C" {
    fn iroh_abi_version() -> u32;

    fn iroh_endpoint_bind(
        options: *const IrohEndpointOptions,
        callback: IrohCallback,
        user_data: *mut c_void,
    );
    fn iroh_endpoint_accept(
        endpoint: *const IrohEndpoint,
        callback: IrohCallback,
        user_data: *mut c_void,
    );
    fn iroh_endpoint_connect(
        endpoint: *const IrohEndpoint,
        addr: *const u8,
        addr_len: usize,
        alpn: *const u8,
        alpn_len: usize,
        callback: IrohCallback,
        user_data: *mut c_void,
    );
    fn iroh_endpoint_close(
        endpoint: *const IrohEndpoint,
        callback: IrohCallback,
        user_data: *mut c_void,
    );
    fn iroh_endpoint_id(endpoint: *const IrohEndpoint, out: *mut u8) -> i32;
    fn iroh_endpoint_addr(
        endpoint: *const IrohEndpoint,
        out: *mut u8,
        capacity: usize,
        needed: *mut usize,
    ) -> i32;
    fn iroh_endpoint_free(endpoint: *const IrohEndpoint);

    fn iroh_connection_open_bi(
        connection: *const IrohConnection,
        callback: IrohCallback,
        user_data: *mut c_void,
    );
    fn iroh_connection_accept_bi(
        connection: *const IrohConnection,
        callback: IrohCallback,
        user_data: *mut c_void,
    );
    fn iroh_connection_remote_id(connection: *const IrohConnection, out: *mut u8) -> i32;
    fn iroh_connection_alpn(
        connection: *const IrohConnection,
        out: *mut u8,
        capacity: usize,
        needed: *mut usize,
    ) -> i32;
    fn iroh_connection_free(connection: *const IrohConnection);

    fn iroh_stream_read(
        stream: *const IrohStream,
        buf: *mut u8,
        len: usize,
        callback: IrohCallback,
        user_data: *mut c_void,
    );
    fn iroh_stream_write(
        stream: *const IrohStream,
        buf: *const u8,
        len: usize,
        callback: IrohCallback,
        user_data: *mut c_void,
    );
    fn iroh_stream_finish(
        stream: *const IrohStream,
        callback: IrohCallback,
        user_data: *mut c_void,
    );
    fn iroh_stream_free(stream: *const IrohStream);
}

const ALPN: &[u8] = b"iroh-dotnet/abi-test/0";

/// What a completion reported, once it has been copied out of the callback's memory.
#[derive(Debug)]
struct Outcome {
    status: i32,
    value: u64,
    message: Option<String>,
}

impl Outcome {
    /// Unwraps a successful outcome, showing the native error message when there is not one.
    fn expect(self, what: &str) -> u64 {
        assert_eq!(
            self.status,
            Status::Ok as i32,
            "{what} failed: {}",
            self.message.unwrap_or_else(|| "no message".into())
        );
        self.value
    }
}

/// Stands in for the completion source the managed side pins.
struct Pending {
    sender: mpsc::SyncSender<Outcome>,
}

/// The callback every operation in these tests reports through.
unsafe extern "C" fn on_complete(
    user_data: *mut c_void,
    status: i32,
    value: u64,
    message: *const c_char,
) {
    // Exactly one completion per operation, so this takes ownership back.
    let pending = unsafe { Box::from_raw(user_data as *mut Pending) };

    let message = (!message.is_null())
        .then(|| unsafe { std::ffi::CStr::from_ptr(message) }.to_string_lossy().into_owned());

    let _ = pending.sender.send(Outcome {
        status,
        value,
        message,
    });
}

/// Starts an operation and waits for it, which is what an `await` will do on the other side.
fn call(start: impl FnOnce(IrohCallback, *mut c_void)) -> Outcome {
    let (sender, receiver) = mpsc::sync_channel(1);
    let pending = Box::into_raw(Box::new(Pending { sender }));

    start(on_complete, pending as *mut c_void);

    receiver
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the operation never completed")
}

/// Binds an endpoint with no relays and no address lookup, so the test needs no network.
fn bind(secret: [u8; 32]) -> *const IrohEndpoint {
    let alpn = IrohBytes {
        ptr: ALPN.as_ptr(),
        len: ALPN.len(),
    };

    let loopback = c"127.0.0.1:0";
    let bind_addrs = [loopback.as_ptr()];

    let options = IrohEndpointOptions {
        secret_key: secret.as_ptr(),
        alpns: &alpn,
        alpn_count: 1,
        relay_mode: 0,
        relay_urls: std::ptr::null(),
        relay_url_count: 0,
        address_lookup: 0,
        bind_addrs: bind_addrs.as_ptr(),
        bind_addr_count: bind_addrs.len(),
    };

    let handle = call(|cb, ud| unsafe { iroh_endpoint_bind(&options, cb, ud) }).expect("bind");
    handle as *const IrohEndpoint
}

fn endpoint_addr(endpoint: *const IrohEndpoint) -> Vec<u8> {
    let mut needed = 0usize;
    let status = unsafe { iroh_endpoint_addr(endpoint, std::ptr::null_mut(), 0, &mut needed) };
    assert_eq!(status, Status::BufferTooSmall as i32, "expected a size request");

    let mut buffer = vec![0u8; needed];
    let status =
        unsafe { iroh_endpoint_addr(endpoint, buffer.as_mut_ptr(), buffer.len(), &mut needed) };
    assert_eq!(status, Status::Ok as i32);

    buffer
}

#[test]
fn abi_version_is_reported() {
    assert_eq!(unsafe { iroh_abi_version() }, iroh_quic_ffi::ABI_VERSION);
}

#[test]
fn two_endpoints_echo_over_a_stream() {
    let server = bind([1u8; 32]);
    let client = bind([2u8; 32]);

    let mut server_id = [0u8; 32];
    assert_eq!(unsafe { iroh_endpoint_id(server, server_id.as_mut_ptr()) }, 0);

    let addr = endpoint_addr(server);

    // The accepting side has to be waiting before the dial, or the connection arrives with nobody
    // to hand it to.
    let (accepted_tx, accepted_rx) = mpsc::sync_channel(1);
    let server_handle = server as usize;
    std::thread::spawn(move || {
        let server = server_handle as *const IrohEndpoint;
        let connection = call(|cb, ud| unsafe { iroh_endpoint_accept(server, cb, ud) });
        accepted_tx.send(connection).unwrap();
    });

    let connection = call(|cb, ud| unsafe {
        iroh_endpoint_connect(
            client,
            addr.as_ptr(),
            addr.len(),
            ALPN.as_ptr(),
            ALPN.len(),
            cb,
            ud,
        )
    })
    .expect("connect") as *const IrohConnection;

    let accepted = accepted_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("nothing was accepted")
        .expect("accept") as *const IrohConnection;

    // Both sides know who they are talking to, and that is the whole point of the handshake.
    let mut remote = [0u8; 32];
    assert_eq!(unsafe { iroh_connection_remote_id(connection, remote.as_mut_ptr()) }, 0);
    assert_eq!(remote, server_id);

    let mut alpn = [0u8; 64];
    let mut needed = 0usize;
    assert_eq!(
        unsafe { iroh_connection_alpn(accepted, alpn.as_mut_ptr(), alpn.len(), &mut needed) },
        0
    );
    assert_eq!(&alpn[..needed], ALPN);

    let stream = call(|cb, ud| unsafe { iroh_connection_open_bi(connection, cb, ud) })
        .expect("open_bi") as *const IrohStream;

    let message = b"hello over the abi";
    let written = call(|cb, ud| unsafe {
        iroh_stream_write(stream, message.as_ptr(), message.len(), cb, ud)
    })
    .expect("write");
    assert_eq!(written, message.len() as u64);

    call(|cb, ud| unsafe { iroh_stream_finish(stream, cb, ud) }).expect("finish");

    // The stream only exists on the far side once something has been sent on it.
    let echo = call(|cb, ud| unsafe { iroh_connection_accept_bi(accepted, cb, ud) })
        .expect("accept_bi") as *const IrohStream;

    let mut received = vec![0u8; message.len()];
    let mut filled = 0usize;
    while filled < received.len() {
        let read = call(|cb, ud| unsafe {
            iroh_stream_read(
                echo,
                received[filled..].as_mut_ptr(),
                received.len() - filled,
                cb,
                ud,
            )
        })
        .expect("read");

        assert_ne!(read, 0, "the stream ended early");
        filled += read as usize;
    }

    assert_eq!(&received, message);

    // And the end of the stream reads as zero bytes rather than an error.
    let mut spare = [0u8; 8];
    let trailing = call(|cb, ud| unsafe {
        iroh_stream_read(echo, spare.as_mut_ptr(), spare.len(), cb, ud)
    })
    .expect("read at end of stream");
    assert_eq!(trailing, 0);

    unsafe {
        iroh_stream_free(stream);
        iroh_stream_free(echo);
        iroh_connection_free(connection);
        iroh_connection_free(accepted);
    }

    call(|cb, ud| unsafe { iroh_endpoint_close(client, cb, ud) }).expect("close client");
    call(|cb, ud| unsafe { iroh_endpoint_close(server, cb, ud) }).expect("close server");

    unsafe {
        iroh_endpoint_free(client);
        iroh_endpoint_free(server);
    }
}

#[test]
fn null_arguments_are_reported_rather_than_crashing() {
    let outcome = call(|cb, ud| unsafe { iroh_endpoint_bind(std::ptr::null(), cb, ud) });
    assert_eq!(outcome.status, Status::InvalidArgument as i32);
    assert!(outcome.message.is_some());

    let outcome = call(|cb, ud| unsafe { iroh_endpoint_accept(std::ptr::null(), cb, ud) });
    assert_eq!(outcome.status, Status::InvalidArgument as i32);

    let outcome = call(|cb, ud| unsafe { iroh_connection_open_bi(std::ptr::null(), cb, ud) });
    assert_eq!(outcome.status, Status::InvalidArgument as i32);

    // Freeing null is a no-op, because the managed side's handle type releases unconditionally.
    unsafe {
        iroh_endpoint_free(std::ptr::null());
        iroh_connection_free(std::ptr::null());
        iroh_stream_free(std::ptr::null());
    }
}

#[test]
fn a_malformed_address_is_an_error_not_a_panic() {
    let endpoint = bind([3u8; 32]);

    let garbage = [0xffu8; 8];
    let outcome = call(|cb, ud| unsafe {
        iroh_endpoint_connect(
            endpoint,
            garbage.as_ptr(),
            garbage.len(),
            ALPN.as_ptr(),
            ALPN.len(),
            cb,
            ud,
        )
    });

    assert_eq!(outcome.status, Status::MalformedInput as i32);

    unsafe { iroh_endpoint_free(endpoint) };
}
