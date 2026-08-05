//! Binding, dialling and accepting.

use std::ffi::{CStr, c_char, c_void};
use std::sync::Arc;

use iroh::endpoint::{Connection, presets};
use iroh::{Endpoint, EndpointAddr, RelayMap, RelayMode, SecretKey};
use tokio::sync::{Mutex, mpsc};

use crate::callback::{Completion, IrohCallback};
use crate::connection::IrohConnection;
use crate::error::Status;
use crate::ffi::{self, IrohBytes};
use crate::runtime::runtime;

/// How many accepted connections may wait to be picked up.
///
/// Handshakes complete on their own tasks, so this bounds how far ahead of the application the
/// accept loop may run. Past it the loop stops accepting, which is the backpressure a peer should
/// see rather than an unbounded queue on this side.
const ACCEPT_QUEUE_DEPTH: usize = 64;

/// Where an endpoint looks up peers it has only an identity for.
const LOOKUP_NONE: u32 = 0;
/// n0's DNS and pkarr services, which is what iroh uses by default.
const LOOKUP_N0: u32 = 1;

/// What relays an endpoint uses.
const RELAY_DISABLED: u32 = 0;
/// n0's production relays.
const RELAY_DEFAULT: u32 = 1;
/// n0's staging relays.
const RELAY_STAGING: u32 = 2;
/// The relays named in [`IrohEndpointOptions::relay_urls`].
const RELAY_CUSTOM: u32 = 3;

/// Everything needed to bind an endpoint.
#[repr(C)]
pub struct IrohEndpointOptions {
    /// The 32-byte Ed25519 secret key backing the endpoint's identity.
    pub secret_key: *const u8,
    /// The ALPNs this endpoint accepts connections for.
    pub alpns: *const IrohBytes,
    /// How many entries `alpns` has.
    pub alpn_count: usize,
    /// One of the `RELAY_*` constants.
    pub relay_mode: u32,
    /// Relay urls, used when `relay_mode` is custom. Each is a nul-terminated utf-8 string.
    pub relay_urls: *const *const c_char,
    /// How many entries `relay_urls` has.
    pub relay_url_count: usize,
    /// One of the `LOOKUP_*` constants.
    pub address_lookup: u32,
    /// Socket addresses to bind, or none to let iroh choose. Nul-terminated utf-8 strings.
    pub bind_addrs: *const *const c_char,
    /// How many entries `bind_addrs` has.
    pub bind_addr_count: usize,
}

/// A bound endpoint.
pub struct IrohEndpoint {
    endpoint: Endpoint,
    /// Connections that finished handshaking and are waiting to be accepted.
    incoming: Mutex<mpsc::Receiver<Connection>>,
}

impl IrohEndpoint {
    /// Hands out the endpoint itself, which is cheap to clone and internally shared.
    fn endpoint(&self) -> Endpoint {
        self.endpoint.clone()
    }
}

/// Binds an endpoint. The callback receives an [`IrohEndpoint`] handle.
///
/// # Safety
///
/// Every pointer in `options` must be valid for the duration of this call, and `callback` must
/// stay callable until it fires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_endpoint_bind(
    options: *const IrohEndpointOptions,
    callback: IrohCallback,
    user_data: *mut c_void,
) {
    let completion = Completion::new(callback, user_data);

    let Some(options) = (unsafe { options.as_ref() }) else {
        return completion.fail(Status::InvalidArgument, "options must not be null");
    };

    let config = match unsafe { BindConfig::read(options) } {
        Ok(config) => config,
        Err((status, message)) => return completion.fail(status, message),
    };

    runtime().spawn(async move {
        match config.bind().await {
            Ok(endpoint) => completion.ok(ffi::into_handle_arc(endpoint)),
            Err((status, message)) => completion.fail(status, message),
        }
    });
}

/// Everything read out of the options struct, owned so it can cross onto a task.
struct BindConfig {
    secret_key: SecretKey,
    alpns: Vec<Vec<u8>>,
    relay_mode: RelayMode,
    address_lookup: u32,
    bind_addrs: Vec<String>,
}

impl BindConfig {
    /// Copies the caller's options out of their memory before anything is spawned.
    unsafe fn read(options: &IrohEndpointOptions) -> Result<Self, (Status, String)> {
        let secret_key = unsafe { ffi::read_array::<32>(options.secret_key) }
            .ok_or_else(|| (Status::InvalidArgument, "secret_key must be 32 bytes".into()))?;

        let alpns = unsafe { ffi::read_byte_strings(options.alpns, options.alpn_count) }
            .ok_or_else(|| (Status::InvalidArgument, "alpns is malformed".into()))?;

        let relay_urls = unsafe { ffi::read_strings(options.relay_urls, options.relay_url_count) }
            .ok_or_else(|| (Status::MalformedInput, "a relay url is not valid utf-8".into()))?;

        let relay_mode = match options.relay_mode {
            RELAY_DISABLED => RelayMode::Disabled,
            RELAY_DEFAULT => RelayMode::Default,
            RELAY_STAGING => RelayMode::Staging,
            RELAY_CUSTOM => {
                let map = RelayMap::try_from_iter(relay_urls.iter().map(String::as_str))
                    .map_err(|err| (Status::MalformedInput, format!("relay url: {err:#}")))?;
                RelayMode::Custom(map)
            }
            other => {
                return Err((
                    Status::InvalidArgument,
                    format!("{other} is not a relay mode"),
                ));
            }
        };

        let bind_addrs = unsafe { ffi::read_strings(options.bind_addrs, options.bind_addr_count) }
            .ok_or_else(|| (Status::MalformedInput, "a bind address is not valid utf-8".into()))?;

        Ok(Self {
            secret_key: SecretKey::from_bytes(&secret_key),
            alpns,
            relay_mode,
            address_lookup: options.address_lookup,
            bind_addrs,
        })
    }

    async fn bind(self) -> Result<Arc<IrohEndpoint>, (Status, String)> {
        let mut builder = match self.address_lookup {
            LOOKUP_NONE => Endpoint::builder(presets::Minimal),
            LOOKUP_N0 => Endpoint::builder(presets::N0),
            other => {
                return Err((
                    Status::InvalidArgument,
                    format!("{other} is not an address lookup mode"),
                ));
            }
        };

        builder = builder
            .secret_key(self.secret_key)
            .alpns(self.alpns)
            .relay_mode(self.relay_mode);

        // The builder comes with an IPv4 socket on the unspecified address. Naming any address
        // means the caller is choosing, so the default has to go first or they would get both.
        if !self.bind_addrs.is_empty() {
            builder = builder.clear_ip_transports();
            for addr in &self.bind_addrs {
                builder = builder
                    .bind_addr(addr.as_str())
                    .map_err(|err| (Status::MalformedInput, format!("bind address: {err:#}")))?;
            }
        }

        let endpoint = builder
            .bind()
            .await
            .map_err(|err| (Status::BindFailed, format!("{err:#}")))?;

        let (sender, receiver) = mpsc::channel(ACCEPT_QUEUE_DEPTH);
        spawn_accept_loop(endpoint.clone(), sender);

        Ok(Arc::new(IrohEndpoint {
            endpoint,
            incoming: Mutex::new(receiver),
        }))
    }
}

/// Drives `Endpoint::accept`, completing handshakes off the loop so a slow one cannot stall it.
fn spawn_accept_loop(endpoint: Endpoint, sender: mpsc::Sender<Connection>) {
    runtime().spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let sender = sender.clone();
            tokio::spawn(async move {
                // A handshake that fails is the remote's problem, not ours: the endpoint carries
                // on accepting. There is nobody to report it to at this point, because no
                // connection was ever handed to the application.
                let Ok(accepting) = incoming.accept() else {
                    return;
                };

                if let Ok(connection) = accepting.await {
                    let _ = sender.send(connection).await;
                }
            });
        }
    });
}

/// Waits for the next inbound connection. The callback receives an [`IrohConnection`] handle.
///
/// # Safety
///
/// `endpoint` must be a handle from [`iroh_endpoint_bind`] that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_endpoint_accept(
    endpoint: *const IrohEndpoint,
    callback: IrohCallback,
    user_data: *mut c_void,
) {
    let completion = Completion::new(callback, user_data);

    let Some(endpoint) = (unsafe { ffi::clone_handle(endpoint) }) else {
        return completion.fail(Status::InvalidArgument, "endpoint must not be null");
    };

    runtime().spawn(async move {
        let connection = endpoint.incoming.lock().await.recv().await;

        match connection {
            Some(connection) => completion.ok(ffi::into_handle(IrohConnection::new(connection))),
            // The channel only closes when the accept loop ends, which is when the endpoint closes.
            None => completion.fail(Status::EndpointClosed, "the endpoint is closed"),
        }
    });
}

/// Dials a peer. The callback receives an [`IrohConnection`] handle.
///
/// `addr` is a postcard-encoded `EndpointAddr`, which is the same encoding tickets carry, so the
/// managed side does not need a second way to describe where a peer is.
///
/// # Safety
///
/// `endpoint` must be a live handle, and the buffers must be valid for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_endpoint_connect(
    endpoint: *const IrohEndpoint,
    addr: *const u8,
    addr_len: usize,
    alpn: *const u8,
    alpn_len: usize,
    callback: IrohCallback,
    user_data: *mut c_void,
) {
    let completion = Completion::new(callback, user_data);

    let Some(endpoint) = (unsafe { ffi::clone_handle(endpoint) }) else {
        return completion.fail(Status::InvalidArgument, "endpoint must not be null");
    };

    let Some(addr) = (unsafe { ffi::read_slice(addr, addr_len) }) else {
        return completion.fail(Status::InvalidArgument, "addr must not be null");
    };

    let Some(alpn) = (unsafe { ffi::read_slice(alpn, alpn_len) }) else {
        return completion.fail(Status::InvalidArgument, "alpn must not be null");
    };

    let addr: EndpointAddr = match postcard::from_bytes(addr) {
        Ok(addr) => addr,
        Err(err) => {
            return completion.fail(Status::MalformedInput, format!("addr: {err}"));
        }
    };

    let alpn = alpn.to_vec();

    runtime().spawn(async move {
        match endpoint.endpoint().connect(addr, &alpn).await {
            Ok(connection) => completion.ok(ffi::into_handle(IrohConnection::new(connection))),
            Err(err) => completion.fail(Status::ConnectFailed, format!("{err:#}")),
        }
    });
}

/// Waits until the endpoint is reachable through a relay, so peers can find it behind a NAT.
///
/// # Safety
///
/// `endpoint` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_endpoint_online(
    endpoint: *const IrohEndpoint,
    callback: IrohCallback,
    user_data: *mut c_void,
) {
    let completion = Completion::new(callback, user_data);

    let Some(endpoint) = (unsafe { ffi::clone_handle(endpoint) }) else {
        return completion.fail(Status::InvalidArgument, "endpoint must not be null");
    };

    runtime().spawn(async move {
        endpoint.endpoint().online().await;
        completion.ok(0);
    });
}

/// Closes the endpoint and everything on it.
///
/// # Safety
///
/// `endpoint` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_endpoint_close(
    endpoint: *const IrohEndpoint,
    callback: IrohCallback,
    user_data: *mut c_void,
) {
    let completion = Completion::new(callback, user_data);

    let Some(endpoint) = (unsafe { ffi::clone_handle(endpoint) }) else {
        return completion.fail(Status::InvalidArgument, "endpoint must not be null");
    };

    runtime().spawn(async move {
        endpoint.endpoint().close().await;
        completion.ok(0);
    });
}

/// Writes the endpoint's 32-byte identity into `out`.
///
/// # Safety
///
/// `endpoint` must be a live handle and `out` must have room for 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_endpoint_id(endpoint: *const IrohEndpoint, out: *mut u8) -> i32 {
    let Some(endpoint) = (unsafe { endpoint.as_ref() }) else {
        return Status::InvalidArgument as i32;
    };

    unsafe { ffi::write_slice(endpoint.endpoint.id().as_bytes(), out, 32, &mut 0) }
}

/// Writes the endpoint's address as postcard bytes.
///
/// Returns [`Status::BufferTooSmall`] and sets `needed` when `capacity` is not enough, so the
/// caller can size a buffer without this having to allocate on their behalf.
///
/// # Safety
///
/// `endpoint` must be a live handle and `out` must have room for `capacity` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_endpoint_addr(
    endpoint: *const IrohEndpoint,
    out: *mut u8,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    let Some(endpoint) = (unsafe { endpoint.as_ref() }) else {
        return Status::InvalidArgument as i32;
    };

    let Some(needed) = (unsafe { needed.as_mut() }) else {
        return Status::InvalidArgument as i32;
    };

    let addr = endpoint.endpoint.addr();
    let encoded = match postcard::to_stdvec(&addr) {
        Ok(encoded) => encoded,
        Err(_) => return Status::Other as i32,
    };

    unsafe { ffi::write_slice(&encoded, out, capacity, needed) }
}

/// Releases a handle from [`iroh_endpoint_bind`].
///
/// # Safety
///
/// The handle must not be used again, and must not be freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_endpoint_free(endpoint: *const IrohEndpoint) {
    unsafe { ffi::free_handle(endpoint) };
}

/// Parses a nul-terminated relay url, for callers that want to validate one before binding.
///
/// # Safety
///
/// `url` must be a nul-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn iroh_relay_url_is_valid(url: *const c_char) -> i32 {
    let Some(url) = (unsafe { url.as_ref() }) else {
        return Status::InvalidArgument as i32;
    };

    match unsafe { CStr::from_ptr(url) }.to_str().map(str::parse::<iroh::RelayUrl>) {
        Ok(Ok(_)) => Status::Ok as i32,
        _ => Status::MalformedInput as i32,
    }
}
