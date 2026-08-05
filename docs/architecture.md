# Architecture

How Virsimo.Iroh is put together.

## The split

```
  your application
        │
  Virsimo.Iroh.{Blobs, Gossip}      protocols, in C#
        │
  Virsimo.Iroh.Net                  Endpoint, Connection, IrohStream, Router — in C#
        │  C ABI (P/Invoke)
  iroh_quic_ffi                     a thin Rust crate
        │
  iroh                              QUIC, TLS, paths, relay client
```

The line is drawn at the connection. Below it is the transport, and it is iroh's own; above it is
everything an application actually touches, and that is managed code.

## Why the transport is native

iroh does not run on stock QUIC. It runs on [`noq`](https://crates.io/crates/noq), n0's QUIC
implementation, and negotiates two extensions: **multipath**, which lets a connection move between
paths without migrating, and **QUIC address discovery**, which is how an endpoint learns the address
a peer sees it at. It authenticates with TLS **raw public keys** (RFC 7250) carrying an Ed25519 key,
where the peer's identity *is* the key it presents.

`System.Net.Quic` offers no way to express any of that, and on Windows it runs on Schannel, which
rejects Ed25519 certificates outright. Matching iroh in managed code would mean writing QUIC, TLS
1.3, path selection and a relay client from scratch — that is, reimplementing iroh in C# in order to
avoid depending on iroh.

So the transport is the real thing, and the value of this project sits above it: idiomatic .NET
APIs, the protocols, the tickets, and a relay server that runs on Kestrel.

## The ABI

`native/iroh-quic-ffi` exposes about twenty functions. Three rules hold across all of them.

**Anything that can block takes a callback.** The caller passes a function pointer and an opaque
pointer, and exactly one completion fires exactly once. On the managed side that opaque pointer is a
`GCHandle` to a `NativeOperation`, which owns the `TaskCompletionSource` the caller is awaiting —
which is how an `async` C# method ends up driven by a tokio task. A completion must fire even for
arguments the native side rejects immediately, or the handle leaks and the task never finishes.

**Handles are reference counted.** The managed side holds one reference per handle and returns it by
calling the matching free function; operations in flight hold their own. Freeing a handle while a
read is outstanding is therefore safe. On the managed side each is a `SafeHandle`, so a finalizer
cannot race a call already inside the boundary.

**Addresses cross as postcard bytes.** `iroh_endpoint_addr` hands back a serialized `EndpointAddr`
and `iroh_endpoint_connect` takes one. Since that is the same encoding tickets use, and the managed
side already has to read it, there is exactly one description of where a peer is rather than two
that can disagree.

Buffers for reads and writes are pinned by the caller for the lifetime of the operation, not the
lifetime of the call. There is no way to cancel one operation, so a cancelled read tears down the
stream it belongs to — which is what `CancellationToken` support amounts to here.

## Identity

An endpoint's identity is an Ed25519 public key, and it is what the TLS handshake proves. There is
no certificate chain, no name and no CA: the "certificate" a peer presents is its public key in
SubjectPublicKeyInfo form.

What binds a key to the identity a client asked for is the **server name**. A client puts the
identity it means to reach into the SNI, as `<dnssec-base32>.iroh.invalid`, and the verifier checks
that the key the server proved possession of is that identity. `EndpointName` is the managed side of
that encoding, and it is checked against iroh's own snapshot. Both sides present a key, so every
connection is mutually authenticated.

## Layout

| Project | Responsibility |
| --- | --- |
| `Virsimo.Iroh.Base` | Identities, addresses, tickets, postcard and base32 coding, exceptions |
| `Virsimo.Iroh.Net` | Endpoint, connection, streams, ALPN routing, the native bindings |
| `Virsimo.Iroh.Relay` | Relay protocol, client, and an ASP.NET Core server |
| `Virsimo.Iroh.Blobs` | BLAKE3, verified streaming, stores, the blobs protocol |
| `Virsimo.Iroh.Gossip` | HyParView + Plumtree state machine, and the networking around it |
| `Virsimo.Iroh` | The package: no code, just the five libraries and the native library |

## Rules the code follows

These come from the [upstream issue ledger](upstream-issues.md), where each one is traceable to a
bug a mature implementation had to fix later:

- every queue is bounded, with an explicit choice about what gets dropped;
- every network call takes a `CancellationToken` and a timeout, so nothing can hang;
- binding never waits on a relay or on address lookup;
- a dial with nowhere to look up the peer fails immediately instead of hanging;
- time comes from an injected `TimeProvider`;
- errors are typed, and native failures are translated rather than leaked.
