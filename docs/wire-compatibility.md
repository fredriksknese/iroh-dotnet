# Wire compatibility with Rust iroh

The goal is that an iroh-dotnet endpoint and a Rust iroh endpoint can talk to each other. This
tracks how far that is true, layer by layer, against **iroh 1.0.3** (`iroh-base` 1.0.3,
`iroh-relay` 1.0.3, `iroh-tickets` 1.0.0, `iroh-blobs` 0.103.0, `iroh-gossip` 0.101.0).

Every "compatible" row below is checked against the Rust source, and where upstream publishes a
byte-level vector, against that vector in a test here.

## Status

| Layer | Status | Checked against |
| --- | --- | --- |
| Endpoint id text form | **Compatible** | `iroh-base` `PublicKey::{Display, FromStr}` |
| postcard encoding | **Compatible** | `postcard` wire spec, exercised by the ticket vector |
| `TransportAddr` / `EndpointAddr` | **Compatible** | `iroh-base::endpoint_addr` |
| `EndpointTicket` | **Compatible** | `iroh-tickets` `test_ticket_base32` vector |
| `BlobTicket` | **Compatible** | `iroh-blobs::ticket` `Variant0BlobTicket` |
| Blob hash text form | **Compatible** | `iroh-blobs::hash` |
| TLS server name | **Compatible** | `iroh::tls::name` `test_snapshot` vector |
| TLS handshake (raw public keys) | **Native side done, not wired up** | `iroh::tls` resolver and verifier |
| QUIC transport | **Incompatible** | needs `noq`, see below |
| Relay protocol | **Incompatible** | `iroh-relay::protos` |
| Hole punching | **Incompatible by design change** | iroh 1.0 has no disco protocol |
| Blobs protocol | **Incompatible** | `iroh-blobs::protocol` |
| Gossip protocol | **Incompatible** | `iroh-gossip::proto` |

Two endpoints of this implementation still talk to each other. Nothing below the ticket layer
talks to Rust iroh yet.

## What is compatible, and why it is worth having on its own

Identities and tickets are exchanged out of band — pasted into a chat, printed by a CLI, put in a
config file. They are useful across implementations before any packet is exchanged, so they are
worth getting right first, and they are the foundation everything else is addressed with.

Three things were wrong before and are now fixed:

- **An endpoint id renders as 64 characters of lowercase hex.** This build previously used
  z-base-32, which iroh reserves for pkarr domain names. Parsing accepts hex or the 52-character
  base32 form, the same split iroh's `FromStr` makes.
- **An address is a sorted set of transport addresses**, not a relay plus a list. The sort order is
  part of the format: iroh holds them in a `BTreeSet`, so an implementation that sorts differently
  writes different bytes for the same endpoint. Relay sorts before IP sorts before custom.
- **A ticket is a prefix plus base32 of postcard bytes.** Previously it was a hand-rolled binary
  body in z-base-32 behind a version byte.

Addresses for transports this build does not implement survive a parse-and-re-encode, so passing a
ticket on does not quietly narrow it.

## What is not compatible

### QUIC transport

This is the load-bearing gap, and it is why nothing above it interoperates yet.

iroh does not run on stock QUIC. It runs on [`noq`](https://crates.io/crates/noq), n0's QUIC
implementation, and negotiates two extensions: **multipath**, which is how a connection moves
between paths without migrating, and **QUIC address discovery**, which is how an endpoint learns
the address a peer sees it at. `System.Net.Quic` offers neither, and it cannot express RFC 7250
raw public keys either — on Windows it runs on Schannel, which rejects Ed25519 outright.

So the transport has to be native. `native/iroh-quic-ffi` is the beginning of that: it builds on
`noq` and its TLS matches `iroh::tls` — the same raw-public-key resolver, the same Ed25519-only
verifier, the same rule that the identity a client expects is read out of the TLS server name.
What does not exist yet is the C ABI around it and the managed side that drives it.

Wiring that up replaces `MagicSocket` and the loopback shim entirely. The shim exists because
`System.Net.Quic` owns its socket; a native transport does not have that problem, and iroh's own
multipath handling covers what the shim was working around.

### Hole punching

iroh 1.0 has no disco protocol. The signed `Ping`/`Pong`/`CallMeMaybe` messages in
`src/Iroh.Net/Disco` have no counterpart upstream any more: path discovery and validation moved
into QUIC itself, via the multipath and address-discovery extensions. This layer does not need
translating, it needs deleting once the native transport lands.

### Relay protocol

Fully specified and implementable in C#; it is websockets plus a small binary framing, and none of
it needs anything .NET cannot do. The differences from what is here now:

- The websocket sub-protocol is negotiated by `Sec-Websocket-Protocol`, currently `iroh-relay-v2`.
- The path is `/relay`, and the latency-probe path is `/ping`, not `/probe`.
- A frame starts with a **QUIC** varint frame type, not a byte and not an LEB128 varint.
- Handshake frames carry postcard bodies: `ServerChallenge` (0), `ClientAuth` (1),
  `ServerConfirmsAuth` (2), `ServerDeniesAuth` (3).
- The challenge is 16 bytes, and what gets signed is not the challenge but
  `blake3::derive_key("iroh-relay handshake v1 challenge signature", challenge)` — deriving a key
  to sign stops a malicious relay choosing a challenge that makes the signature mean something
  else. This needs BLAKE3's key-derivation mode, which `Iroh.Blobs.Blake3` does not implement yet.
- A client may skip the challenge round trip entirely by sending an
  `x-iroh-relay-client-auth-v1` header holding a signature over exported TLS keying material.
  Skipping this is allowed; the relay falls back to the challenge.
- Datagram frames (4–7) are a 32-byte key, an ECN byte, an optional `u16` segment size for
  batches, then the datagram contents.
- Ping and pong payloads are exactly 8 bytes.

### Blobs and gossip

Both are postcard-encoded requests over a negotiated ALPN, and both sit on top of the transport,
so neither can interoperate before it does. Blobs additionally needs the bao verified-streaming
format rather than the one in `VerifiedStream`.

## Order of work

1. **Transport.** Nothing below the ticket layer interoperates until this lands, so everything else
   is speculative before it: C ABI over `noq`, managed bindings, then delete `MagicSocket` and
   `Disco`.
2. **Relay**, which the transport needs to reach endpoints behind NAT.
3. **Blobs** and **gossip**, in either order.
