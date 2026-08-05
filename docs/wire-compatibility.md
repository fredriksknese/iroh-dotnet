# Wire compatibility with Rust iroh

The goal is that a Virsimo.Iroh endpoint and a Rust iroh endpoint can talk to each other. This
tracks how far that is true, layer by layer, against **iroh 1.0.3** (`iroh-base` 1.0.3,
`iroh-relay` 1.0.3, `iroh-tickets` 1.0.0, `iroh-blobs` 0.103.0, `iroh-gossip` 0.101.0).

## Status

| Layer | Status |
| --- | --- |
| Endpoint id text form | **Compatible** |
| postcard encoding | **Compatible** |
| `TransportAddr` / `EndpointAddr` | **Compatible** |
| `EndpointTicket` | **Compatible** |
| `BlobTicket` | **Compatible** |
| Blob hash text form | **Compatible** |
| TLS server name | **Compatible** |
| TLS handshake (raw public keys) | **Compatible** — iroh's own |
| QUIC transport, paths, hole punching | **Compatible** — iroh's own |
| Relay client | **Compatible** — iroh's own |
| Relay **server** | **Incompatible** |
| Blobs protocol | **Incompatible** |
| Gossip protocol | **Incompatible** |

Everything up to and including a connection interoperates. What runs *on* a connection — the blobs
and gossip protocols — does not yet, and neither does the relay server in this repo.

## How the transport works

The transport is iroh's, not a reimplementation of it. `native/iroh-quic-ffi` is a small Rust crate
that depends on the `iroh` crate and exposes a C ABI; `Virsimo.Iroh.Net` drives it through
P/Invoke. Everything above a connection — ALPN routing, blobs, gossip, tickets, the relay server —
is C#.

That split is deliberate rather than a shortcut. iroh does not run on stock QUIC: it uses
[`noq`](https://crates.io/crates/noq), n0's QUIC implementation, and negotiates the multipath and
address-discovery extensions, which is how a connection moves between paths without migrating and
how an endpoint learns the address a peer sees it at. It authenticates with TLS raw public keys
(RFC 7250) carrying an Ed25519 key. `System.Net.Quic` can express none of that, and on Windows it
runs on Schannel, which rejects Ed25519 outright. Writing a compatible QUIC and TLS 1.3 in managed
code, and then a compatible path-selection and relay-client layer on top, would be reimplementing
iroh in C# in order not to depend on iroh.

The ABI is deliberately narrow — bind, connect, accept, streams — so what is behind it could be
replaced without the managed side noticing.

### What that removed

- **`MagicSocket`**, the loopback shim that existed because `System.Net.Quic` owns its UDP socket.
  A native transport does not have that problem.
- **The disco protocol.** iroh 1.0 has none: signed `Ping`/`Pong`/`CallMeMaybe` messages were
  replaced by QUIC's own path validation, so this had no upstream counterpart left to match.
- **The managed TLS binding**, an ECDSA P-256 certificate carrying an Ed25519-signed endpoint
  identity. It was sound, and it was not what iroh speaks.
- **The address filter, the managed discovery services and the QUIC tuning knobs.** Path selection,
  hole punching and relay upkeep are the transport's decisions, and a knob set differently from the
  peer's is a way to break a connection rather than to tune one.

## What is compatible, byte for byte

Checked against the Rust source, and where upstream publishes a byte-level vector, against that
vector in a test here:

- **An endpoint id renders as 64 characters of lowercase hex.** Parsing also accepts the
  52-character base32 form, the same split iroh's `FromStr` makes. z-base-32 is reserved for pkarr,
  which is what it means upstream too.
- **An address is a sorted set of transport addresses**, not a relay plus a list. The sort order is
  part of the format: iroh holds them in a `BTreeSet`, so an implementation that sorts differently
  writes different bytes for the same endpoint. Relay sorts before IP sorts before custom.
- **A ticket is a prefix plus base32 of a postcard body.** `EndpointTicket` reproduces
  `iroh-tickets`' own `test_ticket_base32` vector exactly; `BlobTicket` uses iroh's legacy
  variant-0 layout.
- **An endpoint's TLS server name is its identity in DNSSEC base32 under `.iroh.invalid`**, matching
  `iroh::tls::name`'s snapshot test. This is load-bearing, not cosmetic: a client puts the identity
  it means to reach into the SNI and the server's key is checked against it.

Addresses for transports this build does not implement survive a parse and re-encode, so passing a
ticket on cannot quietly narrow it.

## What is not compatible

### The relay server

`Virsimo.Iroh.Relay`'s server speaks this repo's own relay protocol, and the transport's relay
client speaks iroh's — so an endpoint cannot use it. The client and server here still talk to each
other, which is what the remaining tests cover.

Bringing the server onto iroh's protocol is well-specified work with no unknowns:

- The websocket sub-protocol is negotiated by `Sec-Websocket-Protocol`, currently `iroh-relay-v2`.
- The path is `/relay`, and the latency-probe path is `/ping`.
- A frame starts with a **QUIC** varint frame type, not a byte and not an LEB128 varint.
- Handshake frames carry postcard bodies: `ServerChallenge` (0), `ClientAuth` (1),
  `ServerConfirmsAuth` (2), `ServerDeniesAuth` (3).
- The challenge is 16 bytes, and what gets signed is not the challenge but
  `blake3::derive_key("iroh-relay handshake v1 challenge signature", challenge)` — deriving a key
  to sign stops a malicious relay choosing a challenge that makes the signature mean something
  else. This needs BLAKE3's key-derivation mode, which `Virsimo.Iroh.Blobs.Blake3` does not
  implement yet.
- A client may skip the challenge round trip by sending an `x-iroh-relay-client-auth-v1` header
  holding a signature over exported TLS keying material. Skipping it is allowed; the relay falls
  back to the challenge.
- Datagram frames (4–7) are a 32-byte key, an ECN byte, an optional `u16` segment size for batches,
  then the datagram contents.
- Ping and pong payloads are exactly 8 bytes.

Until then, point an endpoint at n0's relays or at a Rust `iroh-relay` instance.

### Blobs and gossip

Both are postcard-encoded protocols over a negotiated ALPN, and both now sit on a transport that
already interoperates — so unlike before, they are the only thing standing between them and talking
to Rust peers. Blobs additionally needs the bao verified-streaming format rather than the one in
`VerifiedStream`.

## Order of work

1. **Blobs**, which is the protocol most people want across implementations.
2. **Gossip.**
3. **The relay server**, which is only needed to run your own relay rather than n0's.
