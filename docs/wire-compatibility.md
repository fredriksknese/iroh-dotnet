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
| Relay server | **Compatible** |
| Blobs protocol | **Compatible** |
| Gossip wire format | **Compatible** |
| Gossip networking | **Compatible** |

Every layer is now iroh's on the wire. What is *not* proven is end-to-end interop against a running
Rust peer: everything below is checked against the Rust source and, wherever upstream publishes one,
against its own byte vectors — but no Rust iroh process has been pointed at this one. Treat the wire
formats as verified and the interop as untested until someone does that.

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

## The protocols

### Relay server

`Virsimo.Iroh.Relay` speaks iroh's relay protocol, so a Rust endpoint can use it. The pieces:

- the websocket sub-protocol is negotiated by `Sec-WebSocket-Protocol`, with `iroh-relay-v2`
  preferred and `iroh-relay-v1` accepted; an unknown one is refused with the list of supported
  versions rather than a bare rejection;
- the path is `/relay`, and the latency probe is `/ping`;
- a frame starts with a frame type encoded as a **QUIC** varint — the top two bits of the first byte
  give its length. That is a different encoding from the LEB128 varint postcard uses everywhere else
  in this repo, and confusing the two is the easiest way to get this wrong;
- handshake frames carry postcard bodies, and the distinction that matters is that
  `ServerChallenge.challenge` is a plain `[u8; 16]` written as sixteen bare bytes while
  `ClientAuth.signature` is a `serde_bytes` field written as a length then sixty-four;
- the client signs `blake3::derive_key("iroh-relay handshake v1 challenge signature", challenge)`
  rather than the challenge itself, so a relay that chose its challenge maliciously cannot collect
  a signature over bytes of its own choosing;
- datagram frames carry a 32-byte key, an ECN byte, an optional `u16` segment size for batches, and
  the contents.

Checked against iroh's own `test_relay_client_frames_snapshot` and `test_client_relay_frames_snapshot`
byte vectors — all twelve frames — plus RFC 9000's worked varint examples. The snapshot key is
asserted to derive the identity those vectors embed, so a disagreement about Ed25519 would show up
as itself rather than as twelve unrelated framing failures.

Two things are deliberately not done. The `x-iroh-relay-client-auth-v1` header, which saves a round
trip by signing exported TLS keying material, is not implemented; iroh's client treats a relay that
cannot verify it as normal and falls back to the challenge, so it costs one round trip and nothing
else. And rate limiting no longer tells the client: iroh's `Status` enum has only `Healthy` and
`SameEndpointIdConnected`, and inventing a discriminant would be inventing wire format, so
throttling slows reads and increments a metric instead.

### Blobs

The ALPN is `/iroh-bytes/4`. A request is a type byte, the hash, and a `ChunkRangesSeq`; a response
is, per blob, the size as a little-endian `u64` followed by the bao encoding of the requested
ranges.

The range encoding is delta-encoded twice over and is where the format is least obvious. A
`ChunkRangesSeq` is a list of points at which the selection *changes*, not one entry per blob: an
entry at offset *n* applies from blob *n* until the next entry, and the last one applies forever.
Within an entry, a `ChunkRanges` is the boundaries between selected and unselected runs, and an odd
number of them means the last run continues to the end of the blob. That is what makes the common
requests tiny — everything in a sequence is `01 00 01 00` however many blobs it has.

The response is bao at iroh's chunk group size, `BlockSize::from_chunk_log(4)`: tree leaves are
16 KiB rather than BLAKE3's 1 KiB chunks, and parents exist only down to that granularity, so
verifying a leaf means hashing 16 KiB as a BLAKE3 subtree against the chaining value its parent
supplied. `VerifiedStream` implements that tree; the old one, which used a different shape, is gone.

Checked against `bao-tree 0.16.0` — the crate iroh-blobs depends on — by running its encoder over
the same data and pinning the root hash, encoded length and digest for every combination of eight
blob sizes and eight range selections. A sample of those rows was independently reproduced against
the real crate rather than taken on trust.

### Gossip

The ALPN is `/iroh-gossip/1`. A frame is a big-endian `u32` length, then postcard of
`Message { topic, message }` — the topic's 32 raw bytes followed by the message. The message is a
two-level enum, `Swarm` (0) for membership or `Gossip` (1) for broadcast, then the variant within
that layer.

The model is iroh's field for field rather than an equivalent of it: `Join` carries optional peer
data rather than a ttl and the forwarder chooses the walk length, `Neighbor` carries a priority,
`Disconnect` carries `alive` and an obsolete `_respond` that is on the wire and so is kept, and a
broadcast carries its own id, its content, and a scope of either `Swarm(round)` or `Neighbors`. A
broadcast's id is verified against what its content hashes to, so a peer cannot poison the caches
downstream of it.

**One gap.** `ForwardJoin` and `Neighbor` carry a `PeerData` field that this port always sends
empty; iroh puts the peer's addresses there. A peer learned through a forwarded join is therefore
only an identity, and unreachable without address lookup or a relay — the overlay still forms, but
it heals more slowly than it should on a network where peers cannot be found by identity alone.

## Testing against a real Rust peer

Nothing here has met a running Rust implementation, which is the gap between "the format is right"
and "it interoperates". Three of n0's own tools are built on iroh 1.0 and can be pointed straight at
this one. Install with `cargo install <name>`.

| Tool | Version | Built on | What it exercises |
| --- | --- | --- | --- |
| [`sendme`](https://crates.io/crates/sendme) | 0.36.0 | iroh 1.0, iroh-blobs 0.103 | blob tickets, `/iroh-bytes/4`, bao |
| [`dumbpipe`](https://crates.io/crates/dumbpipe) | 0.39.0 | iroh 1.0, iroh-tickets 1.0 | transport, endpoint tickets |
| [`iroh-doctor`](https://crates.io/crates/iroh-doctor) | 0.101.0 | iroh 1.0, iroh-relay 1.0 | connections, relays |

`sendme` is the most valuable of the three, because it pins the exact `iroh-blobs` version this was
written against. `sendme send <file>` prints a blob ticket; parsing it here and fetching the blob
tests the ticket encoding, the request encoding and the bao response in one go, and the reverse
direction tests the provider.

`dumbpipe` is the cheapest first check: it uses its own ALPN, `DUMBPIPEV0`, so it says nothing about
the protocols on top, but `dumbpipe listen` prints an endpoint ticket and connecting to it proves
the transport, the handshake and the ticket format against a real peer. Point this side at the same
ALPN.

For the relay server, run it and point a Rust endpoint at it with a custom relay map — that is the
only way to test the parts of the handshake no unit test reaches, notably the sub-protocol
negotiation and whether real clients accept the challenge flow.

## Order of work

1. **Test against a running Rust iroh peer**, using the tools above.
2. **Put addresses in gossip's `PeerData`**, so forward-joined peers are reachable.
3. **The relay's keying-material handshake**, which would save a round trip.
