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
| Gossip wire format | **Compatible** |
| Gossip networking | **Has a known race** |

Everything up to and including a connection interoperates, and gossip messages are now iroh's on
the wire. Blobs does not interoperate yet, and neither does the relay server in this repo.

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

### Gossip: the wire format is done, the networking has a regression

The message encoding is iroh's, checked field by field against `iroh-gossip`:

- the ALPN is `/iroh-gossip/1`;
- a frame is a big-endian `u32` length, then postcard of `Message { topic, message }` — the topic's
  32 raw bytes followed by the message;
- the message is a two-level enum, `Swarm` (0) for membership or `Gossip` (1) for broadcast, then
  the variant within that layer;
- `Join` carries optional peer data rather than a ttl, the forwarder chooses the walk length;
  `Neighbor` carries a priority; `Disconnect` carries `alive` and an obsolete `_respond` that is on
  the wire and so is kept; a broadcast carries its own message id, its content, and a scope that is
  either `Swarm(round)` or `Neighbors`.

Five real bugs turned up while aligning the state machine, and are fixed:

- a duplicate connection closing tore down the peer's membership even though a healthy link to it
  remained;
- two endpoints dialling each other at the same time each discarded the connection the other kept,
  so both lost the peer; which one to keep is now decided by comparing identities, which both sides
  can do without an exchange;
- a peer whose link ended was dropped from the passive view as well as the active one, leaving
  nothing to re-dial it with;
- a neighbour request was never answered, so promoting a reserve peer left the two sides disagreeing
  permanently — the peer took us into its active view and we never took it into ours;
- several actions aimed at the same peer each started their own dial, producing connections that
  existed only to be discarded, at exactly the moment the peer was busiest.

**What is still not fixed.** With three nodes bootstrapping off one, the bootstrap node ends up
holding one of the two joiners rather than both, perhaps a third of the time.
`ThreeNodesShareABroadcast` fails when it happens rather than being skipped.

What is known about it, for whoever picks it up:

- the active view reaches two and then a peer is removed again — some runs fail in under a second,
  which is before the maintenance loop has run for the first time, so it is not a timer;
- the peer that gets dropped still believes it is connected, so the disagreement is one-sided;
- every removal path was traced — the `Disconnect` message, link loss, and send failure — and none
  of them fired on any run that was traced. Tracing to a file slows the process enough that the
  failure stops happening, so the trace only ever captured healthy runs. An in-memory buffer flushed
  on failure would avoid that;
- `GossipAction.Disconnect` is never produced by the state machine, so that path can be ruled out.

It is a defect in this repo's own overlay management rather than a wire-format problem: it affects
whether the overlay forms reliably, not whether the messages are compatible.

### Blobs

Not started. The format is known, and none of it is unusual:

- the ALPN is `/iroh-bytes/4`;
- a request is one byte of request type — `Get` is 0 — then a postcard `GetRequest { hash, ranges }`
  read to the end of the stream;
- `ranges` is a `ChunkRangesSeq`, encoded as a sequence of `(delta, RangeSpec)` where the deltas
  count blobs and each `RangeSpec` is a sequence of delta-encoded chunk boundaries. Requesting a
  whole single blob is `02 00 01 00 01 00`: two entries, the first selecting everything from chunk
  zero, the second selecting nothing from the next blob onwards;
- the response, per blob, is the size as a little-endian `u64` followed by the bao encoding of the
  requested ranges.

The work is the bao encoding. iroh uses a chunk group size of 16 KiB
(`BlockSize::from_chunk_log(4)`), so the tree's leaves are 16 KiB rather than BLAKE3's 1 KiB chunks,
and the outboard only holds chaining values down to that granularity. `VerifiedStream` implements a
different tree, so it has to be replaced rather than adapted, and `Blake3` needs to expose subtree
chaining values at that block size.

## Order of work

1. **Blobs**, which is the protocol most people want across implementations.
2. **The gossip bootstrap race.**
3. **The relay server**, which is only needed to run your own relay rather than n0's.
