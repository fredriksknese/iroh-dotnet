# Architecture

How iroh-dotnet is put together, and where it currently differs from Rust iroh.

Which of these differences are deliberate and which are simply not done yet is tracked in
[the wire compatibility ledger](wire-compatibility.md). Everything in this document below the
identity layer describes the managed transport, which is on its way out: iroh runs on a QUIC
`System.Net.Quic` cannot imitate, so the transport is moving to `native/iroh-quic-ffi`.

## The two constraints that shaped everything

**1. .NET QUIC cannot do raw public keys.** iroh authenticates connections with TLS raw public keys
(RFC 7250) carrying an Ed25519 endpoint key. `System.Net.Quic` exposes no RFC 7250 path, and on
Windows it runs on Schannel, which rejects Ed25519 certificates outright.

**2. MsQuic owns its UDP socket.** iroh's socket layer sits underneath QUIC and decides, per packet,
which path it goes out on. .NET offers no way to give QUIC a transport.

Both are constraints on *managed* QUIC, which is why they stop applying once the native transport
lands rather than being permanent facts about the port.

## Identity binding

An endpoint presents a self-signed **ECDSA P-256** certificate — a key type every platform TLS
stack supports — carrying a certificate extension (`EndpointCertificate.BindingOid`) with:

- the endpoint's public key, and
- an Ed25519 signature over the certificate's own SubjectPublicKeyInfo.

That signature is the load-bearing part. It proves the holder of the endpoint identity chose this
exact TLS key, so an attacker cannot present someone else's identity alongside a key they control.
Lifting the extension out of another endpoint's certificate and pasting it onto your own fails,
which is what `RejectsAStolenIdentityBinding` tests.

Both sides present one, so every connection is mutually authenticated by public key. The client
additionally checks that the identity it got is the identity it dialled.

Three practical notes. The certificate carries both `serverAuth` and `clientAuth` EKUs, because
Schannel refuses a certificate for client authentication without the latter. On Windows the
private key has to round-trip through a PKCS#12 blob into a key container, because Schannel cannot
use a key that exists only in memory; elsewhere an ephemeral key is used. And the subject
alternative name is the endpoint's iroh server name — its identity in DNSSEC base32 under
`.iroh.invalid`, as `EndpointName` builds it — which is the one part of this certificate that is
already what iroh expects.

## MagicSocket: a loopback shim

Since QUIC cannot be handed a transport, the shim sits *beside* it:

```
  application
      │
   QUIC (MsQuic)                    ┌── relay websocket ──▶ relay server ──▶ peer
      │  127.0.0.1:PIPE             │
  PeerPipe (one UDP socket per peer)┤
      │                             └── outer UDP socket ──▶ peer (direct)
  MagicSocket
```

Dialling a peer through the shim means pointing QUIC at `127.0.0.1:<pipe port>`. Datagrams QUIC
sends there are forwarded over whichever path is currently best; packets arriving from the peer are
injected back from the same port. Because QUIC only ever talks to one stable loopback address,
**upgrading a live connection from relay to direct needs no connection migration** — the switch is
invisible above the shim. This is the one place the design is simpler than iroh's.

The costs, all real:

- one extra loopback hop (~0.1 ms) and one socket plus one receive loop per peer;
- no GSO or GRO;
- large-MTU discovery over loopback is possible in principle and is not currently constrained.

Direct dials to a known address bypass the shim entirely and talk to the peer's QUIC listener, which
is both simpler and faster; the shim is used for relayed peers and for paths that get upgraded.

## Hole-punching

> This is the one layer with no upstream counterpart left. iroh 1.0 removed its disco protocol and
> moved path discovery and validation into QUIC itself, so this does not need translating to
> interoperate — it needs deleting, once the native transport can take over.

Disco messages share the outer UDP socket with QUIC traffic and are distinguished by a magic
prefix. Every message is signed by its sender: the contents are transport addresses an on-path
observer can see anyway, but nobody gets to forge a peer into believing an address works.

1. Two endpoints meet over a relay.
2. Each sends `CallMeMaybe` over the relay, listing its candidate addresses (local interfaces plus
   the address the relay observed, which is the one that survives NAT).
3. Each probes the other's candidates with signed `Ping`s, staggered rather than fired in a burst.
4. The first candidate that answers with a matching `Pong` becomes the direct path, and the peer's
   pipe switches to it.
5. The path is pinged periodically. Silence for `DeadPathTimeout` demotes it back to the relay and
   restarts hole-punching — which is what makes a CGNAT rebind cost seconds rather than a minute.

## Layout

| Project | Responsibility |
| --- | --- |
| `Iroh.Base` | Identities, addresses, tickets, signature scheme, binary coding, exceptions, `TimeoutScope` |
| `Iroh.Relay` | Relay protocol, client, and an ASP.NET Core server |
| `Iroh.Net` | Endpoint, connection, ALPN routing, TLS binding, MagicSocket, disco, discovery |
| `Iroh.Blobs` | BLAKE3, verified streaming, stores, the blobs protocol |
| `Iroh.Gossip` | HyParView + Plumtree state machine, and the networking around it |

`Iroh.Net` depends on `Iroh.Relay`, mirroring how `iroh` depends on `iroh-relay`.

## Rules the code follows

These come from the [upstream issue ledger](upstream-issues.md), where each one is traceable to a
bug that a mature implementation had to fix later:

- every queue is bounded, with an explicit choice about what gets dropped;
- every cache has a TTL;
- every network call takes a `CancellationToken` and a timeout, so nothing can hang;
- binding never waits on discovery, DNS or probing;
- one address filter applies to every candidate source, and explicitly configured addresses bypass
  it rather than being silently dropped;
- local, link-local and loopback addresses are connection candidates, not noise;
- time comes from an injected `TimeProvider`;
- errors are typed, and platform exceptions are wrapped rather than leaked.
