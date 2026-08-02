# iroh-dotnet

Networking by public key, in C#. A .NET implementation of [iroh](https://github.com/n0-computer/iroh):
dial a peer by its public key, get a direct QUIC connection when the network allows it, and fall
back to a relay when it does not.

> **Independent port.** This project is not affiliated with [n0](https://n0.computer) and is **not
> wire-compatible with Rust iroh** — see [Why not wire-compatible](#why-not-wire-compatible).
> iroh-dotnet endpoints talk to other iroh-dotnet endpoints.

## Quickstart

Accepting side:

```csharp
const string Alpn = "my-app/echo/0";

var options = new EndpointOptions();
options.Alpns.Add(Alpn);

await using var endpoint = await Endpoint.BindAsync(options);
await using var router = Router.Create(endpoint)
    .Accept(Alpn, async (connection, ct) =>
    {
        await using var stream = await connection.AcceptStreamAsync(ct);
        await stream.CopyToAsync(stream, ct);
        stream.CompleteWrites();
    })
    .Spawn();

Console.WriteLine(endpoint.Ticket);   // hand this to the other side
```

Connecting side:

```csharp
await using var endpoint = await Endpoint.BindAsync();
await using var connection = await endpoint.ConnectAsync(ticket.Address, Alpn);

await using var stream = await connection.OpenBidirectionalStreamAsync();
await stream.WriteAsync("Hello, world!"u8.ToArray());
stream.CompleteWrites();
```

`connection.RemoteEndpointId` is the peer's public key, and it is trustworthy: the connection only
exists because the peer proved it holds the matching private key.

Run the two examples in separate terminals to see it end to end:

```
dotnet run --project examples/EchoServer
dotnet run --project examples/EchoClient -- <ticket>
```

## Project layout

| This repo | Upstream crate | What it does |
| --- | --- | --- |
| `src/Iroh.Base` | `iroh-base` | Endpoint identities, addresses, tickets, wire coding |
| `src/Iroh.Net` | `iroh` | Endpoints, connections, protocol routing, discovery, hole-punching |
| `src/Iroh.Relay` | `iroh-relay` | Relay client and server |
| `src/Iroh.Blobs` | `iroh-blobs` | BLAKE3 content addressing and verified streaming |
| `src/Iroh.Gossip` | `iroh-gossip` | Publish-subscribe over an epidemic broadcast tree |
| `tools/Iroh.RelayServer` | `iroh-relay` binary | A runnable relay |

## Blobs

Content-addressed transfer, where the receiver verifies every byte against the hash it asked for:

```csharp
var store = new MemoryBlobStore();
var hash = store.Add(File.ReadAllBytes("photo.jpg"));

// provider
Router.Create(endpoint).Accept(BlobsProtocol.Alpn, new BlobsProtocol(store)).Spawn();

// fetcher — throws if a single byte does not belong
var bytes = await BlobsProtocol.GetAsync(endpoint, providerAddress, hash);
```

BLAKE3 is implemented in this repo rather than taken from a package, because verified streaming
needs the chaining values of the hash tree and a library that returns only a final digest cannot
provide them. It is checked against the official test vectors.

## Gossip

```csharp
await using var gossip = new Gossip(endpoint);
Router.Create(endpoint).Accept(Gossip.Alpn, gossip).Spawn();

var topic = gossip.Subscribe(TopicId.FromName("my-app/chat"), [bootstrapPeer]);
await topic.BroadcastAsync("hello everyone"u8.ToArray());

await foreach (var e in topic.ReadAllAsync())
{
    if (e is GossipEvent.Received received) { /* ... */ }
}
```

Membership follows HyParView and broadcast follows Plumtree, both in a state machine that has no
sockets and no clock of its own — which is what makes the forty-node simulations in the tests
possible.

## Relays

When two endpoints cannot reach each other directly, they fall back to a relay. Point an endpoint
at one and it connects in the background:

```csharp
var options = new EndpointOptions { RelayUrl = new RelayUrl("https://relay.example.com") };
```

`endpoint.IsOnline` is then true once the relay connection is up, meaning peers can reach this
endpoint even from behind a NAT. The relay only ever sees ciphertext — the QUIC connection it
carries is end-to-end encrypted between the endpoints.

Run your own:

```
dotnet run --project tools/Iroh.RelayServer -- --urls http://0.0.0.0:8080
```

MsQuic owns its UDP socket and .NET offers no way to substitute a transport, so relayed traffic
goes through a per-peer loopback shim (`MagicSocket`): QUIC dials a loopback address, and the shim
forwards those datagrams over the relay. QUIC never sees the path change, which is what will let a
later phase upgrade a live connection from relay to direct without a migration.

## Requirements

.NET 10, and QUIC support: Windows 11 / Server 2022 or later, or `libmsquic` on Linux.
`Endpoint.BindAsync` says so plainly if QUIC is unavailable.

## Why not wire-compatible

Rust iroh authenticates QUIC with TLS *raw public keys* (RFC 7250) carrying an Ed25519 key.
.NET's `System.Net.Quic` has no RFC 7250 path, and on Windows it runs on Schannel, which rejects
Ed25519 certificates outright. Matching iroh on the wire would mean writing QUIC and TLS 1.3 from
scratch in managed code.

Instead, an iroh-dotnet endpoint presents a self-signed **ECDSA P-256** certificate — a key type
every platform TLS stack supports — carrying a certificate extension with its endpoint identity
and an Ed25519 signature over the certificate's own public key. That signature is what makes the
binding sound: only the holder of the endpoint identity can have chosen that TLS key, so an
attacker cannot present someone else's identity with a key they control. Both sides do this, so
every connection is mutually authenticated by public key.

Everything above that layer — identities, addresses, tickets, ALPN routing, relays, hole-punching —
follows iroh's design.

## Design notes

[`docs/architecture.md`](docs/architecture.md) explains the identity binding, the loopback shim
that lets a live connection move from relay to direct without QUIC noticing, and how
hole-punching works.

The upstream issue tracker is treated as a source of requirements: bugs that come from a decision
made years ago can be designed out instead of reimplemented and then fixed. Bounded queues
everywhere, a TTL on every peer-keyed cache, a timeout and cancellation token on every network
call, local and link-local addresses kept as connection candidates, and errors that say what to do
about them. [`docs/upstream-issues.md`](docs/upstream-issues.md) maps every open upstream issue to
how this implementation addresses it, tracks it, or why it does not apply.

## Licence

Dual-licensed under [Apache 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), matching upstream iroh.
