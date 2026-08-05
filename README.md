# iroh-dotnet

Networking by public key, in C#. A .NET implementation of [iroh](https://github.com/n0-computer/iroh):
dial a peer by its public key, get a direct QUIC connection when the network allows it, and fall
back to a relay when it does not.

> **Independent port,** not affiliated with [n0](https://n0.computer). Wire compatibility with
> Rust iroh is the goal and is **partly done**: identities, addresses and tickets are byte-compatible
> today, the transport is not, so iroh-dotnet endpoints still only talk to other iroh-dotnet
> endpoints. [`docs/wire-compatibility.md`](docs/wire-compatibility.md) tracks it layer by layer.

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

## Wire compatibility

**Compatible today.** Endpoint identities, addresses and both kinds of ticket are byte-for-byte
what Rust iroh produces, checked against iroh's own published vectors:

- an endpoint id renders as 64 characters of lowercase hex, and parses from hex or base32;
- an address is a sorted set of transport addresses — relay, IP, or a transport this build has
  never heard of, which is carried through rather than dropped;
- a ticket is its prefix followed by base32 of a postcard body;
- an endpoint's TLS server name is its identity under `.iroh.invalid`.

So a ticket produced here can be pasted into a Rust iroh tool, and the other way round.

**Not compatible yet: the transport, and everything on top of it.** iroh does not run on stock
QUIC — it uses [`noq`](https://crates.io/crates/noq), n0's implementation, and negotiates the
multipath and address-discovery extensions. It also authenticates with TLS *raw public keys*
(RFC 7250) carrying an Ed25519 key. `System.Net.Quic` can do none of that, and on Windows it runs
on Schannel, which rejects Ed25519 outright.

That is why the transport is moving to `native/iroh-quic-ffi`, a Rust crate on `noq` whose TLS
already matches iroh's. Until it is wired up, an endpoint here presents a self-signed **ECDSA
P-256** certificate carrying its endpoint identity and an Ed25519 signature over the certificate's
own public key. That signature is what makes the binding sound — only the holder of the endpoint
identity can have chosen that TLS key — and both sides present one, so every connection is mutually
authenticated by public key. It is sound, and it is not what iroh speaks.

[`docs/wire-compatibility.md`](docs/wire-compatibility.md) has the layer-by-layer ledger and what
each remaining piece needs.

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
