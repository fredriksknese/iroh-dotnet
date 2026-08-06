# Virsimo.Iroh

> **Not ready for use.** This is work in progress and very much still moving. It has never been
> run against a real Rust iroh peer, the package has not been published, and APIs will change
> without notice. Read it, take ideas from it, but do not build on it yet.

Networking by public key, for .NET. Dial a peer by its public key, get a direct QUIC connection when
the network allows it, and fall back to a relay when it does not. Built on
[iroh](https://github.com/n0-computer/iroh).

Wire compatible with Rust iroh, layer by layer: the transport is iroh's own, reached through a
native library, and identities, addresses, tickets, blobs, gossip and the relay protocol are all
byte-for-byte what it produces — checked against the Rust source and, where upstream publishes
them, its own test vectors. What has not been done is pointing a running Rust iroh at this one, so
treat the formats as verified and end-to-end interop as untested.
[`docs/wire-compatibility.md`](docs/wire-compatibility.md) has the ledger.

> Not affiliated with [n0](https://n0.computer).

## Quickstart

Build from source for now — `dotnet build Virsimo.Iroh.slnx`, which needs a Rust toolchain because
it builds the native transport too. Nothing is on NuGet.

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
| `src/Virsimo.Iroh.Base` | `iroh-base` | Endpoint identities, addresses, tickets, wire coding |
| `src/Virsimo.Iroh.Net` | `iroh` | Endpoints, connections, protocol routing |
| `src/Virsimo.Iroh.Relay` | `iroh-relay` | Relay client and server |
| `src/Virsimo.Iroh.Blobs` | `iroh-blobs` | BLAKE3 content addressing and verified streaming |
| `src/Virsimo.Iroh.Gossip` | `iroh-gossip` | Publish-subscribe over an epidemic broadcast tree |
| `native/iroh-quic-ffi` | — | The transport, behind a C ABI |
| `tools/Virsimo.Iroh.RelayServer` | `iroh-relay` binary | A runnable relay |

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

When two endpoints cannot reach each other directly, they fall back to a relay. The default is to
use none, so a peer on another network needs one named:

```csharp
var options = new EndpointOptions { RelayMode = RelayMode.Default };   // n0's relays
// or
var options = new EndpointOptions { RelayUrl = new RelayUrl("https://relay.example.com") };
```

Connecting to a relay happens in the background — binding never waits for it. `endpoint.IsOnline`
says whether it is up, and `WaitOnlineAsync` waits for it. The relay only ever sees ciphertext: the
QUIC connection it carries is end-to-end encrypted between the endpoints, and it upgrades itself to
a direct path when one can be found.

A relay server is included, and it speaks iroh's relay protocol, so an iroh endpoint — this one or
a Rust one — can use it.

```
dotnet run --project tools/Virsimo.Iroh.RelayServer -- --urls http://0.0.0.0:8080
```

## Requirements

.NET 10, and a supported platform for the native transport: Windows x64, Linux x64 or arm64, or
macOS on Apple silicon or Intel. The native library ships in the package; `Endpoint.BindAsync` says
plainly if it cannot be loaded.

Building from source additionally needs a Rust toolchain — the build runs `cargo` for you.

## Wire compatibility

Connections interoperate with Rust iroh, because the transport *is* iroh's: `native/iroh-quic-ffi`
is a small Rust crate over the `iroh` crate, exposed as a C ABI, and everything above a connection
is C#. So the QUIC extensions, the TLS raw public keys, the path selection and the relay client are
not imitations of iroh's — they are iroh's.

The addressing layer is compatible in its own right, checked against iroh's published byte vectors:

- an endpoint id renders as 64 characters of lowercase hex, and parses from hex or base32;
- an address is a sorted set of transport addresses — relay, IP, or a transport this build has
  never heard of, which is carried through rather than dropped;
- a ticket is its prefix followed by base32 of a postcard body;
- an endpoint's TLS server name is its identity under `.iroh.invalid`.

So a ticket produced here can be pasted into a Rust iroh tool, and the other way round.

The protocols on top are iroh's too: blobs over `/iroh-bytes/4` with bao verified streaming at
iroh's 16 KiB chunk group size, gossip over `/iroh-gossip/1`, and a relay server a Rust endpoint can
use. Each is checked against the Rust source and, where upstream publishes them, its own byte
vectors.

What has *not* been done is pointing a running Rust iroh at this one. Treat the wire formats as
verified and end-to-end interop as untested until someone does.
[`docs/wire-compatibility.md`](docs/wire-compatibility.md) has the layer-by-layer ledger.

## Design notes

[`docs/architecture.md`](docs/architecture.md) explains how the managed and native halves fit
together.

The upstream issue tracker is treated as a source of requirements: bugs that come from a decision
made years ago can be designed out instead of reimplemented and then fixed. Bounded queues
everywhere, a timeout and cancellation token on every network call, and errors that say what to do
about them. [`docs/upstream-issues.md`](docs/upstream-issues.md) maps every open upstream issue to
how this implementation addresses it, tracks it, or why it does not apply.

## Licence

Proprietary — see [LICENSE.txt](LICENSE.txt). Third-party components, including iroh itself, are
listed in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
