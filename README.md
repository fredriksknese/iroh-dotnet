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
| `src/Iroh.Net` | `iroh` | Endpoints, connections, protocol routing, discovery, the relay shim |
| `src/Iroh.Relay` | `iroh-relay` | Relay client and server |
| `tools/Iroh.RelayServer` | `iroh-relay` binary | A runnable relay |

More projects land as the later phases do: hole-punching, blobs and gossip.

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

The upstream issue tracker is treated as a source of requirements: bugs that a fresh
implementation can avoid by construction are designed out rather than reimplemented. Bounded
queues everywhere, a TTL on every peer-keyed cache, a timeout and cancellation token on every
network call, local and link-local addresses kept as connection candidates, and errors that say
what to do about them. `docs/upstream-issues.md` maps each open upstream issue to how this
implementation addresses it, or why it does not apply.

## Licence

Dual-licensed under [Apache 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), matching upstream iroh.
