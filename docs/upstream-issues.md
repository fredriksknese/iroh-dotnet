# Upstream issue ledger

Every open issue on [n0-computer/iroh](https://github.com/n0-computer/iroh/issues) as of
2026-08-03, and what Virsimo.Iroh does about it.

> **Much of this table is now historical.** It was written when the transport was managed code, and
> a greenfield implementation could design a bug out instead of reimplementing and then fixing it.
> The transport is now iroh's own, so every issue below the connection layer applies here exactly as
> it applies upstream — inherited along with everything that made adopting it worthwhile. Rows that
> named `MagicSocket`, the disco protocol or the managed discovery services describe code that no
> longer exists, and are marked **Was addressed, now inherited**.
>
> The rows that still stand on their own are the ones about the layers that are still C#: queues,
> timeouts, the relay server, gossip, blobs and error types.

Verdicts:

- **Addressed** — the bug cannot occur here, and the code that ensures it is named.
- **Was addressed, now inherited** — the managed transport avoided it; iroh's transport is subject
  to it like any other iroh endpoint.
- **Tracked** — applies to us, not done yet, filed in [our tracker](https://github.com/fredriksknese/Virsimo.Iroh/issues).
- **N/A** — no analogue in this implementation, with the reason.

## Bounded resources and lifetimes

| Upstream | Verdict | How |
| --- | --- | --- |
| [#4390](https://github.com/n0-computer/iroh/issues/4390) unbounded `pending_open_paths` growth | Was addressed, now inherited | Every queue is bounded with an explicit overflow policy: `EndpointOptions.AcceptQueueCapacity`, `RelayServerOptions.ClientSendQueueDepth`, `RelayClientOptions.*QueueDepth`, `GossipOptions.EventQueueCapacity`. Pending disco probes are capped in `MagicSocket.PeerPath.BeginPing`. |
| [#4325](https://github.com/n0-computer/iroh/issues/4325) handshake datagrams dropped when an actor inbox saturates | Addressed | The accept queue applies backpressure (`BoundedChannelFullMode.Wait`) rather than dropping a peer that already completed a handshake. Relay queues drop payload traffic only. |
| [#4309](https://github.com/n0-computer/iroh/issues/4309) datagram bursts after ~30 connections | Addressed | Same bounded queues; no per-connection unbounded buffering exists. |
| [#4293](https://github.com/n0-computer/iroh/issues/4293) `mapped_addrs` cache never evicted | Was addressed, now inherited | `LocalSwarmDiscovery` expires records by TTL. `MagicSocket` keys state by peer and clears it on disposal. |
| [#3963](https://github.com/n0-computer/iroh/issues/3963) memory leak from instrumenting `Router::accept` | Addressed | `Router.Serve` registers a handler task and removes it when the task completes, so a handler that runs for the process lifetime costs one dictionary entry. |
| [#3464](https://github.com/n0-computer/iroh/issues/3464), [#3565](https://github.com/n0-computer/iroh/issues/3565) memory growth over time | Addressed | Same bounded-everything rule; the gossip seen-set is bounded by `GossipConfig.SeenCapacity`. |
| [#3391](https://github.com/n0-computer/iroh/issues/3391) tune per-client relay send queue | Addressed | `RelayServerOptions.ClientSendQueueDepth`, configurable, with drop counted in metrics. |

## Never hang, never block startup

| Upstream | Verdict | How |
| --- | --- | --- |
| [#3492](https://github.com/n0-computer/iroh/issues/3492) dialling an unknown NodeId hangs forever | Addressed | `NoAddressesException`, thrown immediately. Test: `ConnectingToAnUnknownIdentityFailsFastInsteadOfHanging`. |
| [#3462](https://github.com/n0-computer/iroh/issues/3462) invalid direct address causes a long delay | Addressed | Every dial runs inside a `TimeoutScope` bounded by `EndpointOptions.ConnectTimeout`. |
| [#4049](https://github.com/n0-computer/iroh/issues/4049) server startup dominated by QADv6 timeouts | Addressed | `Endpoint.BindAsync` performs no probing and no discovery; the relay connects in the background. |
| [#4246](https://github.com/n0-computer/iroh/issues/4246) `Endpoint::bind` takes 20+ seconds via the DNS resolver | Addressed | Same: binding does no name resolution. |
| [#4077](https://github.com/n0-computer/iroh/issues/4077) QAD probes time out after 3s, too short for bad links | Was addressed, now inherited | Probe and path timings are configurable on `MagicSocketOptions`; nothing is hardcoded. |
| [#4386](https://github.com/n0-computer/iroh/issues/4386) stagger QAD probes | Was addressed, now inherited | `MagicSocket.ProbeAsync` staggers by `ProbeStagger` instead of firing a burst. |
| [#4369](https://github.com/n0-computer/iroh/issues/4369) opaque failure binding a tentative IPv6 address | Was addressed, now inherited | `Endpoint.ListenAsync` falls back to IPv4 with a warning that says what was lost; `MagicSocket.BindOuterSocket` does the same. |
| [#4289](https://github.com/n0-computer/iroh/issues/4289) failed socket rebind kills the endpoint driver | Addressed | Receive loops treat socket errors as per-iteration failures. A failed handshake no longer ends the accept loop either — test: `AFailedHandshakeDoesNotKillTheListener`. |
| [#3532](https://github.com/n0-computer/iroh/issues/3532) DNS request timeout handling | Tracked | Applies once a DNS-based discovery provider exists. |

## Path selection and NAT traversal

| Upstream | Verdict | How |
| --- | --- | --- |
| [#4253](https://github.com/n0-computer/iroh/issues/4253) redundant IP paths to the same address | Was addressed, now inherited | `AddressFilter.Apply` deduplicates every candidate list. |
| [#4292](https://github.com/n0-computer/iroh/issues/4292) impossible source×destination path pairs | Was addressed, now inherited | `MagicSocket.IsReachableFamily` refuses to probe a candidate the local socket cannot reach. |
| [#4247](https://github.com/n0-computer/iroh/issues/4247) suboptimal relay-vs-direct choice on a LAN | Addressed | A verified direct path always displaces the relay; LAN addresses are probed first because they answer first. |
| [#3457](https://github.com/n0-computer/iroh/issues/3457) local addresses ignored in `add_node_addr` | Was addressed, now inherited | `AddressFilter` keeps loopback, private and CGNAT ranges by default. Test: `KeepsLocalAddressesByDefault`. |
| [#3541](https://github.com/n0-computer/iroh/issues/3541) accept link-local addresses | Addressed | Same filter, `AllowLinkLocal`. |
| [#4280](https://github.com/n0-computer/iroh/issues/4280) use `local_ip` when initiating | Addressed | All direct traffic leaves from the single outer socket, so the source address is well defined. |
| [#4424](https://github.com/n0-computer/iroh/issues/4424) direct path drops every 50–75s behind CGNAT | Was addressed, now inherited | `MagicSocket.MaintainPathsAsync` pings the active path and demotes it after `DeadPathTimeout`, then re-punches — rather than waiting for an idle timeout. |
| [#4070](https://github.com/n0-computer/iroh/issues/4070), [#3461](https://github.com/n0-computer/iroh/issues/3461) trouble holding/migrating direct connections | Addressed | Path changes happen inside the shim, so QUIC never migrates and cannot get stuck mid-migration. |
| [#4399](https://github.com/n0-computer/iroh/issues/4399) `addr_filter` skips NAT-traversal candidates | Was addressed, now inherited | One `AddressFilter`, applied at enumeration, at discovery and at candidate probing. |
| [#3463](https://github.com/n0-computer/iroh/issues/3463) reduce holepunching attempts when no direct path exists | Tracked | Probing currently retries on a fixed interval. |
| [#4050](https://github.com/n0-computer/iroh/issues/4050) all paths from an EndpointAddr should be tried | Addressed | `Endpoint.ConnectAsync` tries every candidate before falling back to the relay. |
| [#3861](https://github.com/n0-computer/iroh/issues/3861) `ConnectionState` assumes wrong path remote addresses | N/A | No multipath QUIC state to get wrong; the shim owns path state. |
| [#4303](https://github.com/n0-computer/iroh/issues/4303) multiple connections to one endpoint corrupt path state | N/A | Same reason. |
| [#3843](https://github.com/n0-computer/iroh/issues/3843), [#3736](https://github.com/n0-computer/iroh/issues/3736), [#3634](https://github.com/n0-computer/iroh/issues/3634), [#3578](https://github.com/n0-computer/iroh/issues/3578), [#4393](https://github.com/n0-computer/iroh/issues/4393), [#3694](https://github.com/n0-computer/iroh/issues/3694) multipath QUIC behaviour | N/A | MsQuic exposes no multipath API; one path at a time, chosen by the shim. |
| [#3927](https://github.com/n0-computer/iroh/issues/3927) portmapper should react to network changes | Tracked | No port mapping (UPnP/PCP/NAT-PMP) yet. |
| [#4037](https://github.com/n0-computer/iroh/issues/4037) DNS cache does not survive network changes | Tracked | Filed together with the network-change watcher. |
| [#3474](https://github.com/n0-computer/iroh/issues/3474), [#3429](https://github.com/n0-computer/iroh/issues/3429) iOS local-network prompt, metered connections | Tracked | Platform policy hooks. |

## Discovery

| Upstream | Verdict | How |
| --- | --- | --- |
| [#3741](https://github.com/n0-computer/iroh/issues/3741) internet discovery despite a static provider | Addressed | `Endpoint.ResolveAsync` consults exactly the configured providers, in order, and stops at the first useful answer. |
| [#3810](https://github.com/n0-computer/iroh/issues/3810) empty pkarr records published | Addressed | `IDiscovery.PublishAsync` implementations refuse addresses with no dialing information; `EndpointAddr.HasAddressingInformation` is the check. |
| [#3945](https://github.com/n0-computer/iroh/issues/3945) mDNS advertising does not stop | Was addressed, now inherited | `LocalSwarmDiscovery.DisposeAsync` cancels the announce loop and closes every socket. |
| [#3533](https://github.com/n0-computer/iroh/issues/3533) mDNS multi-interface support | Addressed | Announcements go out on every multicast-capable interface. |
| [#3682](https://github.com/n0-computer/iroh/issues/3682) advertise the relay url over mDNS | Addressed | The announcement carries the full `EndpointAddr`, relay url included. |
| [#3713](https://github.com/n0-computer/iroh/issues/3713) `endpoint.online()` does not mean what it says | Addressed | `Endpoint.IsOnline` means one thing: a live relay connection, so peers that cannot see us directly can reach us. Documented on the property. |
| [#4153](https://github.com/n0-computer/iroh/issues/4153) DNS names in `TransportAddr` | Tracked | Addresses are `IPEndPoint` today. |
| [#3492](https://github.com/n0-computer/iroh/issues/3492) (see above) | Addressed | |
| [#3649](https://github.com/n0-computer/iroh/issues/3649) pubsub peer discovery protocol | Tracked | Gossip exists; a discovery provider on top of it does not. |
| [#3590](https://github.com/n0-computer/iroh/issues/3590), [#4295](https://github.com/n0-computer/iroh/issues/4295), [#3427](https://github.com/n0-computer/iroh/issues/3427) iroh-dns-server issues | N/A | No DNS server component. |

## Relay

| Upstream | Verdict | How |
| --- | --- | --- |
| [#4454](https://github.com/n0-computer/iroh/issues/4454) tell a rate-limited client, and log it | Addressed | The `Status` frame was designed extensible from the start; `RelayClient.HandleStatus` warns once per relay. |
| [#4453](https://github.com/n0-computer/iroh/issues/4453) record rate-limit metrics | Addressed | `RelayServerMetrics.ClientsRateLimited`, plus dropped and undeliverable counters. Test: `ARateLimitedClientIsToldSoAndCounted`. |
| [#4433](https://github.com/n0-computer/iroh/issues/4433) improve relay rejection errors | Addressed | Refusals surface as `IrohConnectException`/`IrohAuthenticationException` with the relay url and the reason. |
| [#4448](https://github.com/n0-computer/iroh/issues/4448) trailing-dot hostnames fail verification on Windows | Addressed | `RelayUrl` normalizes the host at construction. Test: `StripsTrailingDotFromHost`. |
| [#4000](https://github.com/n0-computer/iroh/issues/4000) relays without RSA | Addressed | The relay is an ordinary ASP.NET Core host; its certificate is the operator's choice. |
| [#3494](https://github.com/n0-computer/iroh/issues/3494) probe failure causes not logged | Addressed | Failures are logged with the exception attached, not just a message. |
| [#4319](https://github.com/n0-computer/iroh/issues/4319) unreachable for ~30s on home relay failure | Tracked | One relay per endpoint today; multiple relays with failover is filed. |
| [#4395](https://github.com/n0-computer/iroh/issues/4395) QUIC relay connection | Tracked | Websockets only. |
| [#4201](https://github.com/n0-computer/iroh/issues/4201) relay setup time counted in RTT | N/A | No such RTT computation. |
| [#3863](https://github.com/n0-computer/iroh/issues/3863) unclear iroh-relay licence | N/A | This repo is dual Apache-2.0/MIT throughout. |
| [#3971](https://github.com/n0-computer/iroh/issues/3971), [#4111](https://github.com/n0-computer/iroh/issues/4111), [#4076](https://github.com/n0-computer/iroh/issues/4076) reportgen behaviour | N/A | No reportgen component. |

## API and extensibility

| Upstream | Verdict | How |
| --- | --- | --- |
| [#4459](https://github.com/n0-computer/iroh/issues/4459) host-provided time sources | Was addressed, now inherited | `TimeProvider` is injected through `EndpointOptions`, `RelayServerOptions`, `RelayClientOptions`, `GossipOptions` and `MagicSocketOptions`. |
| [#3849](https://github.com/n0-computer/iroh/issues/3849) support non-Ed25519 endpoint ids | Addressed | Everything signs and verifies through `ISignatureScheme`. The 32-byte `EndpointId` still assumes that key size, which is noted on the interface. |
| [#3535](https://github.com/n0-computer/iroh/issues/3535) validate node ids before connecting | Addressed | `IEndpointIdValidator`, consulted before a connection reaches a protocol handler. |
| [#3456](https://github.com/n0-computer/iroh/issues/3456) block a peer by address | Addressed | Same hook receives the remote `IPEndPoint`. |
| [#3359](https://github.com/n0-computer/iroh/issues/3359) public/private visibility of errors | Addressed | A deliberate `IrohException` hierarchy; platform exceptions are wrapped rather than leaked. |
| [#4195](https://github.com/n0-computer/iroh/issues/4195) inspect the negotiated key exchange group | Partly | `Connection.CipherSuite` and `TlsVersion` are exposed; .NET does not surface the key exchange group. |
| [#4266](https://github.com/n0-computer/iroh/issues/4266) settable `ConnectionIdGenerator` | N/A | MsQuic does not expose connection-id generation. |
| [#4304](https://github.com/n0-computer/iroh/issues/4304), [#3504](https://github.com/n0-computer/iroh/issues/3504) 0-RTT behaviour | Tracked | 0-RTT is not used yet. |
| [#3991](https://github.com/n0-computer/iroh/issues/3991) expose an https interface | Tracked | |
| [#3975](https://github.com/n0-computer/iroh/issues/3975) a config file convention | Tracked | |
| [#4261](https://github.com/n0-computer/iroh/issues/4261) forgetting `crypto_provider` should be impossible | N/A | No pluggable crypto provider to forget. |
| [#3831](https://github.com/n0-computer/iroh/issues/3831) clean up `is_user_defined` | N/A | Rust-internal refactor. |
| [#3583](https://github.com/n0-computer/iroh/issues/3583) disable OCSP status_request | N/A | Revocation checking is already off; identity comes from the binding, not a chain. |
| [#3393](https://github.com/n0-computer/iroh/issues/3393) `RecvStream::read_to_end` docs | N/A | .NET streams. |

## Blobs and gossip

| Upstream | Verdict | How |
| --- | --- | --- |
| [#4286](https://github.com/n0-computer/iroh/issues/4286) blobs throughput and congestion control | Tracked | Congestion control is MsQuic's; the loopback shim's throughput cost is unmeasured. |
| [#3923](https://github.com/n0-computer/iroh/issues/3923) gossip flaky when offline | Addressed | Test: `ANodeWithNoPeersStillAcceptsItsOwnBroadcast`. Unreachable peers are remembered so a failed dial cannot re-trigger itself. |

## Testing and CI

| Upstream | Verdict | How |
| --- | --- | --- |
| [#4405](https://github.com/n0-computer/iroh/issues/4405) UDP blocking test case | Tracked | `ForceRelay` covers "no direct path"; a full loss/latency simulator is filed. |
| [#3944](https://github.com/n0-computer/iroh/issues/3944) lossy netsim tests | Tracked | Same. |
| [#4302](https://github.com/n0-computer/iroh/issues/4302) external types check in CI | Tracked | |
| [#4055](https://github.com/n0-computer/iroh/issues/4055) benchmarks rebuild their runtime per iteration | Tracked | No benchmark suite yet. |
| [#3690](https://github.com/n0-computer/iroh/issues/3690) test that reusing EndpointIds costs no performance | Tracked | |
| [#4321](https://github.com/n0-computer/iroh/issues/4321), [#3878](https://github.com/n0-computer/iroh/issues/3878), [#3866](https://github.com/n0-computer/iroh/issues/3866) flaky Rust tests | N/A | Different test suite. Our own flaky gossip test was fixed by fixing the bug it found, not by retrying it. |

## No analogue in this implementation

| Upstream | Reason |
| --- | --- |
| [#4459 host time](https://github.com/n0-computer/iroh/issues/4459) is above; the rest here are Rust- or dependency-specific. | |
| [#3818](https://github.com/n0-computer/iroh/issues/3818) RUSTSEC advisory | Different dependency graph. |
| [#3778](https://github.com/n0-computer/iroh/issues/3778) quinn fatal error | We do not use quinn. |
| [#4349](https://github.com/n0-computer/iroh/issues/4349) macOS firewall prompt from port mapping | No port mapping. |
| [#3449](https://github.com/n0-computer/iroh/issues/3449) BSD route socket parsing | .NET provides `NetworkChange`. |
| [#3950](https://github.com/n0-computer/iroh/issues/3950), [#4076](https://github.com/n0-computer/iroh/issues/4076) tracing spans | Different logging stack. |
| [#3990](https://github.com/n0-computer/iroh/issues/3990) ESP32 | Not a .NET target. |
| [#3847](https://github.com/n0-computer/iroh/issues/3847) Bluetooth transport, [#3750](https://github.com/n0-computer/iroh/issues/3750) WebTransport | Explicit non-goals; the shim leaves room for another transport without committing to one. |
| [#4448 platform-verifier](https://github.com/n0-computer/iroh/issues/4448) is above. | |
| [#3749](https://github.com/n0-computer/iroh/issues/3749) `relay_recv_channel closed` on shutdown | Different shutdown machinery; ours drains and disposes deterministically. |
