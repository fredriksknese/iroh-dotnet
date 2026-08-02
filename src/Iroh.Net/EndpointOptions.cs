using System.Net;
using Iroh.Base;
using Iroh.Net.Discovery;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Iroh.Net;

/// <summary>
/// Configuration for <see cref="Endpoint.BindAsync(EndpointOptions?, CancellationToken)"/>.
/// </summary>
public sealed class EndpointOptions
{
    /// <summary>
    /// The endpoint's identity. When null a fresh random identity is generated, matching iroh's
    /// default of a new identity per process start.
    /// </summary>
    public SecretKey? SecretKey { get; set; }

    /// <summary>
    /// Address to bind to. Defaults to a dual-stack wildcard on an ephemeral port.
    /// </summary>
    public IPEndPoint? BindAddress { get; set; }

    /// <summary>
    /// ALPN protocol names this endpoint accepts.
    /// </summary>
    /// <remarks>
    /// MsQuic requires the accepted protocol list when the listener starts, so unlike upstream
    /// iroh — where <c>Router</c> can register protocols on a running endpoint — the full set has
    /// to be known here. <see cref="Protocol.Router"/> checks its handlers against this list and
    /// says so plainly if one is missing. An endpoint with no ALPNs dials but never listens.
    /// </remarks>
    public IList<string> Alpns { get; } = [];

    /// <summary>
    /// How long a single connection attempt may take before it fails.
    /// </summary>
    /// <remarks>
    /// Every dial is bounded. Upstream, dialling an endpoint nothing can resolve hangs forever
    /// (n0-computer/iroh#3492) and an unreachable address stalls connection setup for a long time
    /// (n0-computer/iroh#3462).
    /// </remarks>
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>How long a discovery lookup may take before the dial gives up on it.</summary>
    public TimeSpan DiscoveryTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>QUIC idle timeout after which an unused connection is dropped.</summary>
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>QUIC keep-alive interval; keep it below <see cref="IdleTimeout"/>.</summary>
    public TimeSpan KeepAliveInterval { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Maximum concurrent inbound bidirectional streams per connection.</summary>
    public int MaxInboundBidirectionalStreams { get; set; } = 100;

    /// <summary>Maximum concurrent inbound unidirectional streams per connection.</summary>
    public int MaxInboundUnidirectionalStreams { get; set; } = 100;

    /// <summary>
    /// How many accepted connections may wait to be handed out before backpressure kicks in.
    /// </summary>
    /// <remarks>
    /// Bounded on purpose. Unbounded internal queues are behind several upstream memory reports
    /// (n0-computer/iroh#4390, #3565).
    /// </remarks>
    public int AcceptQueueCapacity { get; set; } = 64;

    /// <summary>
    /// Address lookup providers, consulted in order. Empty means addresses must be supplied
    /// explicitly when dialling.
    /// </summary>
    public IList<IDiscovery> Discovery { get; } = [];

    /// <summary>
    /// The relay this endpoint connects to, used when a peer cannot be reached directly.
    /// </summary>
    /// <remarks>
    /// Connecting to the relay happens in the background: binding never waits for it.
    /// </remarks>
    public Base.RelayUrl? RelayUrl { get; set; }

    /// <summary>Tuning for the relay connection.</summary>
    public Relay.RelayClientOptions? RelayClientOptions { get; set; }

    /// <summary>
    /// How long a dial waits for the relay to become usable before giving up on that path.
    /// </summary>
    public TimeSpan RelayConnectTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Skips direct addresses when dialling, forcing traffic through the relay.
    /// </summary>
    /// <remarks>
    /// Only useful for testing relay behaviour on a machine where every address is reachable.
    /// </remarks>
    public bool ForceRelay { get; set; }

    /// <summary>
    /// Whether to try to replace relayed paths with direct ones.
    /// </summary>
    public bool EnableHolePunching { get; set; } = true;

    /// <summary>
    /// The single filter applied to every address this endpoint advertises or probes.
    /// </summary>
    public AddressFilter AddressFilter { get; set; } = new();

    /// <summary>An optional policy deciding which peers may connect.</summary>
    public IEndpointIdValidator? EndpointIdValidator { get; set; }

    /// <summary>
    /// The clock. Injected rather than read from <see cref="DateTimeOffset.UtcNow"/> directly so
    /// tests can drive timing deterministically — upstream's n0-computer/iroh#4459 asks for the
    /// same thing.
    /// </summary>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

    /// <summary>Where the endpoint writes its logs.</summary>
    public ILoggerFactory LoggerFactory { get; set; } = NullLoggerFactory.Instance;
}
