using System.Net;
using Virsimo.Iroh.Base;
using Virsimo.Iroh.Net.Native;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Virsimo.Iroh.Net;

/// <summary>Where an endpoint looks up peers it has only an identity for.</summary>
public enum AddressLookup
{
    /// <summary>Nowhere: an address has to carry a relay or a direct address to be dialable.</summary>
    None = NativeAddressLookup.None,

    /// <summary>
    /// n0's DNS and pkarr services, which is what iroh uses by default. The endpoint publishes
    /// where it can be reached and resolves other endpoints the same way.
    /// </summary>
    N0 = NativeAddressLookup.N0,
}

/// <summary>Which relays an endpoint uses when a peer cannot be reached directly.</summary>
public enum RelayMode
{
    /// <summary>None, so only direct paths are available.</summary>
    Disabled = NativeRelayMode.Disabled,

    /// <summary>n0's production relays.</summary>
    Default = NativeRelayMode.Default,

    /// <summary>n0's staging relays.</summary>
    Staging = NativeRelayMode.Staging,
}

/// <summary>
/// Configuration for <see cref="Endpoint.BindAsync(EndpointOptions?, CancellationToken)"/>.
/// </summary>
/// <remarks>
/// Much of what an endpoint does is the transport's business: choosing paths, punching holes,
/// keeping a relay connection up, deciding when a path is dead. Those are iroh's decisions and are
/// deliberately not knobs here, because a knob set differently from the peer's is a way to break a
/// connection rather than a way to tune one.
/// </remarks>
public sealed class EndpointOptions
{
    /// <summary>
    /// The endpoint's identity. When null a fresh random identity is generated, matching iroh's
    /// default of a new identity per process start.
    /// </summary>
    public SecretKey? SecretKey { get; set; }

    /// <summary>
    /// Socket addresses to bind. Empty lets iroh choose, which is an IPv4 wildcard on an ephemeral
    /// port; naming any address replaces that default rather than adding to it.
    /// </summary>
    public IList<IPEndPoint> BindAddresses { get; } = [];

    /// <summary>Convenience for the common case of exactly one bind address.</summary>
    public IPEndPoint? BindAddress
    {
        get => BindAddresses.Count > 0 ? BindAddresses[0] : null;
        set
        {
            BindAddresses.Clear();
            if (value is not null)
            {
                BindAddresses.Add(value);
            }
        }
    }

    /// <summary>ALPN protocol names this endpoint accepts.</summary>
    /// <remarks>
    /// An endpoint with no ALPNs dials but never listens. <see cref="Protocol.Router"/> checks its
    /// handlers against this list and says so plainly if one is missing.
    /// </remarks>
    public IList<string> Alpns { get; } = [];

    /// <summary>Where to look up endpoints that were dialled by identity alone.</summary>
    public AddressLookup AddressLookup { get; set; } = AddressLookup.None;

    /// <summary>Which relays to use, when <see cref="RelayUrls"/> is empty.</summary>
    public RelayMode RelayMode { get; set; } = RelayMode.Disabled;

    /// <summary>Specific relays to use. Naming any overrides <see cref="RelayMode"/>.</summary>
    /// <remarks>
    /// Connecting to a relay happens in the background: binding never waits for it. Use
    /// <see cref="Endpoint.WaitOnlineAsync"/> when you need to know it is up.
    /// </remarks>
    public IList<Base.RelayUrl> RelayUrls { get; } = [];

    /// <summary>Convenience for the common case of exactly one relay.</summary>
    public Base.RelayUrl? RelayUrl
    {
        get => RelayUrls.Count > 0 ? RelayUrls[0] : null;
        set
        {
            RelayUrls.Clear();
            if (value is not null)
            {
                RelayUrls.Add(value);
            }
        }
    }

    /// <summary>How long a single connection attempt may take before it fails.</summary>
    /// <remarks>
    /// Every dial is bounded. Upstream, dialling an endpoint nothing can resolve hangs forever
    /// (n0-computer/iroh#3492).
    /// </remarks>
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>An optional policy deciding which peers may connect.</summary>
    public IEndpointIdValidator? EndpointIdValidator { get; set; }

    /// <summary>The clock, injected so tests can drive timing deterministically.</summary>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

    /// <summary>Where the endpoint writes its logs.</summary>
    public ILoggerFactory LoggerFactory { get; set; } = NullLoggerFactory.Instance;
}
