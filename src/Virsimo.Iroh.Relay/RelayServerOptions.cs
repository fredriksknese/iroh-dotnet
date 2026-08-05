namespace Virsimo.Iroh.Relay;

/// <summary>Configuration for a <see cref="RelayServer"/>.</summary>
public sealed class RelayServerOptions
{
    /// <summary>
    /// How many packets may be queued for one client before the relay starts dropping them.
    /// </summary>
    /// <remarks>
    /// Bounded and configurable: upstream tracks tuning this exact number
    /// (n0-computer/iroh#3391), and an unbounded queue here is how a single slow client turns
    /// into unbounded server memory.
    /// </remarks>
    public int ClientSendQueueDepth { get; set; } = 256;

    /// <summary>
    /// Sustained inbound bytes per second allowed per client, or 0 for no limit.
    /// </summary>
    /// <remarks>
    /// Relaying is a courtesy, not a transport: a client that keeps saturating this should be
    /// hole-punching instead. When the limit bites, the client is told so — see
    /// <see cref="RelayStatusCode.RateLimited"/>.
    /// </remarks>
    public long ClientReceiveBytesPerSecond { get; set; }

    /// <summary>Burst allowance above <see cref="ClientReceiveBytesPerSecond"/>.</summary>
    public long ClientReceiveBurstBytes { get; set; } = 1024 * 1024;

    /// <summary>
    /// How often at most a client is told it is being rate limited.
    /// </summary>
    /// <remarks>
    /// Once per relay per interval, so the warning is actionable instead of a flood — the shape
    /// upstream settled on in n0-computer/iroh#4454.
    /// </remarks>
    public TimeSpan RateLimitNoticeInterval { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>How long a client has to answer the authentication challenge.</summary>
    public TimeSpan HandshakeTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>The clock, injectable for tests.</summary>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;
}
