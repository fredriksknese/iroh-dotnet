using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Security.Authentication;
using Iroh.Base;

namespace Iroh.Net;

/// <summary>
/// An authenticated QUIC connection to a peer identified by its <see cref="EndpointId"/>.
/// </summary>
/// <remarks>
/// A connection only exists once the peer has proved possession of its identity, so
/// <see cref="RemoteEndpointId"/> is always trustworthy.
/// </remarks>
public sealed class Connection : IAsyncDisposable
{
    private readonly QuicConnection _quic;

    internal Connection(QuicConnection quic, EndpointId remoteEndpointId, ConnectionDirection direction)
    {
        _quic = quic;
        RemoteEndpointId = remoteEndpointId;
        Direction = direction;
    }

    /// <summary>The authenticated identity of the peer.</summary>
    public EndpointId RemoteEndpointId { get; }

    /// <summary>Whether we dialled the peer or the peer dialled us.</summary>
    public ConnectionDirection Direction { get; }

    /// <summary>The negotiated ALPN protocol.</summary>
    public string Alpn => _quic.NegotiatedApplicationProtocol.ToString();

    /// <summary>The peer's current transport address.</summary>
    public IPEndPoint RemoteAddress => _quic.RemoteEndPoint;

    /// <summary>Our local transport address for this connection.</summary>
    public IPEndPoint LocalAddress => _quic.LocalEndPoint;

    /// <summary>
    /// The TLS cipher suite in use.
    /// </summary>
    /// <remarks>
    /// Upstream asks to expose the negotiated key exchange group (n0-computer/iroh#4195). .NET
    /// surfaces the cipher suite and protocol version but not the key exchange group, so that is
    /// as far as this can go on MsQuic.
    /// </remarks>
    public TlsCipherSuite CipherSuite => _quic.NegotiatedCipherSuite;

    /// <summary>The negotiated TLS version.</summary>
    public SslProtocols TlsVersion => _quic.SslProtocol;

    /// <summary>
    /// Opens a bidirectional stream. In .NET a bidirectional stream is a single duplex
    /// <see cref="QuicStream"/> rather than iroh's separate send and receive halves; call
    /// <see cref="QuicStream.CompleteWrites"/> where iroh would call <c>finish</c>.
    /// </summary>
    public async ValueTask<QuicStream> OpenBidirectionalStreamAsync(CancellationToken cancellationToken = default) =>
        await _quic.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, cancellationToken).ConfigureAwait(false);

    /// <summary>Opens a unidirectional stream that this side only writes to.</summary>
    public async ValueTask<QuicStream> OpenUnidirectionalStreamAsync(CancellationToken cancellationToken = default) =>
        await _quic.OpenOutboundStreamAsync(QuicStreamType.Unidirectional, cancellationToken).ConfigureAwait(false);

    /// <summary>Accepts the next stream opened by the peer.</summary>
    public async ValueTask<QuicStream> AcceptStreamAsync(CancellationToken cancellationToken = default) =>
        await _quic.AcceptInboundStreamAsync(cancellationToken).ConfigureAwait(false);

    /// <summary>Closes the connection with an application-defined code.</summary>
    public async ValueTask CloseAsync(long errorCode = 0, CancellationToken cancellationToken = default)
    {
        try
        {
            await _quic.CloseAsync(errorCode, cancellationToken).ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            // Closing an already-closed connection is not an error worth propagating.
        }
        catch (QuicException)
        {
        }
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync() => await _quic.DisposeAsync().ConfigureAwait(false);

    /// <inheritdoc/>
    public override string ToString() => $"Connection({RemoteEndpointId.ToShortString()}, {Alpn}, {Direction})";
}
