using System.Buffers.Binary;
using Virsimo.Iroh.Base;

namespace Virsimo.Iroh.Relay;

/// <summary>
/// The frame types of iroh's relay protocol, numbered as <c>iroh_relay::protos::common::FrameType</c>
/// numbers them.
/// </summary>
/// <remarks>
/// The numbering is part of the wire format, not an implementation detail: a frame is a QUIC varint
/// of one of these values followed by that frame's body.
/// </remarks>
public enum RelayFrameType : uint
{
    /// <summary>Relay → client: 16 random bytes for the client to sign.</summary>
    ServerChallenge = 0,

    /// <summary>Client → relay: the client's identity and its signature over the challenge.</summary>
    ClientAuth = 1,

    /// <summary>Relay → client: the client is authenticated and authorized.</summary>
    ServerConfirmsAuth = 2,

    /// <summary>Relay → client: the client is not, with a reason.</summary>
    ServerDeniesAuth = 3,

    /// <summary>Client → relay: destination identity, ECN byte, one datagram.</summary>
    ClientToRelayDatagram = 4,

    /// <summary>Client → relay: destination identity, ECN byte, segment size, several datagrams.</summary>
    ClientToRelayDatagramBatch = 5,

    /// <summary>Relay → client: source identity, ECN byte, one datagram.</summary>
    RelayToClientDatagram = 6,

    /// <summary>Relay → client: source identity, ECN byte, segment size, several datagrams.</summary>
    RelayToClientDatagramBatch = 7,

    /// <summary>
    /// Relay → client: an endpoint this client had sent to has disconnected, so the reverse path
    /// through this relay no longer exists.
    /// </summary>
    EndpointGone = 8,

    /// <summary>Either direction: 8 bytes to be echoed back in a <see cref="Pong"/>.</summary>
    Ping = 9,

    /// <summary>Either direction: the 8 bytes of the <see cref="Ping"/> being answered.</summary>
    Pong = 10,

    /// <summary>
    /// Relay → client: a health problem, as UTF-8 text. Removed in <c>iroh-relay-v2</c> in favour of
    /// <see cref="Status"/>, and only sent to a client that negotiated v1.
    /// </summary>
    Health = 11,

    /// <summary>
    /// Relay → client: the relay is restarting. Two big-endian <c>u32</c> millisecond durations, how
    /// long to wait before reconnecting and how long to keep trying.
    /// </summary>
    Restarting = 12,

    /// <summary>Relay → client: the connection health state, as a <see cref="RelayStatus"/> byte.</summary>
    Status = 13,
}

/// <summary>The connection health states a relay reports through a <see cref="RelayFrameType.Status"/> frame.</summary>
public enum RelayStatus : byte
{
    /// <summary>The connection is healthy and has recovered from previous problems.</summary>
    Healthy = 0,

    /// <summary>Another endpoint connected with the same identity; this connection is now inactive.</summary>
    SameEndpointIdConnected = 1,
}

/// <summary>The relay protocol versions, negotiated as a websocket sub-protocol.</summary>
/// <remarks>
/// Ordered oldest first, so the greater value is the preferred one — the same ordering iroh relies
/// on when it picks the best version a client offers.
/// </remarks>
public enum RelayProtocolVersion
{
    /// <summary>The only version until iroh 0.98.</summary>
    V1 = 1,

    /// <summary>Added in iroh 0.98: <see cref="RelayFrameType.Health"/> out, <see cref="RelayFrameType.Status"/> in.</summary>
    V2 = 2,
}

/// <summary>Constants and helpers shared by the relay client and server.</summary>
public static class RelayProtocol
{
    /// <summary>The path a relay serves relaying connections on.</summary>
    public const string RelayPath = "/relay";

    /// <summary>The path a client can GET to measure latency to the relay.</summary>
    public const string ProbePath = "/ping";

    /// <summary>
    /// The header a client may use to authenticate without the challenge round trip.
    /// </summary>
    /// <remarks>
    /// It holds a signature over material exported from the TLS session (RFC 5705). This build does
    /// not implement it, which is allowed: a relay that cannot verify the header falls back to the
    /// challenge, and iroh's client copes with that by design — the exporter is not available in
    /// browsers and an HTTPS proxy in the path can break it, so the fallback is the normal case
    /// rather than an error path.
    /// </remarks>
    public const string ClientAuthHeader = "x-iroh-relay-client-auth-v1";

    /// <summary>The largest datagram payload a relay will forward, excluding frame overhead.</summary>
    public const int MaxPacketSize = 64 * 1024;

    /// <summary>The largest websocket message a relay will accept.</summary>
    public const int MaxFrameSize = 1024 * 1024;

    /// <summary>Bytes in a server challenge.</summary>
    public const int ChallengeSize = 16;

    /// <summary>Bytes in a ping or pong payload.</summary>
    public const int PingPayloadSize = 8;

    /// <summary>
    /// The BLAKE3 key-derivation context for the challenge signature.
    /// </summary>
    /// <remarks>
    /// A client signs <c>blake3::derive_key(this, challenge)</c> rather than the challenge itself.
    /// A relay that picked its challenge maliciously would otherwise be able to collect an Ed25519
    /// signature over 16 bytes of its choosing; deriving a key first leaves it with nothing usable
    /// anywhere else.
    /// </remarks>
    public const string ChallengeSignatureContext = "iroh-relay handshake v1 challenge signature";

    private const string V1Name = "iroh-relay-v1";
    private const string V2Name = "iroh-relay-v2";

    /// <summary>How often a relay pings an idle client to check the connection is alive.</summary>
    /// <remarks>
    /// Half of QUIC's 30 second default idle timeout, so a dead relay path is noticed with enough
    /// time left to do something about it.
    /// </remarks>
    public static TimeSpan PingInterval => TimeSpan.FromSeconds(15);

    /// <summary>How long a client has to answer a ping before the relay gives up on it.</summary>
    public static TimeSpan PongTimeout => TimeSpan.FromSeconds(5);

    /// <summary>The sub-protocol strings this build supports, most preferred first.</summary>
    public static IReadOnlyList<string> SupportedVersions { get; } = [V2Name, V1Name];

    /// <summary>The value a client puts in <c>Sec-WebSocket-Protocol</c>.</summary>
    public static string SupportedVersionsHeader => string.Join(", ", SupportedVersions);

    /// <summary>The sub-protocol string for <paramref name="version"/>.</summary>
    public static string ToVersionString(RelayProtocolVersion version) => version switch
    {
        RelayProtocolVersion.V1 => V1Name,
        RelayProtocolVersion.V2 => V2Name,
        _ => throw new ArgumentOutOfRangeException(nameof(version), version, "Unknown relay protocol version."),
    };

    /// <summary>Parses a sub-protocol string, returning false for anything unrecognized.</summary>
    public static bool TryParseVersion(string? name, out RelayProtocolVersion version)
    {
        switch (name)
        {
            case V1Name:
                version = RelayProtocolVersion.V1;
                return true;

            case V2Name:
                version = RelayProtocolVersion.V2;
                return true;

            default:
                version = default;
                return false;
        }
    }

    /// <summary>
    /// Picks the best version among those a client offers, or null when it offers none we know.
    /// </summary>
    /// <remarks>
    /// Unrecognized entries are ignored rather than rejected — a client is free to offer versions
    /// and unrelated sub-protocols we have never heard of.
    /// </remarks>
    public static RelayProtocolVersion? Negotiate(IEnumerable<string> offered)
    {
        ArgumentNullException.ThrowIfNull(offered);

        RelayProtocolVersion? best = null;
        foreach (var name in offered)
        {
            if (TryParseVersion(name.Trim(), out var version) && (best is null || version > best))
            {
                best = version;
            }
        }

        return best;
    }

    /// <summary>The message a client signs to prove it holds the key for the identity it claims.</summary>
    public static byte[] ChallengeMessageToSign(ReadOnlySpan<byte> challenge) =>
        Blake3.DeriveKey(ChallengeSignatureContext, challenge);

    /// <summary>Converts a relay's http(s) url into the ws(s) url of its relaying endpoint.</summary>
    public static Uri ToWebSocketUri(RelayUrl relayUrl)
    {
        ArgumentNullException.ThrowIfNull(relayUrl);

        // The trailing dot of a fully-qualified name is dropped here rather than at construction:
        // the url has to keep it to encode the way iroh encodes it, but Windows certificate
        // verification rejects the name mismatch it causes (n0-computer/iroh#4448).
        var builder = new UriBuilder(relayUrl.Uri)
        {
            Scheme = relayUrl.IsSecure ? "wss" : "ws",
            Host = relayUrl.TlsHost,
            Path = RelayPath,
        };

        return builder.Uri;
    }
}

/// <summary>
/// One or several datagrams travelling through a relay in a single frame.
/// </summary>
/// <remarks>
/// A batch is a run of equally sized datagrams, all but possibly the last exactly
/// <see cref="SegmentSize"/> bytes long — the same shape a UDP socket's segmentation offload takes.
/// </remarks>
/// <param name="Ecn">
/// The explicit congestion notification bits, forwarded unchanged. A relay has no reason to look at
/// them and iroh only ever writes the four values RFC 3168 defines.
/// </param>
/// <param name="SegmentSize">The size of each datagram in a batch, or 0 when this is a single datagram.</param>
/// <param name="Contents">The datagram bytes, concatenated.</param>
public readonly record struct RelayDatagrams(byte Ecn, ushort SegmentSize, ReadOnlyMemory<byte> Contents)
{
    /// <summary>Wraps a single datagram with no ECN marking.</summary>
    public RelayDatagrams(ReadOnlyMemory<byte> contents)
        : this(0, 0, contents)
    {
    }

    /// <summary>Whether this frame carries a batch, which is what selects the batch frame type.</summary>
    public bool IsBatch => SegmentSize != 0;

    /// <summary>Bytes this occupies inside a datagram frame.</summary>
    public int EncodedLength => 1 + (IsBatch ? 2 : 0) + Contents.Length;
}

/// <summary>A decoded relay frame, other than the four handshake frames.</summary>
/// <param name="Type">The frame type.</param>
/// <param name="EndpointId">
/// The destination for a client-to-relay datagram, the source for a relay-to-client one, and the
/// departed endpoint for <see cref="RelayFrameType.EndpointGone"/>.
/// </param>
/// <param name="Datagrams">The payload of a datagram frame.</param>
/// <param name="PingPayload">The 8 bytes of a ping or pong.</param>
/// <param name="Status">The state reported by a <see cref="RelayFrameType.Status"/> frame.</param>
/// <param name="Problem">The text of a v1 <see cref="RelayFrameType.Health"/> frame.</param>
/// <param name="ReconnectIn">How long to wait before reconnecting, for a restart notice.</param>
/// <param name="TryFor">How long to keep retrying, for a restart notice.</param>
public readonly record struct RelayFrame(
    RelayFrameType Type,
    EndpointId EndpointId,
    RelayDatagrams Datagrams,
    ReadOnlyMemory<byte> PingPayload,
    RelayStatus Status,
    string? Problem,
    TimeSpan ReconnectIn,
    TimeSpan TryFor)
{
    /// <summary>Encodes datagrams a client is asking the relay to forward to <paramref name="destination"/>.</summary>
    public static byte[] EncodeClientToRelayDatagrams(EndpointId destination, RelayDatagrams datagrams) =>
        EncodeDatagrams(
            datagrams.IsBatch ? RelayFrameType.ClientToRelayDatagramBatch : RelayFrameType.ClientToRelayDatagram,
            destination,
            datagrams);

    /// <summary>Encodes datagrams the relay is delivering, sent by <paramref name="source"/>.</summary>
    public static byte[] EncodeRelayToClientDatagrams(EndpointId source, RelayDatagrams datagrams) =>
        EncodeDatagrams(
            datagrams.IsBatch ? RelayFrameType.RelayToClientDatagramBatch : RelayFrameType.RelayToClientDatagram,
            source,
            datagrams);

    /// <summary>Encodes a notification that <paramref name="endpointId"/> has left the relay.</summary>
    public static byte[] EncodeEndpointGone(EndpointId endpointId)
    {
        var frame = Allocate(RelayFrameType.EndpointGone, EndpointId.Size, out var body);
        endpointId.Span.CopyTo(body);
        return frame;
    }

    /// <summary>Encodes a ping or a pong.</summary>
    /// <exception cref="ArgumentException"><paramref name="payload"/> is not 8 bytes.</exception>
    public static byte[] EncodePing(RelayFrameType type, ReadOnlySpan<byte> payload)
    {
        if (type is not (RelayFrameType.Ping or RelayFrameType.Pong))
        {
            throw new ArgumentOutOfRangeException(nameof(type), type, "Not a ping frame.");
        }

        if (payload.Length != RelayProtocol.PingPayloadSize)
        {
            throw new ArgumentException(
                $"A ping payload is exactly {RelayProtocol.PingPayloadSize} bytes, got {payload.Length}.",
                nameof(payload));
        }

        var frame = Allocate(type, RelayProtocol.PingPayloadSize, out var body);
        payload.CopyTo(body);
        return frame;
    }

    /// <summary>Encodes a connection health state, for a client that negotiated v2.</summary>
    public static byte[] EncodeStatus(RelayStatus status)
    {
        var frame = Allocate(RelayFrameType.Status, 1, out var body);
        body[0] = (byte)status;
        return frame;
    }

    /// <summary>Encodes a health problem, for a client that negotiated v1.</summary>
    public static byte[] EncodeHealth(string problem)
    {
        ArgumentNullException.ThrowIfNull(problem);

        var text = System.Text.Encoding.UTF8.GetBytes(problem);
        var frame = Allocate(RelayFrameType.Health, text.Length, out var body);
        text.AsSpan().CopyTo(body);
        return frame;
    }

    /// <summary>Encodes a restart notice.</summary>
    public static byte[] EncodeRestarting(TimeSpan reconnectIn, TimeSpan tryFor)
    {
        var frame = Allocate(RelayFrameType.Restarting, 8, out var body);
        BinaryPrimitives.WriteUInt32BigEndian(body, (uint)reconnectIn.TotalMilliseconds);
        BinaryPrimitives.WriteUInt32BigEndian(body[4..], (uint)tryFor.TotalMilliseconds);
        return frame;
    }

    /// <summary>Decodes a frame a client sent to the relay.</summary>
    /// <exception cref="IrohProtocolException">The frame is malformed, or is not one a client may send.</exception>
    public static RelayFrame DecodeFromClient(ReadOnlySpan<byte> frame)
    {
        var body = ReadFrameType(frame, out var type);

        switch (type)
        {
            case RelayFrameType.ClientToRelayDatagram:
            case RelayFrameType.ClientToRelayDatagramBatch:
                return DecodeDatagrams(type, body, type == RelayFrameType.ClientToRelayDatagramBatch);

            case RelayFrameType.Ping:
            case RelayFrameType.Pong:
                return new RelayFrame { Type = type, PingPayload = ReadPingPayload(body) };

            default:
                throw new IrohProtocolException($"A client may not send a {type} frame.");
        }
    }

    /// <summary>Decodes a frame the relay sent to a client, for the negotiated <paramref name="version"/>.</summary>
    /// <exception cref="IrohProtocolException">
    /// The frame is malformed, is not one a relay may send, or is one the negotiated version removed.
    /// </exception>
    public static RelayFrame DecodeFromRelay(ReadOnlySpan<byte> frame, RelayProtocolVersion version)
    {
        var body = ReadFrameType(frame, out var type);

        switch (type)
        {
            case RelayFrameType.RelayToClientDatagram:
            case RelayFrameType.RelayToClientDatagramBatch:
                return DecodeDatagrams(type, body, type == RelayFrameType.RelayToClientDatagramBatch);

            case RelayFrameType.EndpointGone:
                if (body.Length != EndpointId.Size)
                {
                    throw new IrohProtocolException(
                        $"An EndpointGone frame is {EndpointId.Size} bytes, got {body.Length}.");
                }

                return new RelayFrame { Type = type, EndpointId = new EndpointId(body) };

            case RelayFrameType.Ping:
            case RelayFrameType.Pong:
                return new RelayFrame { Type = type, PingPayload = ReadPingPayload(body) };

            case RelayFrameType.Health:
                // Health was removed in v2 rather than deprecated, so accepting it on a v2
                // connection would mean accepting a frame the peer cannot have meant to send.
                RequireVersion(type, version, version == RelayProtocolVersion.V1, RelayProtocolVersion.V1);
                return new RelayFrame { Type = type, Problem = System.Text.Encoding.UTF8.GetString(body) };

            case RelayFrameType.Restarting:
                if (body.Length != 8)
                {
                    throw new IrohProtocolException($"A Restarting frame is 8 bytes, got {body.Length}.");
                }

                return new RelayFrame
                {
                    Type = type,
                    ReconnectIn = TimeSpan.FromMilliseconds(BinaryPrimitives.ReadUInt32BigEndian(body)),
                    TryFor = TimeSpan.FromMilliseconds(BinaryPrimitives.ReadUInt32BigEndian(body[4..])),
                };

            case RelayFrameType.Status:
                RequireVersion(type, version, version >= RelayProtocolVersion.V2, RelayProtocolVersion.V2);
                if (body.Length < 1)
                {
                    throw new IrohProtocolException("A Status frame carries at least one byte.");
                }

                return new RelayFrame { Type = type, Status = (RelayStatus)body[0] };

            default:
                throw new IrohProtocolException($"A relay may not send a {type} frame.");
        }
    }

    private static byte[] EncodeDatagrams(RelayFrameType type, EndpointId peer, RelayDatagrams datagrams)
    {
        var frame = Allocate(type, EndpointId.Size + datagrams.EncodedLength, out var body);

        peer.Span.CopyTo(body);
        body = body[EndpointId.Size..];

        body[0] = datagrams.Ecn;
        body = body[1..];

        if (datagrams.IsBatch)
        {
            BinaryPrimitives.WriteUInt16BigEndian(body, datagrams.SegmentSize);
            body = body[2..];
        }

        datagrams.Contents.Span.CopyTo(body);
        return frame;
    }

    private static RelayFrame DecodeDatagrams(RelayFrameType type, ReadOnlySpan<byte> body, bool isBatch)
    {
        // A frame carrying only its type used to be enough to make the endpoint id slice panic
        // upstream, so the length is checked before anything is sliced off.
        if (body.Length < EndpointId.Size)
        {
            throw new IrohProtocolException(
                $"A datagram frame carries a {EndpointId.Size} byte identity, {body.Length} bytes remain.");
        }

        var peer = new EndpointId(body[..EndpointId.Size]);
        var rest = body[EndpointId.Size..];

        if (rest.Length < (isBatch ? 3 : 1))
        {
            throw new IrohProtocolException($"A {type} frame is truncated after its identity.");
        }

        var ecn = rest[0];
        rest = rest[1..];

        ushort segmentSize = 0;
        if (isBatch)
        {
            segmentSize = BinaryPrimitives.ReadUInt16BigEndian(rest);
            rest = rest[2..];
        }

        return new RelayFrame
        {
            Type = type,
            EndpointId = peer,
            Datagrams = new RelayDatagrams(ecn, segmentSize, rest.ToArray()),
        };
    }

    private static byte[] Allocate(RelayFrameType type, int bodyLength, out Span<byte> body)
    {
        var typeLength = QuicVarInt.EncodedLength((uint)type);
        var frame = new byte[typeLength + bodyLength];
        QuicVarInt.Write(frame, (uint)type);
        body = frame.AsSpan(typeLength);
        return frame;
    }

    private static ReadOnlySpan<byte> ReadFrameType(ReadOnlySpan<byte> frame, out RelayFrameType type)
    {
        var tag = QuicVarInt.Read(frame, out var read);
        if (tag > uint.MaxValue || !Enum.IsDefined((RelayFrameType)tag))
        {
            throw new IrohProtocolException($"Unknown relay frame type {tag}.");
        }

        type = (RelayFrameType)tag;

        var body = frame[read..];
        if (body.Length > RelayProtocol.MaxPacketSize)
        {
            throw new IrohProtocolException(
                $"A relay frame body of {body.Length} bytes exceeds the {RelayProtocol.MaxPacketSize} byte limit.");
        }

        return body;
    }

    private static ReadOnlyMemory<byte> ReadPingPayload(ReadOnlySpan<byte> body)
    {
        if (body.Length != RelayProtocol.PingPayloadSize)
        {
            throw new IrohProtocolException(
                $"A ping payload is exactly {RelayProtocol.PingPayloadSize} bytes, got {body.Length}.");
        }

        return body.ToArray();
    }

    private static void RequireVersion(
        RelayFrameType type,
        RelayProtocolVersion negotiated,
        bool allowed,
        RelayProtocolVersion required)
    {
        if (!allowed)
        {
            throw new IrohProtocolException(
                $"A {type} frame belongs to {RelayProtocol.ToVersionString(required)}, but this connection " +
                $"negotiated {RelayProtocol.ToVersionString(negotiated)}.");
        }
    }
}
