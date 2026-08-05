using System.Net;
using Virsimo.Iroh.Base;
using Virsimo.Iroh.Base.Coding;

namespace Virsimo.Iroh.Relay;

/// <summary>The frame types carried over a relay connection.</summary>
public enum RelayFrameType : byte
{
    /// <summary>Server → client, first frame: a random challenge to sign.</summary>
    ServerChallenge = 1,

    /// <summary>Client → server: identity plus a signature over the challenge.</summary>
    ClientInfo = 2,

    /// <summary>Server → client: the connection is authenticated and usable.</summary>
    ServerInfo = 3,

    /// <summary>Client → server: forward this payload to another endpoint.</summary>
    SendPacket = 4,

    /// <summary>Server → client: a payload from another endpoint.</summary>
    RecvPacket = 5,

    /// <summary>Liveness probe, either direction.</summary>
    Ping = 6,

    /// <summary>Reply to <see cref="Ping"/>.</summary>
    Pong = 7,

    /// <summary>Server → client: an endpoint you were talking to has disconnected.</summary>
    EndpointGone = 8,

    /// <summary>
    /// Server → client: an out-of-band condition. New <see cref="RelayStatusCode"/> values can be
    /// added without a protocol version bump, which is what upstream needed to report rate
    /// limiting to clients (n0-computer/iroh#4454).
    /// </summary>
    Status = 9,
}

/// <summary>Conditions a relay can report to a client through a <see cref="RelayFrameType.Status"/> frame.</summary>
public enum RelayStatusCode
{
    /// <summary>Unrecognized code; clients log the accompanying message and carry on.</summary>
    Unknown = 0,

    /// <summary>The client's outbound traffic is being throttled by the relay.</summary>
    RateLimited = 1,

    /// <summary>The relay refused the connection.</summary>
    Rejected = 2,

    /// <summary>The relay is shutting down.</summary>
    GoingAway = 3,
}

/// <summary>Constants shared by the relay client and server.</summary>
public static class RelayProtocol
{
    /// <summary>The protocol version this build speaks.</summary>
    public const int Version = 1;

    /// <summary>The path a relay serves its websocket endpoint on.</summary>
    public const string RelayPath = "/relay";

    /// <summary>The path a client can GET to learn how the relay sees its address.</summary>
    public const string ProbePath = "/probe";

    /// <summary>Largest payload a relay will forward in one packet.</summary>
    public const int MaxPacketSize = 64 * 1024;

    /// <summary>Bytes of challenge the server sends.</summary>
    public const int ChallengeSize = 32;

    /// <summary>
    /// Domain separator for the authentication signature, so a relay cannot trick a client into
    /// producing a signature that means something elsewhere.
    /// </summary>
    public static ReadOnlySpan<byte> AuthContext => "iroh-dotnet/relay-auth/1"u8;

    /// <summary>Builds the message a client signs to prove its identity.</summary>
    public static byte[] BuildAuthMessage(ReadOnlySpan<byte> challenge)
    {
        var message = new byte[AuthContext.Length + challenge.Length];
        AuthContext.CopyTo(message);
        challenge.CopyTo(message.AsSpan(AuthContext.Length));
        return message;
    }

    /// <summary>Converts a relay's http(s) url into the ws(s) url of its websocket endpoint.</summary>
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

/// <summary>A decoded relay frame.</summary>
public readonly record struct RelayFrame(
    RelayFrameType Type,
    EndpointId EndpointId,
    ReadOnlyMemory<byte> Payload,
    IPEndPoint? ObservedAddress,
    RelayStatusCode StatusCode,
    string? Message)
{
    /// <summary>Encodes a server challenge.</summary>
    public static byte[] EncodeServerChallenge(ReadOnlySpan<byte> challenge)
    {
        var writer = new BufferWriter(48);
        writer.WriteByte((byte)RelayFrameType.ServerChallenge);
        writer.WriteVarInt(RelayProtocol.Version);
        writer.WriteByteString(challenge);
        return writer.ToArray();
    }

    /// <summary>Encodes a client's authentication response.</summary>
    public static byte[] EncodeClientInfo(EndpointId endpointId, ReadOnlySpan<byte> signature)
    {
        var writer = new BufferWriter(128);
        writer.WriteByte((byte)RelayFrameType.ClientInfo);
        writer.WriteVarInt(RelayProtocol.Version);
        writer.WriteEndpointId(endpointId);
        writer.WriteByteString(signature);
        return writer.ToArray();
    }

    /// <summary>Encodes the server's acknowledgement, carrying the client's observed address.</summary>
    public static byte[] EncodeServerInfo(IPEndPoint observedAddress)
    {
        ArgumentNullException.ThrowIfNull(observedAddress);

        var writer = new BufferWriter(32);
        writer.WriteByte((byte)RelayFrameType.ServerInfo);
        writer.WriteIPEndPoint(observedAddress);
        writer.WriteVarInt(RelayProtocol.MaxPacketSize);
        return writer.ToArray();
    }

    /// <summary>Encodes a packet to forward, or one being delivered.</summary>
    public static byte[] EncodePacket(RelayFrameType type, EndpointId peer, ReadOnlySpan<byte> payload)
    {
        if (type is not (RelayFrameType.SendPacket or RelayFrameType.RecvPacket))
        {
            throw new ArgumentOutOfRangeException(nameof(type), type, "Not a packet frame.");
        }

        var writer = new BufferWriter(payload.Length + 40);
        writer.WriteByte((byte)type);
        writer.WriteEndpointId(peer);
        writer.WriteByteString(payload);
        return writer.ToArray();
    }

    /// <summary>Encodes a ping or pong.</summary>
    public static byte[] EncodePing(RelayFrameType type, ReadOnlySpan<byte> data)
    {
        var writer = new BufferWriter(16);
        writer.WriteByte((byte)type);
        writer.WriteByteString(data);
        return writer.ToArray();
    }

    /// <summary>Encodes a disconnect notification.</summary>
    public static byte[] EncodeEndpointGone(EndpointId endpointId)
    {
        var writer = new BufferWriter(40);
        writer.WriteByte((byte)RelayFrameType.EndpointGone);
        writer.WriteEndpointId(endpointId);
        return writer.ToArray();
    }

    /// <summary>Encodes a status report.</summary>
    public static byte[] EncodeStatus(RelayStatusCode code, string message)
    {
        ArgumentNullException.ThrowIfNull(message);

        var writer = new BufferWriter(64);
        writer.WriteByte((byte)RelayFrameType.Status);
        writer.WriteVarInt((ulong)code);
        writer.WriteString(message);
        return writer.ToArray();
    }

    /// <summary>Decodes any frame.</summary>
    /// <exception cref="IrohProtocolException">The frame is malformed or unknown.</exception>
    public static RelayFrame Decode(ReadOnlySpan<byte> frame)
    {
        var reader = new BufferReader(frame);
        var type = (RelayFrameType)reader.ReadByte();

        switch (type)
        {
            case RelayFrameType.ServerChallenge:
            {
                var version = reader.ReadVarInt();
                RequireVersion(version);
                return new RelayFrame(type, default, reader.ReadByteString().ToArray(), null, default, null);
            }

            case RelayFrameType.ClientInfo:
            {
                var version = reader.ReadVarInt();
                RequireVersion(version);
                var endpointId = reader.ReadEndpointId();
                return new RelayFrame(type, endpointId, reader.ReadByteString().ToArray(), null, default, null);
            }

            case RelayFrameType.ServerInfo:
            {
                var observed = reader.ReadIPEndPoint();
                reader.ReadVarInt();
                return new RelayFrame(type, default, ReadOnlyMemory<byte>.Empty, observed, default, null);
            }

            case RelayFrameType.SendPacket:
            case RelayFrameType.RecvPacket:
            {
                var peer = reader.ReadEndpointId();
                var payload = reader.ReadByteString();
                if (payload.Length > RelayProtocol.MaxPacketSize)
                {
                    throw new IrohProtocolException(
                        $"Packet of {payload.Length} bytes exceeds the {RelayProtocol.MaxPacketSize} byte limit.");
                }

                return new RelayFrame(type, peer, payload.ToArray(), null, default, null);
            }

            case RelayFrameType.Ping:
            case RelayFrameType.Pong:
                return new RelayFrame(type, default, reader.ReadByteString().ToArray(), null, default, null);

            case RelayFrameType.EndpointGone:
                return new RelayFrame(type, reader.ReadEndpointId(), ReadOnlyMemory<byte>.Empty, null, default, null);

            case RelayFrameType.Status:
            {
                var code = (RelayStatusCode)reader.ReadVarInt();
                var message = reader.ReadString();
                return new RelayFrame(type, default, ReadOnlyMemory<byte>.Empty, null, code, message);
            }

            default:
                throw new IrohProtocolException($"Unknown relay frame type {(byte)type}.");
        }
    }

    private static void RequireVersion(ulong version)
    {
        if (version != RelayProtocol.Version)
        {
            throw new IrohProtocolException(
                $"Relay protocol version {version} is not supported; this build speaks version " +
                $"{RelayProtocol.Version}.");
        }
    }
}
