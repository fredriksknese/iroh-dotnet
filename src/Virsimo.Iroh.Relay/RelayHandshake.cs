using Virsimo.Iroh.Base;
using Virsimo.Iroh.Base.Coding;

namespace Virsimo.Iroh.Relay;

/// <summary>A decoded handshake frame.</summary>
/// <param name="Type">Which of the four handshake frames this is.</param>
/// <param name="EndpointId">The client's identity, for a <see cref="RelayFrameType.ClientAuth"/> frame.</param>
/// <param name="Payload">
/// The 16 challenge bytes of a <see cref="RelayFrameType.ServerChallenge"/>, or the 64 signature
/// bytes of a <see cref="RelayFrameType.ClientAuth"/>.
/// </param>
/// <param name="Reason">Why the relay refused, for a <see cref="RelayFrameType.ServerDeniesAuth"/> frame.</param>
public readonly record struct RelayHandshakeFrame(
    RelayFrameType Type,
    EndpointId EndpointId,
    ReadOnlyMemory<byte> Payload,
    string? Reason);

/// <summary>
/// The handshake that tells a relay who a client is and proves it.
/// </summary>
/// <remarks>
/// <para>
/// A handshake frame is a QUIC varint frame type followed by a postcard body, which is the only
/// place in the relay protocol postcard appears — the relaying frames that follow are fixed-layout.
/// The distinction between a postcard <c>[u8; N]</c> and a <c>serde_bytes</c> field decides two of
/// these four frames: a fixed array is written as N raw bytes, while a <c>serde_bytes</c> field is
/// written as a length then the bytes. So a challenge is 16 bare bytes and a signature is
/// <c>0x40</c> then 64 bytes.
/// </para>
/// <para>
/// A client may skip this round trip entirely by sending an
/// <see cref="RelayProtocol.ClientAuthHeader"/> header holding a signature over exported TLS keying
/// material. That path is not implemented here, which is allowed: the relay simply issues a
/// challenge, and iroh's client falls back to answering it.
/// </para>
/// </remarks>
public static class RelayHandshake
{
    private const int SignatureSize = 64;

    /// <summary>Encodes the challenge a relay sends first.</summary>
    /// <exception cref="ArgumentException"><paramref name="challenge"/> is not 16 bytes.</exception>
    public static byte[] EncodeServerChallenge(ReadOnlySpan<byte> challenge)
    {
        if (challenge.Length != RelayProtocol.ChallengeSize)
        {
            throw new ArgumentException(
                $"A challenge is {RelayProtocol.ChallengeSize} bytes, got {challenge.Length}.",
                nameof(challenge));
        }

        var writer = new PostcardWriter(RelayProtocol.ChallengeSize + 1);
        WriteFrameType(writer, RelayFrameType.ServerChallenge);

        // A [u8; 16], so the bytes go on the wire bare.
        writer.WriteRawBytes(challenge);
        return writer.ToArray();
    }

    /// <summary>Encodes the client's answer: its identity and its signature over the challenge.</summary>
    /// <exception cref="ArgumentException"><paramref name="signature"/> is not 64 bytes.</exception>
    public static byte[] EncodeClientAuth(EndpointId endpointId, ReadOnlySpan<byte> signature)
    {
        if (signature.Length != SignatureSize)
        {
            throw new ArgumentException(
                $"An Ed25519 signature is {SignatureSize} bytes, got {signature.Length}.",
                nameof(signature));
        }

        var writer = new PostcardWriter(EndpointId.Size + SignatureSize + 2);
        WriteFrameType(writer, RelayFrameType.ClientAuth);
        writer.WriteEndpointId(endpointId);

        // serde_bytes, unlike the challenge's fixed array, so this one is length-prefixed.
        writer.WriteByteString(signature);
        return writer.ToArray();
    }

    /// <summary>Encodes the relay's acceptance, which carries nothing at all.</summary>
    public static byte[] EncodeServerConfirmsAuth()
    {
        var writer = new PostcardWriter(1);
        WriteFrameType(writer, RelayFrameType.ServerConfirmsAuth);
        return writer.ToArray();
    }

    /// <summary>Encodes the relay's refusal.</summary>
    public static byte[] EncodeServerDeniesAuth(string reason)
    {
        ArgumentNullException.ThrowIfNull(reason);

        var writer = new PostcardWriter(reason.Length + 8);
        WriteFrameType(writer, RelayFrameType.ServerDeniesAuth);
        writer.WriteString(reason);
        return writer.ToArray();
    }

    /// <summary>Decodes any of the four handshake frames.</summary>
    /// <exception cref="IrohProtocolException">The frame is malformed, or is not a handshake frame.</exception>
    public static RelayHandshakeFrame Decode(ReadOnlySpan<byte> frame)
    {
        var tag = QuicVarInt.Read(frame, out var read);
        var reader = new PostcardReader(frame[read..]);

        switch (tag)
        {
            case (uint)RelayFrameType.ServerChallenge:
            {
                var challenge = reader.ReadRawBytes(RelayProtocol.ChallengeSize).ToArray();
                reader.EnsureFullyConsumed();
                return new RelayHandshakeFrame(RelayFrameType.ServerChallenge, default, challenge, null);
            }

            case (uint)RelayFrameType.ClientAuth:
            {
                var endpointId = reader.ReadEndpointId();
                var signature = reader.ReadByteString().ToArray();
                reader.EnsureFullyConsumed();
                if (signature.Length != SignatureSize)
                {
                    throw new IrohProtocolException(
                        $"A ClientAuth signature is {SignatureSize} bytes, got {signature.Length}.");
                }

                return new RelayHandshakeFrame(RelayFrameType.ClientAuth, endpointId, signature, null);
            }

            case (uint)RelayFrameType.ServerConfirmsAuth:
                reader.EnsureFullyConsumed();
                return new RelayHandshakeFrame(
                    RelayFrameType.ServerConfirmsAuth,
                    default,
                    ReadOnlyMemory<byte>.Empty,
                    null);

            case (uint)RelayFrameType.ServerDeniesAuth:
            {
                var reason = reader.ReadString();
                reader.EnsureFullyConsumed();
                return new RelayHandshakeFrame(
                    RelayFrameType.ServerDeniesAuth,
                    default,
                    ReadOnlyMemory<byte>.Empty,
                    reason);
            }

            default:
                throw new IrohProtocolException($"Frame type {tag} is not part of the relay handshake.");
        }
    }

    /// <summary>Signs a challenge the way a relay expects.</summary>
    public static byte[] SignChallenge(SecretKey secretKey, ReadOnlySpan<byte> challenge)
    {
        ArgumentNullException.ThrowIfNull(secretKey);
        return secretKey.Sign(RelayProtocol.ChallengeMessageToSign(challenge));
    }

    /// <summary>Checks that <paramref name="endpointId"/> really signed <paramref name="challenge"/>.</summary>
    public static bool VerifyChallenge(
        EndpointId endpointId,
        ReadOnlySpan<byte> challenge,
        ReadOnlySpan<byte> signature) =>
        Ed25519SignatureScheme.Instance.Verify(
            endpointId.Span,
            RelayProtocol.ChallengeMessageToSign(challenge),
            signature);

    private static void WriteFrameType(PostcardWriter writer, RelayFrameType type)
    {
        Span<byte> encoded = stackalloc byte[8];
        var length = QuicVarInt.Write(encoded, (uint)type);
        writer.WriteRawBytes(encoded[..length]);
    }
}
