using Virsimo.Iroh.Base;
using Virsimo.Iroh.Base.Coding;

namespace Virsimo.Iroh.Gossip.Proto;

/// <summary>A message exchanged between gossip peers.</summary>
public abstract record GossipMessage
{
    private enum Kind : byte
    {
        Join = 1,
        ForwardJoin = 2,
        Neighbor = 3,
        Disconnect = 4,
        Shuffle = 5,
        ShuffleReply = 6,
        Gossip = 7,
        IHave = 8,
        Graft = 9,
        Prune = 10,
    }

    /// <summary>Asks a peer to take this node into its active view.</summary>
    public sealed record JoinMessage(int Ttl) : GossipMessage;

    /// <summary>Passes a newcomer along so it does not attach to one peer only.</summary>
    public sealed record ForwardJoinMessage(EndpointId Peer, int Ttl) : GossipMessage;

    /// <summary>Accepts a peer into the active view.</summary>
    public sealed record NeighborMessage(EndpointId Peer) : GossipMessage;

    /// <summary>Drops a peer from the active view.</summary>
    public sealed record DisconnectMessage : GossipMessage;

    /// <summary>Offers a sample of known peers.</summary>
    public sealed record ShuffleMessage(EndpointId Origin, IReadOnlyList<EndpointId> Peers) : GossipMessage;

    /// <summary>Answers a shuffle with a sample of our own.</summary>
    public sealed record ShuffleReplyMessage(IReadOnlyList<EndpointId> Peers) : GossipMessage;

    /// <summary>A broadcast payload, pushed eagerly.</summary>
    public sealed record GossipData(ReadOnlyMemory<byte> Payload, int Round) : GossipMessage;

    /// <summary>Announces messages this node holds, pushed lazily.</summary>
    public sealed record IHaveMessage(IReadOnlyList<Hash32> MessageIds) : GossipMessage;

    /// <summary>Asks for a message announced by <see cref="IHaveMessage"/>.</summary>
    public sealed record GraftMessage(Hash32 MessageId) : GossipMessage;

    /// <summary>Moves a link off the eager-push tree.</summary>
    public sealed record PruneMessage : GossipMessage;

    /// <summary>Creates a join.</summary>
    public static GossipMessage Join(int ttl) => new JoinMessage(ttl);

    /// <summary>Creates a forward-join.</summary>
    public static GossipMessage ForwardJoin(EndpointId peer, int ttl) => new ForwardJoinMessage(peer, ttl);

    /// <summary>Creates a neighbour acceptance.</summary>
    public static GossipMessage Neighbor(EndpointId peer) => new NeighborMessage(peer);

    /// <summary>Creates a disconnect.</summary>
    public static GossipMessage Disconnect() => new DisconnectMessage();

    /// <summary>Creates a shuffle.</summary>
    public static GossipMessage Shuffle(EndpointId origin, IReadOnlyList<EndpointId> peers) =>
        new ShuffleMessage(origin, peers);

    /// <summary>Creates a shuffle reply.</summary>
    public static GossipMessage ShuffleReply(IReadOnlyList<EndpointId> peers) => new ShuffleReplyMessage(peers);

    /// <summary>Creates a broadcast.</summary>
    public static GossipMessage Gossip(ReadOnlyMemory<byte> payload, int round) => new GossipData(payload, round);

    /// <summary>Creates a lazy announcement.</summary>
    public static GossipMessage IHave(IReadOnlyList<Hash32> messageIds) => new IHaveMessage(messageIds);

    /// <summary>Creates a graft.</summary>
    public static GossipMessage Graft(Hash32 messageId) => new GraftMessage(messageId);

    /// <summary>Creates a prune.</summary>
    public static GossipMessage Prune() => new PruneMessage();

    /// <summary>Serializes the message.</summary>
    public byte[] Encode()
    {
        var writer = new BufferWriter(128);

        switch (this)
        {
            case JoinMessage join:
                writer.WriteByte((byte)Kind.Join);
                writer.WriteVarInt((ulong)Math.Max(0, join.Ttl));
                break;

            case ForwardJoinMessage forwardJoin:
                writer.WriteByte((byte)Kind.ForwardJoin);
                writer.WriteEndpointId(forwardJoin.Peer);
                writer.WriteVarInt((ulong)Math.Max(0, forwardJoin.Ttl));
                break;

            case NeighborMessage neighbor:
                writer.WriteByte((byte)Kind.Neighbor);
                writer.WriteEndpointId(neighbor.Peer);
                break;

            case DisconnectMessage:
                writer.WriteByte((byte)Kind.Disconnect);
                break;

            case ShuffleMessage shuffle:
                writer.WriteByte((byte)Kind.Shuffle);
                writer.WriteEndpointId(shuffle.Origin);
                WritePeers(writer, shuffle.Peers);
                break;

            case ShuffleReplyMessage reply:
                writer.WriteByte((byte)Kind.ShuffleReply);
                WritePeers(writer, reply.Peers);
                break;

            case GossipData data:
                writer.WriteByte((byte)Kind.Gossip);
                writer.WriteVarInt((ulong)Math.Max(0, data.Round));
                writer.WriteByteString(data.Payload.Span);
                break;

            case IHaveMessage iHave:
                writer.WriteByte((byte)Kind.IHave);
                writer.WriteVarInt((ulong)iHave.MessageIds.Count);
                foreach (var id in iHave.MessageIds)
                {
                    writer.WriteBytes(id.Span);
                }

                break;

            case GraftMessage graft:
                writer.WriteByte((byte)Kind.Graft);
                writer.WriteBytes(graft.MessageId.Span);
                break;

            case PruneMessage:
                writer.WriteByte((byte)Kind.Prune);
                break;

            default:
                throw new IrohProtocolException($"Cannot encode {GetType().Name}.");
        }

        return writer.ToArray();
    }

    /// <summary>Parses a message.</summary>
    /// <exception cref="IrohProtocolException">The message is malformed or unknown.</exception>
    public static GossipMessage Decode(ReadOnlySpan<byte> bytes)
    {
        var reader = new BufferReader(bytes);

        return (Kind)reader.ReadByte() switch
        {
            Kind.Join => new JoinMessage((int)Math.Min(reader.ReadVarInt(), 64)),
            Kind.ForwardJoin => new ForwardJoinMessage(
                reader.ReadEndpointId(),
                (int)Math.Min(reader.ReadVarInt(), 64)),
            Kind.Neighbor => new NeighborMessage(reader.ReadEndpointId()),
            Kind.Disconnect => new DisconnectMessage(),
            Kind.Shuffle => new ShuffleMessage(reader.ReadEndpointId(), ReadPeers(ref reader)),
            Kind.ShuffleReply => new ShuffleReplyMessage(ReadPeers(ref reader)),
            Kind.Gossip => new GossipData(
                ReadPayload(ref reader, out var round),
                round),
            Kind.IHave => new IHaveMessage(ReadIds(ref reader)),
            Kind.Graft => new GraftMessage(new Hash32(reader.ReadBytes(32))),
            Kind.Prune => new PruneMessage(),
            var unknown => throw new IrohProtocolException($"Unknown gossip message kind {(byte)unknown}."),
        };
    }

    private static void WritePeers(BufferWriter writer, IReadOnlyList<EndpointId> peers)
    {
        writer.WriteVarInt((ulong)peers.Count);
        foreach (var peer in peers)
        {
            writer.WriteEndpointId(peer);
        }
    }

    private static IReadOnlyList<EndpointId> ReadPeers(ref BufferReader reader)
    {
        var count = reader.ReadVarInt();
        if (count > 256)
        {
            throw new IrohProtocolException($"A gossip message may not carry {count} peers.");
        }

        var peers = new List<EndpointId>((int)count);
        for (ulong i = 0; i < count; i++)
        {
            peers.Add(reader.ReadEndpointId());
        }

        return peers;
    }

    private static IReadOnlyList<Hash32> ReadIds(ref BufferReader reader)
    {
        var count = reader.ReadVarInt();
        if (count > 1024)
        {
            throw new IrohProtocolException($"A gossip message may not carry {count} message ids.");
        }

        var ids = new List<Hash32>((int)count);
        for (ulong i = 0; i < count; i++)
        {
            ids.Add(new Hash32(reader.ReadBytes(32)));
        }

        return ids;
    }

    private static ReadOnlyMemory<byte> ReadPayload(ref BufferReader reader, out int round)
    {
        round = (int)Math.Min(reader.ReadVarInt(), int.MaxValue);
        return reader.ReadByteString().ToArray();
    }
}
