using Virsimo.Iroh.Base;
using Virsimo.Iroh.Base.Coding;

namespace Virsimo.Iroh.Gossip.Proto;

/// <summary>
/// Opaque bytes a peer publishes about itself, so others can reach it.
/// </summary>
/// <remarks>
/// iroh puts a signed <c>EndpointAddr</c> in here. It is carried through untouched rather than
/// interpreted, which is what lets a peer learn addresses for someone it has only heard about.
/// </remarks>
public readonly record struct PeerData(ReadOnlyMemory<byte> Bytes)
{
    /// <summary>Whether there is anything here.</summary>
    public bool IsEmpty => Bytes.IsEmpty;
}

/// <summary>A peer, and whatever it published about itself.</summary>
public readonly record struct PeerInfo(EndpointId Id, PeerData? Data)
{
    /// <summary>Creates an entry carrying no data.</summary>
    public static PeerInfo Of(EndpointId id) => new(id, null);
}

/// <summary>Whether a neighbour request may be refused.</summary>
public enum Priority
{
    /// <summary>The sender has no active peers, so the request cannot be denied.</summary>
    High = 0,

    /// <summary>The request may be denied.</summary>
    Low = 1,
}

/// <summary>How far a broadcast is meant to travel.</summary>
public abstract record DeliveryScope
{
    private DeliveryScope()
    {
    }

    /// <summary>Delivered across the swarm, having travelled <paramref name="Round"/> hops.</summary>
    public sealed record Swarm(int Round) : DeliveryScope;

    /// <summary>Delivered to direct neighbours only.</summary>
    public sealed record Neighbors : DeliveryScope;

    /// <summary>Whether the message came straight from whoever published it.</summary>
    public bool IsDirect => this is Neighbors or Swarm { Round: 0 };

    internal void Write(PostcardWriter writer)
    {
        switch (this)
        {
            case Swarm swarm:
                writer.WriteVariant(0);
                writer.WriteVarUInt((ushort)swarm.Round);
                break;

            case Neighbors:
                writer.WriteVariant(1);
                break;

            default:
                throw new IrohProtocolException($"Cannot encode {GetType().Name}.");
        }
    }

    internal static DeliveryScope Read(ref PostcardReader reader) => reader.ReadVariant() switch
    {
        0 => new Swarm((int)reader.ReadVarUInt(16)),
        1 => new Neighbors(),
        var other => throw new IrohProtocolException($"Unknown delivery scope {other}."),
    };
}

/// <summary>
/// A message exchanged between gossip peers, in iroh's wire shape.
/// </summary>
/// <remarks>
/// <para>
/// Two protocols share one envelope: HyParView keeps the membership overlay healthy and Plumtree
/// broadcasts over it. iroh encodes both as one postcard enum, so the variant numbering here is
/// part of the format.
/// </para>
/// <para>
/// A message on the wire is always wrapped in a <see cref="GossipFrame"/>, which names the topic it
/// belongs to — one connection carries every topic two peers share.
/// </para>
/// </remarks>
public abstract record GossipMessage
{
    private GossipMessage()
    {
    }

    /// <summary>Asks a peer to take this node into its active view.</summary>
    public sealed record JoinMessage(PeerData? Data) : GossipMessage;

    /// <summary>Passes a newcomer along so it does not attach to one peer only.</summary>
    public sealed record ForwardJoinMessage(PeerInfo Peer, int Ttl) : GossipMessage;

    /// <summary>Offers a sample of known peers.</summary>
    public sealed record ShuffleMessage(EndpointId Origin, IReadOnlyList<PeerInfo> Nodes, int Ttl) : GossipMessage;

    /// <summary>Answers a shuffle with a sample of our own.</summary>
    public sealed record ShuffleReplyMessage(IReadOnlyList<PeerInfo> Nodes) : GossipMessage;

    /// <summary>Accepts a peer into the active view.</summary>
    public sealed record NeighborMessage(Priority Priority, PeerData? Data) : GossipMessage;

    /// <summary>Drops a peer from the active view.</summary>
    /// <param name="Alive">
    /// Whether the sender is still running. A peer that is merely out of room stays a candidate for
    /// the passive view; one that is shutting down does not.
    /// </param>
    /// <param name="Respond">Obsolete upstream, kept because it is on the wire.</param>
    public sealed record DisconnectMessage(bool Alive, bool Respond = false) : GossipMessage;

    /// <summary>A broadcast payload, pushed eagerly.</summary>
    public sealed record GossipData(Hash32 Id, ReadOnlyMemory<byte> Content, DeliveryScope Scope) : GossipMessage;

    /// <summary>Moves a link off the eager-push tree.</summary>
    public sealed record PruneMessage : GossipMessage;

    /// <summary>Asks for a message announced by <see cref="IHaveMessage"/>.</summary>
    public sealed record GraftMessage(Hash32? Id, int Round) : GossipMessage;

    /// <summary>Announces messages this node holds, pushed lazily.</summary>
    public sealed record IHaveMessage(IReadOnlyList<IHaveEntry> Entries) : GossipMessage;

    /// <summary>One announcement inside an <see cref="IHaveMessage"/>.</summary>
    public readonly record struct IHaveEntry(Hash32 Id, int Round);

    /// <summary>Creates a join.</summary>
    public static GossipMessage Join(PeerData? data = null) => new JoinMessage(data);

    /// <summary>Creates a forward-join.</summary>
    public static GossipMessage ForwardJoin(PeerInfo peer, int ttl) => new ForwardJoinMessage(peer, ttl);

    /// <summary>Creates a shuffle.</summary>
    public static GossipMessage Shuffle(EndpointId origin, IReadOnlyList<PeerInfo> nodes, int ttl) =>
        new ShuffleMessage(origin, nodes, ttl);

    /// <summary>Creates a shuffle reply.</summary>
    public static GossipMessage ShuffleReply(IReadOnlyList<PeerInfo> nodes) => new ShuffleReplyMessage(nodes);

    /// <summary>Creates a neighbour acceptance.</summary>
    public static GossipMessage Neighbor(Priority priority = Priority.Low, PeerData? data = null) =>
        new NeighborMessage(priority, data);

    /// <summary>Creates a disconnect.</summary>
    public static GossipMessage Disconnect(bool alive = true) => new DisconnectMessage(alive);

    /// <summary>Creates a broadcast.</summary>
    public static GossipMessage Gossip(Hash32 id, ReadOnlyMemory<byte> content, DeliveryScope scope) =>
        new GossipData(id, content, scope);

    /// <summary>Creates a prune.</summary>
    public static GossipMessage Prune() => new PruneMessage();

    /// <summary>Creates a graft.</summary>
    public static GossipMessage Graft(Hash32? id, int round) => new GraftMessage(id, round);

    /// <summary>Creates a lazy announcement.</summary>
    public static GossipMessage IHave(IReadOnlyList<IHaveEntry> entries) => new IHaveMessage(entries);

    /// <summary>Whether this is the last message a peer sends for a topic.</summary>
    public bool IsDisconnect => this is DisconnectMessage;

    /// <summary>Writes the message in postcard form.</summary>
    public void Write(PostcardWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);

        switch (this)
        {
            // Membership messages are variant 0 of the outer enum, then their own variant.
            case JoinMessage join:
                writer.WriteVariant(0);
                writer.WriteVariant(0);
                WritePeerData(writer, join.Data);
                break;

            case ForwardJoinMessage forwardJoin:
                writer.WriteVariant(0);
                writer.WriteVariant(1);
                WritePeerInfo(writer, forwardJoin.Peer);
                writer.WriteVarUInt((ushort)forwardJoin.Ttl);
                break;

            case ShuffleMessage shuffle:
                writer.WriteVariant(0);
                writer.WriteVariant(2);
                writer.WriteEndpointId(shuffle.Origin);
                WritePeerInfos(writer, shuffle.Nodes);
                writer.WriteVarUInt((ushort)shuffle.Ttl);
                break;

            case ShuffleReplyMessage reply:
                writer.WriteVariant(0);
                writer.WriteVariant(3);
                WritePeerInfos(writer, reply.Nodes);
                break;

            case NeighborMessage neighbor:
                writer.WriteVariant(0);
                writer.WriteVariant(4);
                writer.WriteVariant((uint)neighbor.Priority);
                WritePeerData(writer, neighbor.Data);
                break;

            case DisconnectMessage disconnect:
                writer.WriteVariant(0);
                writer.WriteVariant(5);
                writer.WriteBool(disconnect.Alive);
                writer.WriteBool(disconnect.Respond);
                break;

            // Broadcast messages are variant 1.
            case GossipData data:
                writer.WriteVariant(1);
                writer.WriteVariant(0);
                writer.WriteRawBytes(data.Id.Span);
                writer.WriteByteString(data.Content.Span);
                data.Scope.Write(writer);
                break;

            case PruneMessage:
                writer.WriteVariant(1);
                writer.WriteVariant(1);
                break;

            case GraftMessage graft:
                writer.WriteVariant(1);
                writer.WriteVariant(2);
                if (writer.WriteOption(graft.Id is not null))
                {
                    writer.WriteRawBytes(graft.Id!.Value.Span);
                }

                writer.WriteVarUInt((ushort)graft.Round);
                break;

            case IHaveMessage iHave:
                writer.WriteVariant(1);
                writer.WriteVariant(3);
                writer.WriteLength(iHave.Entries.Count);
                foreach (var entry in iHave.Entries)
                {
                    writer.WriteRawBytes(entry.Id.Span);
                    writer.WriteVarUInt((ushort)entry.Round);
                }

                break;

            default:
                throw new IrohProtocolException($"Cannot encode {GetType().Name}.");
        }
    }

    /// <summary>Reads a message in postcard form.</summary>
    /// <exception cref="IrohProtocolException">The message is malformed or of an unknown kind.</exception>
    public static GossipMessage Read(ref PostcardReader reader)
    {
        var layer = reader.ReadVariant();
        var kind = reader.ReadVariant();

        return (layer, kind) switch
        {
            (0, 0) => new JoinMessage(ReadPeerData(ref reader)),
            (0, 1) => new ForwardJoinMessage(ReadPeerInfo(ref reader), (int)reader.ReadVarUInt(16)),
            (0, 2) => ReadShuffle(ref reader),
            (0, 3) => new ShuffleReplyMessage(ReadPeerInfos(ref reader)),
            (0, 4) => new NeighborMessage(ReadPriority(ref reader), ReadPeerData(ref reader)),
            (0, 5) => new DisconnectMessage(reader.ReadBool(), reader.ReadBool()),
            (1, 0) => ReadGossip(ref reader),
            (1, 1) => new PruneMessage(),
            (1, 2) => ReadGraft(ref reader),
            (1, 3) => new IHaveMessage(ReadIHaves(ref reader)),
            _ => throw new IrohProtocolException($"Unknown gossip message {layer}/{kind}."),
        };
    }

    private static ShuffleMessage ReadShuffle(ref PostcardReader reader)
    {
        var origin = reader.ReadEndpointId();
        var nodes = ReadPeerInfos(ref reader);
        return new ShuffleMessage(origin, nodes, (int)reader.ReadVarUInt(16));
    }

    private static GossipData ReadGossip(ref PostcardReader reader)
    {
        var id = new Hash32(reader.ReadRawBytes(32));
        var content = reader.ReadByteString().ToArray();
        return new GossipData(id, content, DeliveryScope.Read(ref reader));
    }

    private static GraftMessage ReadGraft(ref PostcardReader reader)
    {
        Hash32? id = reader.ReadOption() ? new Hash32(reader.ReadRawBytes(32)) : null;
        return new GraftMessage(id, (int)reader.ReadVarUInt(16));
    }

    private static Priority ReadPriority(ref PostcardReader reader) => reader.ReadVariant() switch
    {
        0 => Priority.High,
        1 => Priority.Low,
        var other => throw new IrohProtocolException($"Unknown neighbour priority {other}."),
    };

    private static void WritePeerData(PostcardWriter writer, PeerData? data)
    {
        if (writer.WriteOption(data is not null))
        {
            writer.WriteByteString(data!.Value.Bytes.Span);
        }
    }

    private static PeerData? ReadPeerData(ref PostcardReader reader) =>
        reader.ReadOption() ? new PeerData(reader.ReadByteString().ToArray()) : null;

    private static void WritePeerInfo(PostcardWriter writer, PeerInfo peer)
    {
        writer.WriteEndpointId(peer.Id);
        WritePeerData(writer, peer.Data);
    }

    private static PeerInfo ReadPeerInfo(ref PostcardReader reader) =>
        new(reader.ReadEndpointId(), ReadPeerData(ref reader));

    private static void WritePeerInfos(PostcardWriter writer, IReadOnlyList<PeerInfo> peers)
    {
        writer.WriteLength(peers.Count);
        foreach (var peer in peers)
        {
            WritePeerInfo(writer, peer);
        }
    }

    private static IReadOnlyList<PeerInfo> ReadPeerInfos(ref PostcardReader reader)
    {
        var count = reader.ReadLength();
        var peers = new List<PeerInfo>(Math.Min(count, 256));
        for (var i = 0; i < count; i++)
        {
            peers.Add(ReadPeerInfo(ref reader));
        }

        return peers;
    }

    private static IReadOnlyList<IHaveEntry> ReadIHaves(ref PostcardReader reader)
    {
        var count = reader.ReadLength();
        var entries = new List<IHaveEntry>(Math.Min(count, 1024));
        for (var i = 0; i < count; i++)
        {
            entries.Add(new IHaveEntry(new Hash32(reader.ReadRawBytes(32)), (int)reader.ReadVarUInt(16)));
        }

        return entries;
    }
}

/// <summary>
/// A gossip message together with the topic it belongs to, which is what actually goes on the wire.
/// </summary>
/// <remarks>
/// One connection between two peers carries every topic they have in common, so each frame has to
/// name its own. Frames are length-prefixed with a big-endian <c>u32</c>.
/// </remarks>
public readonly record struct GossipFrame(Hash32 Topic, GossipMessage Message)
{
    /// <summary>Largest frame this build will send or accept.</summary>
    public const int MaxMessageSize = 4096;

    /// <summary>Encodes the frame body, without the length prefix.</summary>
    public byte[] Encode()
    {
        var writer = new PostcardWriter(256);
        writer.WriteRawBytes(Topic.Span);
        Message.Write(writer);
        return writer.ToArray();
    }

    /// <summary>Decodes a frame body.</summary>
    /// <exception cref="IrohProtocolException">The frame is malformed.</exception>
    public static GossipFrame Decode(ReadOnlySpan<byte> body)
    {
        var reader = new PostcardReader(body);
        var topic = new Hash32(reader.ReadRawBytes(32));
        var message = GossipMessage.Read(ref reader);
        reader.EnsureFullyConsumed();
        return new GossipFrame(topic, message);
    }
}
