using Virsimo.Iroh.Base;

namespace Virsimo.Iroh.Gossip.Proto;

/// <summary>A gossip topic: any 32-byte identifier peers agree on.</summary>
public readonly record struct TopicId(Hash32 Value)
{
    /// <summary>Derives a topic id from a human-readable name.</summary>
    public static TopicId FromName(string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        return new TopicId(new Hash32(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes(name))));
    }

    /// <inheritdoc/>
    public override string ToString() => Value.ToString();
}

/// <summary>A 32-byte identifier rendered as z-base-32.</summary>
public readonly struct Hash32 : IEquatable<Hash32>
{
    private readonly byte[] _value;

    /// <summary>Creates an identifier.</summary>
    public Hash32(ReadOnlySpan<byte> value)
    {
        if (value.Length != 32)
        {
            throw new ArgumentException("Expected 32 bytes.", nameof(value));
        }

        _value = value.ToArray();
    }

    /// <summary>The raw bytes.</summary>
    public ReadOnlySpan<byte> Span => _value ?? new byte[32];

    /// <inheritdoc/>
    public bool Equals(Hash32 other) => Span.SequenceEqual(other.Span);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is Hash32 other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(Span);
        return hash.ToHashCode();
    }

    /// <inheritdoc/>
    public override string ToString() => ZBase32.Encode(Span);
}

/// <summary>What the protocol wants the network layer to do next.</summary>
public abstract record GossipAction
{
    /// <summary>Send a message to a peer.</summary>
    public sealed record Send(EndpointId To, GossipMessage Message) : GossipAction;

    /// <summary>Stop talking to a peer.</summary>
    public sealed record Disconnect(EndpointId From) : GossipAction;

    /// <summary>Hand a broadcast message to the application.</summary>
    public sealed record Deliver(EndpointId From, ReadOnlyMemory<byte> Payload) : GossipAction;

    /// <summary>A peer joined our neighbourhood.</summary>
    public sealed record NeighborUp(EndpointId Peer) : GossipAction;

    /// <summary>A peer left our neighbourhood.</summary>
    public sealed record NeighborDown(EndpointId Peer) : GossipAction;
}

/// <summary>
/// The gossip protocol as a pure state machine: no sockets, no clock of its own, no randomness it
/// does not own.
/// </summary>
/// <remarks>
/// <para>
/// Membership follows HyParView — a small active view used for actual message passing, and a
/// larger passive view kept fresh by periodic shuffles and used to repair the active view when a
/// neighbour disappears. Broadcast follows Plumtree: messages are pushed eagerly along a spanning
/// tree, while identifiers alone are pushed lazily along the remaining links. A peer that learns
/// of a message it does not have grafts that link back into the tree, so the tree repairs itself
/// around failures without any node knowing the whole topology.
/// </para>
/// <para>
/// Keeping this free of I/O is what makes it testable: the multi-node simulation in the tests runs
/// hundreds of nodes deterministically, which is not something you can do against real sockets.
/// </para>
/// </remarks>
public sealed class GossipState
{
    private readonly EndpointId _self;
    private readonly GossipConfig _config;
    private readonly Random _random;

    private readonly HashSet<EndpointId> _activeView = [];
    private readonly HashSet<EndpointId> _passiveView = [];
    private readonly HashSet<EndpointId> _eagerPeers = [];
    private readonly HashSet<EndpointId> _lazyPeers = [];
    private readonly Dictionary<Hash32, ReadOnlyMemory<byte>> _seen = [];
    private readonly Queue<Hash32> _seenOrder = new();
    private readonly Dictionary<Hash32, HashSet<EndpointId>> _missing = [];

    /// <summary>Creates a state machine for one node.</summary>
    public GossipState(EndpointId self, GossipConfig? config = null, Random? random = null)
    {
        _self = self;
        _config = config ?? new GossipConfig();
        _random = random ?? Random.Shared;
    }

    /// <summary>Peers this node exchanges messages with directly.</summary>
    public IReadOnlyCollection<EndpointId> ActiveView => _activeView;

    /// <summary>Peers held in reserve to repair the active view.</summary>
    public IReadOnlyCollection<EndpointId> PassiveView => _passiveView;

    /// <summary>Peers currently on the eager-push spanning tree.</summary>
    public IReadOnlyCollection<EndpointId> EagerPeers => _eagerPeers;

    /// <summary>Messages this node has seen.</summary>
    public int SeenCount => _seen.Count;

    /// <summary>Joins the topic by asking bootstrap peers to take us on.</summary>
    public IReadOnlyList<GossipAction> Join(IEnumerable<EndpointId> bootstrap)
    {
        ArgumentNullException.ThrowIfNull(bootstrap);

        var actions = new List<GossipAction>();
        foreach (var peer in bootstrap.Where(p => p != _self))
        {
            _passiveView.Add(peer);
            actions.Add(new GossipAction.Send(peer, GossipMessage.Join(_config.ActiveRandomWalkLength)));
        }

        return actions;
    }

    /// <summary>Broadcasts a payload to the topic.</summary>
    public IReadOnlyList<GossipAction> Broadcast(ReadOnlyMemory<byte> payload)
    {
        var id = MessageId(payload.Span);
        Remember(id, payload);

        var actions = new List<GossipAction>();
        Disseminate(id, payload, from: null, round: 0, actions);
        return actions;
    }

    /// <summary>Handles a message from a peer.</summary>
    public IReadOnlyList<GossipAction> Handle(EndpointId from, GossipMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);

        var actions = new List<GossipAction>();

        switch (message)
        {
            case GossipMessage.JoinMessage join:
                HandleJoin(from, join, actions);
                break;

            case GossipMessage.ForwardJoinMessage forwardJoin:
                HandleForwardJoin(from, forwardJoin, actions);
                break;

            case GossipMessage.NeighborMessage neighbor:
                AddActive(neighbor.Peer == default ? from : neighbor.Peer, actions);
                break;

            case GossipMessage.DisconnectMessage:
                RemoveActive(from, actions);
                break;

            case GossipMessage.ShuffleMessage shuffle:
                HandleShuffle(from, shuffle, actions);
                break;

            case GossipMessage.ShuffleReplyMessage reply:
                foreach (var peer in reply.Peers.Where(p => p != _self))
                {
                    AddPassive(peer);
                }

                break;

            case GossipMessage.GossipData data:
                HandleGossip(from, data, actions);
                break;

            case GossipMessage.IHaveMessage iHave:
                HandleIHave(from, iHave, actions);
                break;

            case GossipMessage.GraftMessage graft:
                HandleGraft(from, graft, actions);
                break;

            case GossipMessage.PruneMessage:
                _eagerPeers.Remove(from);
                if (_activeView.Contains(from))
                {
                    _lazyPeers.Add(from);
                }

                break;

            default:
                break;
        }

        return actions;
    }

    /// <summary>Handles a peer becoming unreachable.</summary>
    public IReadOnlyList<GossipAction> PeerDisconnected(EndpointId peer)
    {
        var actions = new List<GossipAction>();
        RemoveActive(peer, actions);
        _passiveView.Remove(peer);

        // Promote a reserve peer so the overlay heals rather than slowly fragmenting.
        if (_activeView.Count < _config.ActiveViewCapacity && _passiveView.Count > 0)
        {
            var candidate = PickRandom(_passiveView);
            actions.Add(new GossipAction.Send(candidate, GossipMessage.Neighbor(_self)));
        }

        return actions;
    }

    /// <summary>
    /// Periodic maintenance: exchange a sample of known peers so the passive view stays fresh.
    /// </summary>
    public IReadOnlyList<GossipAction> Shuffle()
    {
        if (_activeView.Count == 0)
        {
            return [];
        }

        var sample = _activeView
            .Concat(_passiveView)
            .Where(p => p != _self)
            .OrderBy(_ => _random.Next())
            .Take(_config.ShuffleSize)
            .ToArray();

        return [new GossipAction.Send(PickRandom(_activeView), GossipMessage.Shuffle(_self, sample))];
    }

    private void HandleJoin(EndpointId from, GossipMessage.JoinMessage join, List<GossipAction> actions)
    {
        AddActive(from, actions);
        actions.Add(new GossipAction.Send(from, GossipMessage.Neighbor(_self)));

        // Pass the newcomer on so it does not end up attached only to whoever it happened to know.
        foreach (var peer in _activeView.Where(p => p != from))
        {
            actions.Add(new GossipAction.Send(peer, GossipMessage.ForwardJoin(from, join.Ttl - 1)));
        }
    }

    private void HandleForwardJoin(
        EndpointId from,
        GossipMessage.ForwardJoinMessage forwardJoin,
        List<GossipAction> actions)
    {
        var joiner = forwardJoin.Peer;
        if (joiner == _self)
        {
            return;
        }

        if (forwardJoin.Ttl <= 0 || _activeView.Count < _config.ActiveViewCapacity)
        {
            AddActive(joiner, actions);
            actions.Add(new GossipAction.Send(joiner, GossipMessage.Neighbor(_self)));
            return;
        }

        AddPassive(joiner);

        var next = _activeView.Where(p => p != from).ToArray();
        if (next.Length > 0)
        {
            actions.Add(new GossipAction.Send(
                next[_random.Next(next.Length)],
                GossipMessage.ForwardJoin(joiner, forwardJoin.Ttl - 1)));
        }
    }

    private void HandleShuffle(EndpointId from, GossipMessage.ShuffleMessage shuffle, List<GossipAction> actions)
    {
        var reply = _passiveView
            .Concat(_activeView)
            .Where(p => p != _self && p != from)
            .OrderBy(_ => _random.Next())
            .Take(_config.ShuffleSize)
            .ToArray();

        actions.Add(new GossipAction.Send(from, GossipMessage.ShuffleReply(reply)));

        foreach (var peer in shuffle.Peers.Where(p => p != _self))
        {
            AddPassive(peer);
        }
    }

    private void HandleGossip(EndpointId from, GossipMessage.GossipData data, List<GossipAction> actions)
    {
        var id = MessageId(data.Payload.Span);

        if (_seen.ContainsKey(id))
        {
            // A duplicate means this link is redundant: prune it back to lazy so the tree stops
            // carrying the same message twice.
            _eagerPeers.Remove(from);
            _lazyPeers.Add(from);
            actions.Add(new GossipAction.Send(from, GossipMessage.Prune()));
            return;
        }

        Remember(id, data.Payload);
        _missing.Remove(id);

        _eagerPeers.Add(from);
        _lazyPeers.Remove(from);

        actions.Add(new GossipAction.Deliver(from, data.Payload));
        Disseminate(id, data.Payload, from, data.Round + 1, actions);
    }

    private void HandleIHave(EndpointId from, GossipMessage.IHaveMessage iHave, List<GossipAction> actions)
    {
        foreach (var id in iHave.MessageIds)
        {
            if (_seen.ContainsKey(id))
            {
                continue;
            }

            if (!_missing.TryGetValue(id, out var holders))
            {
                holders = [];
                _missing[id] = holders;

                // First to announce it gets grafted: that is how a link that was pruned comes back
                // when the tree needs it.
                actions.Add(new GossipAction.Send(from, GossipMessage.Graft(id)));
                _eagerPeers.Add(from);
                _lazyPeers.Remove(from);
            }

            holders.Add(from);
        }
    }

    private void HandleGraft(EndpointId from, GossipMessage.GraftMessage graft, List<GossipAction> actions)
    {
        _eagerPeers.Add(from);
        _lazyPeers.Remove(from);

        if (_seen.TryGetValue(graft.MessageId, out var payload))
        {
            actions.Add(new GossipAction.Send(from, GossipMessage.Gossip(payload, 0)));
        }
    }

    private void Disseminate(
        Hash32 id,
        ReadOnlyMemory<byte> payload,
        EndpointId? from,
        int round,
        List<GossipAction> actions)
    {
        foreach (var peer in _eagerPeers)
        {
            if (from is { } sender && peer == sender)
            {
                continue;
            }

            actions.Add(new GossipAction.Send(peer, GossipMessage.Gossip(payload, round)));
        }

        foreach (var peer in _lazyPeers)
        {
            if (from is { } sender && peer == sender)
            {
                continue;
            }

            actions.Add(new GossipAction.Send(peer, GossipMessage.IHave([id])));
        }
    }

    private void AddActive(EndpointId peer, List<GossipAction> actions)
    {
        if (peer == _self || !_activeView.Add(peer))
        {
            return;
        }

        _passiveView.Remove(peer);
        _eagerPeers.Add(peer);
        actions.Add(new GossipAction.NeighborUp(peer));

        // Keeping the active view small is the point of HyParView: it bounds per-node cost
        // regardless of how large the swarm gets.
        if (_activeView.Count > _config.ActiveViewCapacity)
        {
            var evicted = PickRandom(_activeView.Where(p => p != peer).ToArray());
            RemoveActive(evicted, actions);
            AddPassive(evicted);
            actions.Add(new GossipAction.Send(evicted, GossipMessage.Disconnect()));
        }
    }

    private void RemoveActive(EndpointId peer, List<GossipAction> actions)
    {
        if (!_activeView.Remove(peer))
        {
            return;
        }

        _eagerPeers.Remove(peer);
        _lazyPeers.Remove(peer);
        actions.Add(new GossipAction.NeighborDown(peer));
    }

    private void AddPassive(EndpointId peer)
    {
        if (peer == _self || _activeView.Contains(peer))
        {
            return;
        }

        _passiveView.Add(peer);

        while (_passiveView.Count > _config.PassiveViewCapacity)
        {
            _passiveView.Remove(PickRandom(_passiveView));
        }
    }

    private void Remember(Hash32 id, ReadOnlyMemory<byte> payload)
    {
        if (!_seen.TryAdd(id, payload))
        {
            return;
        }

        _seenOrder.Enqueue(id);

        // Bounded on purpose: the set of messages ever seen is otherwise unbounded memory for any
        // long-lived topic.
        while (_seenOrder.Count > _config.SeenCapacity)
        {
            var oldest = _seenOrder.Dequeue();
            _seen.Remove(oldest);
            _missing.Remove(oldest);
        }
    }

    private EndpointId PickRandom(IReadOnlyCollection<EndpointId> peers)
    {
        var index = _random.Next(peers.Count);
        return peers.ElementAt(index);
    }

    /// <summary>
    /// The identifier a payload is known by. Content-derived, so two nodes that independently
    /// broadcast the same bytes do not flood the swarm twice.
    /// </summary>
    public static Hash32 MessageId(ReadOnlySpan<byte> payload) =>
        new(System.Security.Cryptography.SHA256.HashData(payload));
}

/// <summary>Tuning for <see cref="GossipState"/>.</summary>
public sealed class GossipConfig
{
    /// <summary>How many peers this node exchanges messages with directly.</summary>
    public int ActiveViewCapacity { get; set; } = 5;

    /// <summary>How many peers are kept in reserve.</summary>
    public int PassiveViewCapacity { get; set; } = 30;

    /// <summary>How far a join request is forwarded.</summary>
    public int ActiveRandomWalkLength { get; set; } = 6;

    /// <summary>How many peers are exchanged in a shuffle.</summary>
    public int ShuffleSize { get; set; } = 8;

    /// <summary>How many recent messages are remembered for deduplication.</summary>
    public int SeenCapacity { get; set; } = 4096;
}
