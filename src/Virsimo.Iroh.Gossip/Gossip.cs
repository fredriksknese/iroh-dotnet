using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Threading.Channels;
using Virsimo.Iroh.Base;
using Virsimo.Iroh.Gossip.Proto;
using Virsimo.Iroh.Net;
using Virsimo.Iroh.Net.Protocol;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Virsimo.Iroh.Gossip;

/// <summary>Something that happened on a subscribed topic.</summary>
public abstract record GossipEvent
{
    /// <summary>A message reached us.</summary>
    public sealed record Received(EndpointId From, ReadOnlyMemory<byte> Payload) : GossipEvent;

    /// <summary>A peer joined our neighbourhood on this topic.</summary>
    public sealed record NeighborUp(EndpointId Peer) : GossipEvent;

    /// <summary>A peer left our neighbourhood on this topic.</summary>
    public sealed record NeighborDown(EndpointId Peer) : GossipEvent;
}

/// <summary>Tuning for <see cref="Gossip"/>.</summary>
public sealed class GossipOptions
{
    /// <summary>Membership and broadcast parameters.</summary>
    public GossipConfig Config { get; set; } = new();

    /// <summary>How often peers exchange samples of who they know.</summary>
    public TimeSpan ShuffleInterval { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// How often a node with no neighbours retries its bootstrap peers.
    /// </summary>
    public TimeSpan RejoinInterval { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>How many events may queue per topic before the oldest are dropped.</summary>
    public int EventQueueCapacity { get; set; } = 256;

    /// <summary>The clock, injectable for tests.</summary>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

    /// <summary>Where the protocol logs.</summary>
    public ILoggerFactory LoggerFactory { get; set; } = NullLoggerFactory.Instance;
}

/// <summary>
/// Publish-subscribe over iroh connections: peers on a topic form a self-healing overlay and
/// broadcast along an epidemic spanning tree.
/// </summary>
/// <remarks>
/// The protocol logic lives in <see cref="GossipState"/>, which knows nothing about sockets. This
/// class is the part that owns connections, frames messages and turns protocol actions into I/O.
/// </remarks>
public sealed class Gossip : IProtocolHandler, IAsyncDisposable
{
    /// <summary>The ALPN this protocol negotiates.</summary>
    public const string Alpn = "/iroh-gossip/1";

    private const int MaxFrameSize = 1 << 20;

    private readonly Endpoint _endpoint;
    private readonly GossipOptions _options;
    private readonly ILogger _logger;
    private readonly ConcurrentDictionary<TopicId, TopicState> _topics = new();
    private readonly ConcurrentDictionary<EndpointId, PeerLink> _links = new();
    private readonly ConcurrentDictionary<EndpointId, EndpointAddr> _addresses = new();
    private readonly ConcurrentDictionary<EndpointId, bool> _unreachable = new();
    private readonly ConcurrentDictionary<EndpointId, Task<PeerLink>> _dialling = new();
    private readonly CancellationTokenSource _shutdown = new();
    private readonly Task _maintenance;
    private int _disposed;

    /// <summary>Creates a gossip protocol bound to <paramref name="endpoint"/>.</summary>
    public Gossip(Endpoint endpoint, GossipOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(endpoint);

        _endpoint = endpoint;
        _options = options ?? new GossipOptions();
        _logger = _options.LoggerFactory.CreateLogger<Gossip>();
        _maintenance = Task.Run(() => MaintainAsync(_shutdown.Token));
    }

    /// <summary>Joins a topic.</summary>
    /// <param name="topic">The topic to join.</param>
    /// <param name="bootstrap">
    /// Peers already on the topic. With none, this node forms a swarm of one until somebody joins
    /// through it.
    /// </param>
    public GossipTopic Subscribe(TopicId topic, IEnumerable<EndpointAddr>? bootstrap = null)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var state = _topics.GetOrAdd(
            topic,
            key => new TopicState(key, new GossipState(_endpoint.EndpointId, _options.Config), _options));

        var peers = new List<EndpointId>();
        foreach (var address in bootstrap ?? [])
        {
            _addresses[address.EndpointId] = address;
            peers.Add(address.EndpointId);
        }

        if (peers.Count > 0)
        {
            state.SetBootstrap(peers);
            ApplyAsync(state, state.Step(p => p.Join(peers)), _shutdown.Token).Forget(_logger);
        }

        return new GossipTopic(this, state);
    }

    /// <inheritdoc/>
    public async Task AcceptAsync(Connection connection, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(connection);

        var stream = await connection.AcceptStreamAsync(cancellationToken).ConfigureAwait(false);
        var link = new PeerLink(connection.RemoteEndpointId, connection, stream, ownsConnection: false);

        await RunLinkAsync(link, cancellationToken).ConfigureAwait(false);
    }

    internal async Task BroadcastAsync(TopicState topic, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken)
    {
        var actions = topic.Step(p => p.Broadcast(payload));
        await ApplyAsync(topic, actions, cancellationToken).ConfigureAwait(false);
    }

    private async Task ApplyAsync(
        TopicState topic,
        IReadOnlyList<GossipAction> actions,
        CancellationToken cancellationToken)
    {
        foreach (var action in actions)
        {
            switch (action)
            {
                case GossipAction.Send send:
                    await SendAsync(topic, send.To, send.Message, cancellationToken).ConfigureAwait(false);
                    break;

                case GossipAction.Deliver deliver:
                    topic.Publish(new GossipEvent.Received(deliver.From, deliver.Payload));
                    break;

                case GossipAction.NeighborUp up:
                    topic.Publish(new GossipEvent.NeighborUp(up.Peer));
                    break;

                case GossipAction.NeighborDown down:
                    topic.Publish(new GossipEvent.NeighborDown(down.Peer));
                    break;

                case GossipAction.Disconnect disconnect:
                    await DropLinkAsync(disconnect.From).ConfigureAwait(false);
                    break;

                default:
                    break;
            }
        }
    }

    private async Task SendAsync(
        TopicState topic,
        EndpointId peer,
        GossipMessage message,
        CancellationToken cancellationToken)
    {
        // A peer learned through ForwardJoin or a shuffle is only an identity: reaching it needs
        // discovery or a relay, and with neither it is simply unreachable. Remembering that is
        // what stops the failure path from re-entering itself — the protocol reacts to a lost
        // peer by trying another one, which used to send us straight back here.
        if (_unreachable.ContainsKey(peer) && !_links.ContainsKey(peer))
        {
            return;
        }

        try
        {
            var link = await GetOrCreateLinkAsync(peer, cancellationToken).ConfigureAwait(false);
            await link.SendAsync(topic.Topic, message, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug(ex, "Sending a gossip message to {Peer} failed.", peer);

            if (_unreachable.TryAdd(peer, true))
            {
                await HandlePeerDisconnectedAsync(peer).ConfigureAwait(false);
            }
            else
            {
                await DropLinkAsync(peer).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Decides which of two connections to the same peer to keep.
    /// </summary>
    /// <remarks>
    /// Two endpoints that dial each other at the same time end up with two connections and have to
    /// discard the same one, or each closes the connection the other kept and both lose the peer.
    /// Comparing identities gives both sides the same answer without an exchange: the connection
    /// dialled by the lower endpoint id wins.
    /// </remarks>
    private bool TryRegister(PeerLink link)
    {
        var weShouldDial = _endpoint.EndpointId.Span.SequenceCompareTo(link.Peer.Span) < 0;

        while (true)
        {
            if (_links.TryAdd(link.Peer, link))
            {
                return true;
            }

            if (!_links.TryGetValue(link.Peer, out var existing))
            {
                continue;
            }

            if (link.IsOutbound != weShouldDial || existing.IsOutbound == weShouldDial)
            {
                return false;
            }

            if (_links.TryUpdate(link.Peer, link, existing))
            {
                // The displaced link's own loop finds it is no longer the registered one and closes
                // without touching this peer's membership.
                return true;
            }
        }
    }

    /// <summary>
    /// Returns the link to a peer, dialling it if there is not one yet.
    /// </summary>
    /// <remarks>
    /// One dial per peer at a time, shared by every caller waiting on it. Several actions
    /// commonly target the same peer at once — a neighbour acceptance and a forwarded join, say —
    /// and letting each start its own dial produces connections that exist only to be discarded,
    /// which is churn the peer has to absorb at exactly the moment it is busiest.
    /// </remarks>
    private Task<PeerLink> GetOrCreateLinkAsync(EndpointId peer, CancellationToken cancellationToken)
    {
        if (_links.TryGetValue(peer, out var existing))
        {
            return Task.FromResult(existing);
        }

        // The entry is removed by the dial itself, so a failed dial does not become a cached
        // failure that every later send waits on.
        return _dialling.GetOrAdd(peer, key => DialAsync(key, cancellationToken));
    }

    private async Task<PeerLink> DialAsync(EndpointId peer, CancellationToken cancellationToken)
    {
        try
        {
            var address = _addresses.TryGetValue(peer, out var known) ? known : new EndpointAddr(peer);
            var connection = await _endpoint.ConnectAsync(address, Alpn, cancellationToken).ConfigureAwait(false);
            var stream = await connection.OpenBidirectionalStreamAsync(cancellationToken).ConfigureAwait(false);

            var link = new PeerLink(peer, connection, stream, ownsConnection: true);

            // Keep reading from a link we dialled, so messages coming back arrive too. Whether this
            // link or one the peer dialled ends up registered is settled inside.
            RunLinkAsync(link, _shutdown.Token).Forget(_logger);

            // Send over whichever link won, so a message is never written to one about to be closed.
            return _links.TryGetValue(peer, out var winner) ? winner : link;
        }
        finally
        {
            _dialling.TryRemove(peer, out _);
        }
    }

    private async Task RunLinkAsync(PeerLink link, CancellationToken cancellationToken)
    {
        var registered = TryRegister(link);
        _unreachable.TryRemove(link.Peer, out _);

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                var frame = await link.ReceiveAsync(cancellationToken).ConfigureAwait(false);
                if (frame is null)
                {
                    return;
                }

                var (topicId, message) = frame.Value;

                if (!_topics.TryGetValue(topicId, out var topic))
                {
                    // A topic we are not subscribed to: ignore rather than fail the link, since
                    // one connection carries every topic shared with this peer.
                    continue;
                }

                var actions = topic.Step(p => p.Handle(link.Peer, message));
                await ApplyAsync(topic, actions, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug(ex, "The gossip link with {Peer} ended.", link.Peer);
        }
        finally
        {
            if (registered)
            {
                await HandlePeerLostAsync(link).ConfigureAwait(false);
            }
            else
            {
                await link.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Tears down the membership state for a peer whose link ended.
    /// </summary>
    /// <remarks>
    /// Only the link that is still the registered one may do this. A duplicate connection closing
    /// says nothing about whether the peer is reachable, and treating it as a disconnect would drop
    /// a peer that is still on the other end of a healthy link.
    /// </remarks>
    private async Task HandlePeerLostAsync(PeerLink link)
    {
        if (!_links.TryRemove(new KeyValuePair<EndpointId, PeerLink>(link.Peer, link)))
        {
            await link.DisposeAsync().ConfigureAwait(false);
            return;
        }

        await link.DisposeAsync().ConfigureAwait(false);

        foreach (var topic in _topics.Values)
        {
            var actions = topic.Step(p => p.PeerDisconnected(link.Peer));
            await ApplyAsync(topic, actions, CancellationToken.None).ConfigureAwait(false);
        }
    }

    /// <summary>Drops a peer we were told to disconnect from, whichever link it is on.</summary>
    private async Task HandlePeerDisconnectedAsync(EndpointId peer)
    {
        await DropLinkAsync(peer).ConfigureAwait(false);

        foreach (var topic in _topics.Values)
        {
            var actions = topic.Step(p => p.PeerDisconnected(peer));
            await ApplyAsync(topic, actions, CancellationToken.None).ConfigureAwait(false);
        }
    }

    private async Task DropLinkAsync(EndpointId peer)
    {
        if (_links.TryRemove(peer, out var link))
        {
            await link.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task MaintainAsync(CancellationToken cancellationToken)
    {
        var sinceShuffle = TimeSpan.Zero;

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                await Task.Delay(_options.RejoinInterval, _options.TimeProvider, cancellationToken)
                    .ConfigureAwait(false);

                sinceShuffle += _options.RejoinInterval;

                foreach (var topic in _topics.Values)
                {
                    // A bootstrap join that failed — a dial that timed out under load, a peer that
                    // was not up yet — used to leave this node alone on the topic forever, because
                    // nothing ever tried again.
                    if (topic.NeighborCount == 0 && topic.Bootstrap.Count > 0)
                    {
                        foreach (var peer in topic.Bootstrap)
                        {
                            _unreachable.TryRemove(peer, out _);
                        }

                        await ApplyAsync(topic, topic.Step(p => p.Join(topic.Bootstrap)), cancellationToken)
                            .ConfigureAwait(false);
                    }

                    // A view that is short of peers is topped up from the reserve, so a promotion
                    // that did not land is retried rather than leaving the overlay thinner.
                    var topUp = topic.Step(p => p.TopUpActiveView());
                    if (topUp.Count > 0)
                    {
                        foreach (var action in topUp.OfType<GossipAction.Send>())
                        {
                            _unreachable.TryRemove(action.To, out _);
                        }

                        await ApplyAsync(topic, topUp, cancellationToken).ConfigureAwait(false);
                    }

                    if (sinceShuffle >= _options.ShuffleInterval)
                    {
                        await ApplyAsync(topic, topic.Step(p => p.Shuffle()), cancellationToken).ConfigureAwait(false);
                    }
                }

                if (sinceShuffle >= _options.ShuffleInterval)
                {
                    sinceShuffle = TimeSpan.Zero;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _shutdown.CancelAsync().ConfigureAwait(false);

        try
        {
            await _maintenance.ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Gossip maintenance ended with an error.");
        }

        foreach (var link in _links.Values)
        {
            await link.DisposeAsync().ConfigureAwait(false);
        }

        _links.Clear();

        foreach (var topic in _topics.Values)
        {
            topic.Complete();
        }

        _topics.Clear();
        _shutdown.Dispose();
    }

    /// <inheritdoc/>
    ValueTask IProtocolHandler.ShutdownAsync() => DisposeAsync();

    /// <summary>One subscribed topic.</summary>
    internal sealed class TopicState(TopicId topic, GossipState protocol, GossipOptions options)
    {
        /// <summary>
        /// Guards the <see cref="GossipState"/>, which is a single-threaded state machine built out
        /// of plain <see cref="HashSet{T}"/> views.
        /// </summary>
        /// <remarks>
        /// Every link has its own receive loop, so a node that two peers join at once runs two
        /// <see cref="GossipState.Handle"/> calls concurrently — plus the maintenance timer and the
        /// application's own broadcasts. Concurrent <c>HashSet</c> inserts do not merely lose an
        /// entry: they can leave a cyclic bucket chain, after which every lookup of the affected
        /// peer throws for the lifetime of the process. The gossip layer reads that as a dead link,
        /// drops the peer, and the peer immediately reconnects into the same throw — a livelock that
        /// no membership logic can recover from, because nothing about the membership is wrong.
        /// </remarks>
        private readonly Lock _gate = new();

        private readonly Channel<GossipEvent> _events = Channel.CreateBounded<GossipEvent>(
            new BoundedChannelOptions(options.EventQueueCapacity)
            {
                // An application that stops reading must not be able to grow this without bound.
                FullMode = BoundedChannelFullMode.DropOldest,
            });

        public TopicId Topic { get; } = topic;

        /// <summary>Peers to fall back on when this node has no neighbours.</summary>
        public IReadOnlyList<EndpointId> Bootstrap { get; private set; } = [];

        /// <summary>The active view, copied out so callers never enumerate the live set.</summary>
        public IReadOnlyCollection<EndpointId> Neighbors
        {
            get
            {
                lock (_gate)
                {
                    return protocol.ActiveView.ToArray();
                }
            }
        }

        /// <summary>How many peers are in the active view.</summary>
        public int NeighborCount
        {
            get
            {
                lock (_gate)
                {
                    return protocol.ActiveView.Count;
                }
            }
        }

        /// <summary>
        /// Runs one protocol step under the topic's lock and returns what it wants done.
        /// </summary>
        /// <remarks>
        /// The actions are returned rather than applied here on purpose: applying them dials peers
        /// and writes to sockets, and holding the lock across that would put every link in the node
        /// behind the slowest one — and deadlock outright the moment a send handled a failure by
        /// asking the protocol what to do next.
        /// </remarks>
        public IReadOnlyList<GossipAction> Step(Func<GossipState, IReadOnlyList<GossipAction>> step)
        {
            lock (_gate)
            {
                return step(protocol);
            }
        }

        public void SetBootstrap(IReadOnlyList<EndpointId> peers) => Bootstrap = peers;

        public ChannelReader<GossipEvent> Events => _events.Reader;

        public void Publish(GossipEvent gossipEvent) => _events.Writer.TryWrite(gossipEvent);

        public void Complete() => _events.Writer.TryComplete();
    }

    /// <summary>One connection to a gossip peer, carrying every shared topic.</summary>
    private sealed class PeerLink(EndpointId peer, Connection connection, IrohStream stream, bool ownsConnection)
        : IAsyncDisposable
    {
        private readonly SemaphoreSlim _writeLock = new(1, 1);
        private int _disposed;

        public EndpointId Peer { get; } = peer;

        /// <summary>Whether we dialled this connection, rather than accepting it.</summary>
        public bool IsOutbound { get; } = ownsConnection;

        public async Task SendAsync(TopicId topic, GossipMessage message, CancellationToken cancellationToken)
        {
            // The frame body is the postcard encoding of iroh's `Message { topic, message }`,
            // which puts the topic's 32 raw bytes first and the message straight after.
            var body = new GossipFrame(topic.Value, message).Encode();
            var frame = new byte[4 + body.Length];

            BinaryPrimitives.WriteInt32BigEndian(frame, body.Length);
            body.CopyTo(frame.AsSpan(4));

            await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                await stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _writeLock.Release();
            }
        }

        public async Task<(TopicId Topic, GossipMessage Message)?> ReceiveAsync(CancellationToken cancellationToken)
        {
            var header = new byte[4];
            var read = await ReadAtLeastAsync(header, cancellationToken).ConfigureAwait(false);
            if (!read)
            {
                return null;
            }

            var length = BinaryPrimitives.ReadInt32BigEndian(header);
            if (length is < 32 or > MaxFrameSize)
            {
                throw new IrohProtocolException($"Gossip frame length {length} is out of range.");
            }

            var body = new byte[length];
            if (!await ReadAtLeastAsync(body, cancellationToken).ConfigureAwait(false))
            {
                return null;
            }

            var frame = GossipFrame.Decode(body);
            return (new TopicId(frame.Topic), frame.Message);
        }

        private async Task<bool> ReadAtLeastAsync(Memory<byte> destination, CancellationToken cancellationToken)
        {
            var read = 0;
            while (read < destination.Length)
            {
                var got = await stream.ReadAsync(destination[read..], cancellationToken).ConfigureAwait(false);
                if (got == 0)
                {
                    return false;
                }

                read += got;
            }

            return true;
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            await stream.DisposeAsync().ConfigureAwait(false);

            if (IsOutbound)
            {
                await connection.DisposeAsync().ConfigureAwait(false);
            }

            _writeLock.Dispose();
        }
    }
}

/// <summary>A subscription to one topic.</summary>
public sealed class GossipTopic
{
    private readonly Gossip _gossip;
    private readonly Gossip.TopicState _state;

    internal GossipTopic(Gossip gossip, Gossip.TopicState state)
    {
        _gossip = gossip;
        _state = state;
    }

    /// <summary>The topic.</summary>
    public TopicId Topic => _state.Topic;

    /// <summary>Peers this node exchanges messages with directly on this topic.</summary>
    /// <remarks>A snapshot: the overlay keeps changing underneath while you read it.</remarks>
    public IReadOnlyCollection<EndpointId> Neighbors => _state.Neighbors;

    /// <summary>Broadcasts a payload to everyone on the topic.</summary>
    public Task BroadcastAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default) =>
        _gossip.BroadcastAsync(_state, payload, cancellationToken);

    /// <summary>Events on this topic, in order.</summary>
    public IAsyncEnumerable<GossipEvent> ReadAllAsync(CancellationToken cancellationToken = default) =>
        _state.Events.ReadAllAsync(cancellationToken);
}

internal static class TaskExtensions
{
    /// <summary>
    /// Runs a task in the background, logging rather than losing any exception. Used where the
    /// protocol drives I/O that the caller does not wait on.
    /// </summary>
    public static void Forget(this Task task, ILogger logger)
    {
        _ = task.ContinueWith(
            static (completed, state) => ((ILogger)state!).LogDebug(
                completed.Exception,
                "A background gossip task faulted."),
            logger,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }
}
