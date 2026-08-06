using System.Net;
using System.Text;
using Virsimo.Iroh.Base;
using Virsimo.Iroh.Gossip.Proto;
using Virsimo.Iroh.Net;
using Virsimo.Iroh.Net.Protocol;
using Xunit;

namespace Virsimo.Iroh.Gossip.Tests;

public class GossipMessageTests
{
    [Fact]
    public void EveryMessageRoundTrips()
    {
        var topic = TopicId.FromName("round-trip");
        var peer = SecretKey.Generate().PublicKey;
        var id = GossipState.MessageId("hello"u8);
        var data = new PeerData("addresses"u8.ToArray());

        AssertRoundTrips(topic, GossipMessage.Join());
        AssertRoundTrips(topic, GossipMessage.Join(data));
        AssertRoundTrips(topic, GossipMessage.ForwardJoin(new PeerInfo(peer, data), 3));
        AssertRoundTrips(topic, GossipMessage.Neighbor(Priority.High));
        AssertRoundTrips(topic, GossipMessage.Neighbor(Priority.Low, data));
        AssertRoundTrips(topic, GossipMessage.Disconnect(alive: false));
        AssertRoundTrips(topic, GossipMessage.Shuffle(peer, [PeerInfo.Of(peer)], 6));
        AssertRoundTrips(topic, GossipMessage.ShuffleReply([PeerInfo.Of(peer)]));
        AssertRoundTrips(topic, GossipMessage.IHave([new GossipMessage.IHaveEntry(id, 2)]));
        AssertRoundTrips(topic, GossipMessage.Graft(id, 1));
        AssertRoundTrips(topic, GossipMessage.Graft(null, 0));
        AssertRoundTrips(topic, GossipMessage.Prune());
        AssertRoundTrips(topic, GossipMessage.Gossip(id, "payload"u8.ToArray(), new DeliveryScope.Neighbors()));

        var frame = GossipFrame.Decode(
            new GossipFrame(
                topic.Value,
                GossipMessage.Gossip(id, "payload"u8.ToArray(), new DeliveryScope.Swarm(2))).Encode());

        Assert.Equal(topic.Value, frame.Topic);
        var gossip = Assert.IsType<GossipMessage.GossipData>(frame.Message);
        Assert.Equal(2, Assert.IsType<DeliveryScope.Swarm>(gossip.Scope).Round);
        Assert.Equal("payload", Encoding.UTF8.GetString(gossip.Content.Span));

        // Compared by encoding rather than by value: the list-carrying variants are records whose
        // members compare by reference, which would make this test pass for the wrong reason.
        static void AssertRoundTrips(TopicId topic, GossipMessage message)
        {
            var encoded = new GossipFrame(topic.Value, message).Encode();
            Assert.Equal(encoded, GossipFrame.Decode(encoded).Encode());
        }
    }

    [Fact]
    public void MatchesIrohsEncoding()
    {
        // Hand-checked against iroh-gossip's types: a frame is the topic's 32 raw bytes, then the
        // postcard encoding of `Message` — outer variant for the layer, inner for the message.
        var topic = new TopicId(new Hash32(new byte[32]));

        var join = new GossipFrame(topic.Value, GossipMessage.Join()).Encode();
        Assert.Equal(
            new string('0', 64) + "0000" + "00",   // topic, Swarm/Join, None
            Convert.ToHexStringLower(join));

        var prune = new GossipFrame(topic.Value, GossipMessage.Prune()).Encode();
        Assert.Equal(
            new string('0', 64) + "0101",          // topic, Gossip/Prune
            Convert.ToHexStringLower(prune));

        var disconnect = new GossipFrame(topic.Value, GossipMessage.Disconnect(alive: true)).Encode();
        Assert.Equal(
            new string('0', 64) + "0005" + "0100", // topic, Swarm/Disconnect, alive, respond
            Convert.ToHexStringLower(disconnect));

        var neighbours = new GossipFrame(topic.Value, GossipMessage.Neighbor(Priority.Low)).Encode();
        Assert.Equal(
            new string('0', 64) + "0004" + "01" + "00", // topic, Swarm/Neighbor, Low, no data
            Convert.ToHexStringLower(neighbours));
    }

    [Fact]
    public void MalformedMessagesAreRejected()
    {
        Assert.Throws<IrohProtocolException>(() => GossipFrame.Decode(new byte[32]));
        Assert.Throws<IrohProtocolException>(() => GossipFrame.Decode([]));
        Assert.Throws<IrohProtocolException>(() => GossipFrame.Decode([.. new byte[32], 9, 9]));
    }
}

public class GossipStateTests
{
    /// <summary>
    /// A network-free simulation: nodes exchange protocol messages through a queue rather than
    /// sockets, so hundreds of them run deterministically in milliseconds.
    /// </summary>
    private sealed class Swarm
    {
        private readonly Dictionary<EndpointId, GossipState> _nodes = [];
        private readonly Dictionary<EndpointId, List<byte[]>> _delivered = [];
        private readonly Queue<(EndpointId To, EndpointId From, GossipMessage Message)> _inFlight = new();
        private readonly HashSet<EndpointId> _down = [];

        public Swarm(int size, int seed = 42)
        {
            var random = new Random(seed);
            for (var i = 0; i < size; i++)
            {
                var id = SecretKey.Generate().PublicKey;
                Ids.Add(id);
                _nodes[id] = new GossipState(id, new GossipConfig { ActiveViewCapacity = 4 }, new Random(random.Next()));
                _delivered[id] = [];
            }
        }

        public List<EndpointId> Ids { get; } = [];

        public GossipState Node(EndpointId id) => _nodes[id];

        public IReadOnlyList<byte[]> Delivered(EndpointId id) => _delivered[id];

        public void Enqueue(EndpointId from, IReadOnlyList<GossipAction> actions) => Apply(from, actions);

        public void TakeDown(EndpointId id)
        {
            _down.Add(id);

            foreach (var (otherId, node) in _nodes)
            {
                if (otherId != id)
                {
                    Apply(otherId, node.PeerDisconnected(id));
                }
            }
        }

        public void Run(int maxSteps = 100_000)
        {
            var steps = 0;
            while (_inFlight.Count > 0 && steps++ < maxSteps)
            {
                var (to, from, message) = _inFlight.Dequeue();
                if (_down.Contains(to) || _down.Contains(from))
                {
                    continue;
                }

                Apply(to, _nodes[to].Handle(from, message));
            }
        }

        private void Apply(EndpointId owner, IReadOnlyList<GossipAction> actions)
        {
            foreach (var action in actions)
            {
                switch (action)
                {
                    case GossipAction.Send send when !_down.Contains(send.To):
                        _inFlight.Enqueue((send.To, owner, send.Message));
                        break;

                    case GossipAction.Deliver deliver:
                        _delivered[owner].Add(deliver.Payload.ToArray());
                        break;

                    default:
                        break;
                }
            }
        }
    }

    [Fact]
    public void AMessageReachesEveryNode()
    {
        var swarm = new Swarm(size: 30);

        // Everyone joins through the first node, which is the realistic bootstrap shape.
        foreach (var id in swarm.Ids.Skip(1))
        {
            swarm.Enqueue(id, swarm.Node(id).Join([swarm.Ids[0]]));
            swarm.Run();
        }

        var origin = swarm.Ids[7];
        swarm.Enqueue(origin, swarm.Node(origin).Broadcast("hello swarm"u8.ToArray()));
        swarm.Run();

        var reached = swarm.Ids.Count(id => id != origin && swarm.Delivered(id).Count > 0);

        Assert.Equal(swarm.Ids.Count - 1, reached);
    }

    [Fact]
    public void NoNodeReceivesTheSameMessageTwice()
    {
        // Plumtree's pruning exists to stop the tree carrying duplicates; without it a dense
        // overlay turns one broadcast into a storm.
        var swarm = new Swarm(size: 20, seed: 7);

        foreach (var id in swarm.Ids.Skip(1))
        {
            swarm.Enqueue(id, swarm.Node(id).Join([swarm.Ids[0]]));
            swarm.Run();
        }

        var origin = swarm.Ids[0];
        swarm.Enqueue(origin, swarm.Node(origin).Broadcast("once"u8.ToArray()));
        swarm.Run();

        Assert.All(swarm.Ids.Where(id => id != origin), id => Assert.True(swarm.Delivered(id).Count <= 1));
    }

    [Fact]
    public void TheOverlaySurvivesANodeGoingAway()
    {
        var swarm = new Swarm(size: 25, seed: 11);

        foreach (var id in swarm.Ids.Skip(1))
        {
            swarm.Enqueue(id, swarm.Node(id).Join([swarm.Ids[0]]));
            swarm.Run();
        }

        // Drop the bootstrap node, which every other node reached the swarm through.
        swarm.TakeDown(swarm.Ids[0]);
        swarm.Run();

        var origin = swarm.Ids[5];
        swarm.Enqueue(origin, swarm.Node(origin).Broadcast("after the split"u8.ToArray()));
        swarm.Run();

        var survivors = swarm.Ids.Skip(1).Where(id => id != origin).ToArray();
        var reached = survivors.Count(id => swarm.Delivered(id).Count > 0);

        // Not every node is guaranteed to be reachable after losing the hub, but the overlay must
        // not shatter: most of it stays connected.
        Assert.True(reached >= survivors.Length / 2, $"only {reached} of {survivors.Length} nodes were reached");
    }

    [Fact]
    public void TheActiveViewStaysBounded()
    {
        // The reason HyParView is used at all: per-node cost must not grow with swarm size.
        var swarm = new Swarm(size: 40, seed: 3);

        foreach (var id in swarm.Ids.Skip(1))
        {
            swarm.Enqueue(id, swarm.Node(id).Join([swarm.Ids[0]]));
            swarm.Run();
        }

        Assert.All(swarm.Ids, id => Assert.True(swarm.Node(id).ActiveView.Count <= 5));
    }

    [Fact]
    public void ANodeWithNoPeersStillAcceptsItsOwnBroadcast()
    {
        // n0-computer/iroh#3923: gossip must behave when there is no network at all, not flake.
        var alone = SecretKey.Generate().PublicKey;
        var state = new GossipState(alone);

        var actions = state.Broadcast("into the void"u8.ToArray());

        Assert.Empty(actions);
        Assert.Equal(1, state.SeenCount);
    }
}

public class GossipNetworkTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static async Task<(Endpoint Endpoint, Gossip Gossip, Router Router)> StartNodeAsync()
    {
        var options = new EndpointOptions { BindAddress = new IPEndPoint(IPAddress.Loopback, 0) };
        options.Alpns.Add(Gossip.Alpn);

        var endpoint = await Endpoint.BindAsync(options, TestContext.Current.CancellationToken);
        var gossip = new Gossip(endpoint);
        var router = Router.Create(endpoint).Accept(Gossip.Alpn, gossip).Spawn();

        return (endpoint, gossip, router);
    }

    private static EndpointAddr AddressOf(Endpoint endpoint) =>
        new(endpoint.EndpointId, [new IPEndPoint(IPAddress.Loopback, endpoint.Address.DirectAddresses[0].Port)]);

    [Fact]
    public async Task ThreeNodesShareABroadcast()
    {
        var (endpointA, gossipA, routerA) = await StartNodeAsync();
        var (endpointB, gossipB, routerB) = await StartNodeAsync();
        var (endpointC, gossipC, routerC) = await StartNodeAsync();

        try
        {
            var topic = TopicId.FromName("iroh-dotnet/test/chat");

            var a = gossipA.Subscribe(topic);
            var b = gossipB.Subscribe(topic, [AddressOf(endpointA)]);
            var c = gossipC.Subscribe(topic, [AddressOf(endpointA)]);

            // Wait for both joiners to be adopted by the bootstrap node.
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (a.Neighbors.Count < 2 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(50, TestContext.Current.CancellationToken);
            }

            // Known defect: this fails perhaps a third of the time, with the bootstrap node holding
            // one of the two joiners while the missing joiner still believes it is connected. See
            // docs/wire-compatibility.md. The message dumps both sides' views, because which peer
            // is missing and what it thinks is what identifies the race.
            Assert.True(
                a.Neighbors.Count == 2,
                $"the bootstrap node adopted {a.Neighbors.Count} of 2 joiners: " +
                $"a={endpointA.EndpointId.ToShortString()} " +
                $"b={endpointB.EndpointId.ToShortString()} " +
                $"c={endpointC.EndpointId.ToShortString()}, " +
                $"a sees [{string.Join(", ", a.Neighbors.Select(n => n.ToShortString()))}], " +
                $"b sees [{string.Join(", ", b.Neighbors.Select(n => n.ToShortString()))}], " +
                $"c sees [{string.Join(", ", c.Neighbors.Select(n => n.ToShortString()))}]");

            await a.BroadcastAsync("hello everyone"u8.ToArray(), Ct);

            Assert.Equal("hello everyone", await FirstMessageAsync(b));
            Assert.Equal("hello everyone", await FirstMessageAsync(c));
        }
        finally
        {
            await routerA.DisposeAsync();
            await routerB.DisposeAsync();
            await routerC.DisposeAsync();
            await gossipA.DisposeAsync();
            await gossipB.DisposeAsync();
            await gossipC.DisposeAsync();
            await endpointA.DisposeAsync();
            await endpointB.DisposeAsync();
            await endpointC.DisposeAsync();
        }
    }

    private static async Task<string> FirstMessageAsync(GossipTopic topic)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(
            timeout.Token,
            TestContext.Current.CancellationToken);

        await foreach (var gossipEvent in topic.ReadAllAsync(linked.Token))
        {
            if (gossipEvent is GossipEvent.Received received)
            {
                return Encoding.UTF8.GetString(received.Payload.Span);
            }
        }

        throw new InvalidOperationException("The topic closed before a message arrived.");
    }
}
