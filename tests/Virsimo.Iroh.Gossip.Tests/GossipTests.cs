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
        var peer = SecretKey.Generate().PublicKey;
        var id = GossipState.MessageId("hello"u8);

        AssertRoundTrips(GossipMessage.Join(6));
        AssertRoundTrips(GossipMessage.ForwardJoin(peer, 3));
        AssertRoundTrips(GossipMessage.Neighbor(peer));
        AssertRoundTrips(GossipMessage.Disconnect());
        AssertRoundTrips(GossipMessage.Shuffle(peer, [peer]));
        AssertRoundTrips(GossipMessage.ShuffleReply([peer]));
        AssertRoundTrips(GossipMessage.IHave([id]));
        AssertRoundTrips(GossipMessage.Graft(id));
        AssertRoundTrips(GossipMessage.Prune());

        var gossip = (GossipMessage.GossipData)GossipMessage.Decode(
            GossipMessage.Gossip("payload"u8.ToArray(), 2).Encode());
        Assert.Equal(2, gossip.Round);
        Assert.Equal("payload", Encoding.UTF8.GetString(gossip.Payload.Span));

        // Compared by encoding rather than by value: the list-carrying variants are records whose
        // members compare by reference, which would make this test pass for the wrong reason.
        static void AssertRoundTrips(GossipMessage message) =>
            Assert.Equal(message.Encode(), GossipMessage.Decode(message.Encode()).Encode());
    }

    [Fact]
    public void MalformedMessagesAreRejected()
    {
        Assert.Throws<IrohProtocolException>(() => GossipMessage.Decode([99]));
        Assert.Throws<IrohProtocolException>(() => GossipMessage.Decode([]));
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

            Assert.Equal(2, a.Neighbors.Count);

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
