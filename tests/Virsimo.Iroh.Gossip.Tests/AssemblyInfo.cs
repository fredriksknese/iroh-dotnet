using Xunit;

// The simulation tests run tens of thousands of protocol steps on a single thread while the
// networked tests wait on real sockets with real deadlines. Run in parallel they starve each
// other, and a timing-sensitive test that fails under load teaches nothing.
[assembly: CollectionBehavior(DisableTestParallelization = true)]
