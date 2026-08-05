using Virsimo.Iroh.Base;
using Virsimo.Iroh.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Virsimo.Iroh.Blobs;

/// <summary>
/// Fetches a blob from several providers: failing over when one is unreachable, and splitting the
/// work between them when there is more than one.
/// </summary>
/// <remarks>
/// Splitting is safe precisely because of verified streaming — each provider's slice is checked
/// against the same root hash, so a provider that lies about its part is caught even though no
/// single provider served the whole blob.
/// </remarks>
public sealed class BlobDownloader
{
    private readonly Endpoint _endpoint;
    private readonly ILogger _logger;

    /// <summary>Creates a downloader that dials through <paramref name="endpoint"/>.</summary>
    public BlobDownloader(Endpoint endpoint, ILoggerFactory? loggerFactory = null)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        _endpoint = endpoint;
        _logger = (loggerFactory ?? NullLoggerFactory.Instance).CreateLogger<BlobDownloader>();
    }

    /// <summary>How many chunks a blob must have before it is worth splitting.</summary>
    public ulong MinimumChunksToSplit { get; set; } = 16;

    /// <summary>Downloads a blob, using every provider given.</summary>
    /// <exception cref="IrohException">No provider could supply it.</exception>
    public async Task<byte[]> DownloadAsync(
        Hash hash,
        IReadOnlyList<EndpointAddr> providers,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(providers);

        if (providers.Count == 0)
        {
            throw new ArgumentException("At least one provider is required.", nameof(providers));
        }

        if (providers.Count == 1)
        {
            return await FetchWholeAsync(hash, providers, cancellationToken).ConfigureAwait(false);
        }

        // Ask one provider for the first chunk. That single round trip establishes the length, and
        // so the chunk count everything else is split by.
        var probe = await ProbeAsync(hash, providers, cancellationToken).ConfigureAwait(false);
        var totalChunks = (ulong)((probe.Length + Blake3.ChunkSize - 1) / Blake3.ChunkSize);

        if (totalChunks < MinimumChunksToSplit)
        {
            return await FetchWholeAsync(hash, providers, cancellationToken).ConfigureAwait(false);
        }

        var slices = ChunkRange.All.Split(providers.Count, totalChunks);
        var data = new byte[probe.Length];

        var fetches = slices.Select((slice, index) => FetchSliceAsync(
            hash,
            slice,
            providers,
            startingAt: index,
            cancellationToken));

        foreach (var result in await Task.WhenAll(fetches).ConfigureAwait(false))
        {
            var from = result.Range.ByteOffset;
            var length = (int)Math.Min(
                (long)result.Range.Count * Blake3.ChunkSize,
                probe.Length - from);

            if (length > 0)
            {
                result.Data.AsSpan((int)from, length).CopyTo(data.AsSpan((int)from, length));
            }
        }

        // Cheap insurance: the parts were each verified, but this catches a mistake in how they
        // were stitched together.
        if (Hash.Of(data) != hash)
        {
            throw new IrohProtocolException(
                $"The assembled blob does not hash to {hash}; the slices did not fit together.");
        }

        return data;
    }

    /// <summary>
    /// Downloads a <see cref="HashSeq"/> and every blob it names.
    /// </summary>
    public async Task<IReadOnlyList<byte[]>> DownloadCollectionAsync(
        Hash sequenceHash,
        IReadOnlyList<EndpointAddr> providers,
        CancellationToken cancellationToken = default)
    {
        var sequenceBytes = await DownloadAsync(sequenceHash, providers, cancellationToken).ConfigureAwait(false);
        var sequence = HashSeq.Decode(sequenceBytes);

        var blobs = new byte[sequence.Count][];
        for (var i = 0; i < sequence.Count; i++)
        {
            blobs[i] = await DownloadAsync(sequence[i], providers, cancellationToken).ConfigureAwait(false);
        }

        return blobs;
    }

    private async Task<VerifiedRange> ProbeAsync(
        Hash hash,
        IReadOnlyList<EndpointAddr> providers,
        CancellationToken cancellationToken)
    {
        var failures = new List<Exception>();

        foreach (var provider in providers)
        {
            try
            {
                await using var connection = await _endpoint
                    .ConnectAsync(provider, BlobsProtocol.Alpn, cancellationToken)
                    .ConfigureAwait(false);

                return await BlobsProtocol
                    .GetRangeAsync(connection, hash, new ChunkRange(0, 1), cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IrohException && ex is not OperationCanceledException)
            {
                _logger.LogDebug(ex, "Probing {Provider} for {Hash} failed.", provider.EndpointId, hash);
                failures.Add(ex);
            }
        }

        throw new IrohException(
            $"No provider could supply {hash}.",
            failures.Count == 1 ? failures[0] : new AggregateException(failures));
    }

    private async Task<byte[]> FetchWholeAsync(
        Hash hash,
        IReadOnlyList<EndpointAddr> providers,
        CancellationToken cancellationToken)
    {
        var failures = new List<Exception>();

        // Every provider gets a turn. Falling back to providers[0] here was a real bug: a blob too
        // small to split would go to the first provider even when the probe had just shown it to
        // be unreachable.
        foreach (var provider in providers)
        {
            try
            {
                await using var connection = await _endpoint
                    .ConnectAsync(provider, BlobsProtocol.Alpn, cancellationToken)
                    .ConfigureAwait(false);

                return await BlobsProtocol.GetAsync(connection, hash, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IrohException && ex is not OperationCanceledException)
            {
                _logger.LogDebug(ex, "Fetching {Hash} from {Provider} failed.", hash, provider.EndpointId);
                failures.Add(ex);
            }
        }

        throw new IrohException(
            $"No provider could supply {hash}.",
            failures.Count == 1 ? failures[0] : new AggregateException(failures));
    }

    private async Task<VerifiedRange> FetchSliceAsync(
        Hash hash,
        ChunkRange slice,
        IReadOnlyList<EndpointAddr> providers,
        int startingAt,
        CancellationToken cancellationToken)
    {
        var failures = new List<Exception>();

        // Start with the provider this slice was assigned to, then fall back through the rest, so
        // one dead provider costs a retry rather than the whole download.
        for (var attempt = 0; attempt < providers.Count; attempt++)
        {
            var provider = providers[(startingAt + attempt) % providers.Count];

            try
            {
                await using var connection = await _endpoint
                    .ConnectAsync(provider, BlobsProtocol.Alpn, cancellationToken)
                    .ConfigureAwait(false);

                return await BlobsProtocol
                    .GetRangeAsync(connection, hash, slice, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IrohException && ex is not OperationCanceledException)
            {
                _logger.LogDebug(
                    ex,
                    "Fetching {Range} of {Hash} from {Provider} failed.",
                    slice,
                    hash,
                    provider.EndpointId);

                failures.Add(ex);
            }
        }

        throw new IrohException(
            $"No provider could supply chunks {slice} of {hash}.",
            failures.Count == 1 ? failures[0] : new AggregateException(failures));
    }
}
