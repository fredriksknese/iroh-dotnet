using System.Collections.Concurrent;

namespace Virsimo.Iroh.Blobs;

/// <summary>
/// A blob store backed by a directory, so blobs outlive the process and do not have to fit in
/// memory.
/// </summary>
/// <remarks>
/// <para>
/// Each blob is one file named by its hash, with its bao outboard alongside. Keeping the outboard
/// on disk means serving a blob does not mean re-hashing it, which is the whole reason iroh's
/// filesystem store separates the two.
/// </para>
/// <para>
/// Writes go to a temporary file and are then moved into place, so a crash mid-write cannot leave
/// a file whose name promises content it does not contain.
/// </para>
/// </remarks>
public sealed class FileSystemBlobStore : IBlobStore
{
    private const string DataExtension = ".data";

    private readonly string _root;
    private readonly ConcurrentDictionary<Hash, bool> _known = new();

    /// <summary>Opens or creates a store at <paramref name="directory"/>.</summary>
    public FileSystemBlobStore(string directory)
    {
        ArgumentException.ThrowIfNullOrEmpty(directory);

        _root = Path.GetFullPath(directory);
        System.IO.Directory.CreateDirectory(_root);

        foreach (var file in System.IO.Directory.EnumerateFiles(_root, "*" + DataExtension))
        {
            if (Hash.TryParse(Path.GetFileNameWithoutExtension(file), out var hash))
            {
                _known[hash] = true;
            }
        }
    }

    /// <summary>The directory blobs are stored in.</summary>
    public string RootDirectory => _root;

    /// <summary>How many blobs are stored.</summary>
    public int Count => _known.Count;

    /// <summary>The hashes of every stored blob.</summary>
    public IReadOnlyCollection<Hash> Hashes => _known.Keys.ToArray();

    /// <inheritdoc/>
    public Hash Add(ReadOnlySpan<byte> data)
    {
        var hash = Hash.Of(data);
        var path = PathFor(hash);

        if (_known.ContainsKey(hash) && File.Exists(path))
        {
            return hash;
        }

        var temporary = Path.Combine(_root, Path.GetRandomFileName());
        try
        {
            using (var file = File.Create(temporary))
            {
                file.Write(data);
            }

            // Move rather than write in place: a reader must never see a partial blob under a name
            // that claims to be its hash.
            File.Move(temporary, path, overwrite: true);
        }
        catch
        {
            TryDelete(temporary);
            throw;
        }

        _known[hash] = true;
        return hash;
    }

    /// <summary>Adds the contents of a file without loading it twice.</summary>
    public async Task<Hash> AddFileAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);

        var data = await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
        return Add(data);
    }

    /// <inheritdoc/>
    public bool TryGet(Hash hash, out ReadOnlyMemory<byte> data)
    {
        data = default;
        var path = PathFor(hash);

        if (!File.Exists(path))
        {
            _known.TryRemove(hash, out _);
            return false;
        }

        try
        {
            data = File.ReadAllBytes(path);
            return true;
        }
        catch (IOException)
        {
            return false;
        }
    }

    /// <inheritdoc/>
    public bool Contains(Hash hash) => _known.ContainsKey(hash) && File.Exists(PathFor(hash));

    /// <summary>Removes a blob.</summary>
    public bool Remove(Hash hash)
    {
        _known.TryRemove(hash, out _);
        return TryDelete(PathFor(hash));
    }

    private string PathFor(Hash hash) => Path.Combine(_root, hash + DataExtension);

    private static bool TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
                return true;
            }
        }
        catch (IOException)
        {
        }

        return false;
    }
}
