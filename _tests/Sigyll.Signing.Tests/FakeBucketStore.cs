#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion


using Sigyll.Common.Services.Publishing;

namespace Sigyll.Signing.Tests;

/// <summary>Cloud Storage in memory: what was written where, and with which headers.</summary>
public sealed class FakeBucketStore : IBucketStore
{
    public sealed record Stored(byte[] Bytes, string ContentType, string CacheControl);

    public Dictionary<string, Stored> Objects { get; } = new();
    public int Writes { get; private set; }

    public Task<bool> ExistsAsync(BucketLocation location, CancellationToken ct = default) =>
        Task.FromResult(Objects.ContainsKey(location.ToString()));

    public Task WriteAsync(BucketLocation location, byte[] bytes, string contentType, string cacheControl,
        CancellationToken ct = default)
    {
        if (RefuseWrites != null) return Task.FromException(RefuseWrites);
        Objects[location.ToString()] = new Stored(bytes, contentType, cacheControl);
        Writes++;
        return Task.CompletedTask;
    }

    /// <summary>When set, every write fails with it, as a bucket the account may not write to would.</summary>
    public Exception? RefuseWrites { get; set; }

    /// <summary>When set, every read fails with it.</summary>
    public Exception? RefuseReads { get; set; }

    public Task<byte[]?> ReadAsync(BucketLocation location, CancellationToken ct = default) =>
        RefuseReads != null ? Task.FromException<byte[]?>(RefuseReads)
            : Task.FromResult(Objects.TryGetValue(location.ToString(), out var stored) ? stored.Bytes : null);

    public Task DeleteAsync(BucketLocation location, CancellationToken ct = default)
    {
        Objects.Remove(location.ToString());
        return Task.CompletedTask;
    }
}
