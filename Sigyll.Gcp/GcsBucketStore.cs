#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion


using System.Net;
using Google;
using Google.Cloud.Storage.V1;
using Sigyll.Common.Services.Publishing;

namespace Sigyll.Gcp;

/// <summary>
/// Writes published CRLs and CA certificates to Google Cloud Storage, as whoever the deployment runs as (Application
/// Default Credentials). The client is made on first use, so a deployment that publishes only to folders never needs
/// Google credentials.
/// </summary>
public sealed class GcsBucketStore : IBucketStore
{
    private readonly Lazy<Task<StorageClient>> _client = new(() => StorageClient.CreateAsync());

    public async Task<bool> ExistsAsync(BucketLocation location, CancellationToken ct = default)
    {
        var client = await _client.Value;
        try
        {
            await client.GetObjectAsync(location.Bucket, location.ObjectName, cancellationToken: ct);
            return true;
        }
        catch (GoogleApiException ex) when (ex.HttpStatusCode == HttpStatusCode.NotFound)
        {
            return false;
        }
    }

    public async Task WriteAsync(BucketLocation location, byte[] bytes, string contentType, string cacheControl,
        CancellationToken ct = default)
    {
        var client = await _client.Value;
        using var stream = new MemoryStream(bytes);
        await client.UploadObjectAsync(
            new Google.Apis.Storage.v1.Data.Object
            {
                Bucket = location.Bucket,
                Name = location.ObjectName,
                ContentType = contentType,
                CacheControl = cacheControl
            },
            stream,
            cancellationToken: ct);
    }
}
