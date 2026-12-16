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

    public async Task DeleteAsync(BucketLocation location, CancellationToken ct = default)
    {
        var client = await _client.Value;
        await client.DeleteObjectAsync(location.Bucket, location.ObjectName, cancellationToken: ct);
    }

    public async Task<byte[]?> ReadAsync(BucketLocation location, CancellationToken ct = default)
    {
        var client = await _client.Value;
        using var stream = new MemoryStream();
        try
        {
            await client.DownloadObjectAsync(location.Bucket, location.ObjectName, stream, cancellationToken: ct);
        }
        catch (GoogleApiException ex) when (ex.HttpStatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }
        return stream.ToArray();
    }

    public string Explain(Exception failure, BucketLocation location) => failure switch
    {
        GoogleApiException { HttpStatusCode: HttpStatusCode.Forbidden } =>
            $"the account Sigyll runs as is not allowed to do that in bucket '{location.Bucket}'. " +
            "It needs the Storage Object User role on the bucket.",
        GoogleApiException { HttpStatusCode: HttpStatusCode.NotFound } =>
            $"bucket '{location.Bucket}' does not exist, or the account Sigyll runs as can't see it.",
        GoogleApiException api => $"Cloud Storage answered {(int)api.HttpStatusCode} {api.HttpStatusCode}: {api.Error?.Message ?? api.Message}",
        InvalidOperationException => $"Sigyll has no Google credentials here, so it can't reach Cloud Storage ({failure.Message})",
        _ => failure.Message
    };
}
