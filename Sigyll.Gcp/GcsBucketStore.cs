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
using Google.Apis.Auth.OAuth2;
using Google.Cloud.Storage.V1;
using Sigyll.Common.Services.Publishing;

namespace Sigyll.Gcp;

/// <summary>
/// Writes published CRLs and CA certificates to Google Cloud Storage, as whoever the deployment runs as (Application
/// Default Credentials). The client is made on first use, so a deployment that publishes only to folders never needs
/// Google credentials. A client that could not be made is not kept: credentials can be unavailable for a moment
/// while an instance starts, and the next call tries again.
/// </summary>
public sealed class GcsBucketStore : IBucketStore
{
    private readonly Func<Task<StorageClient>> _create;
    private readonly object _gate = new();
    private Task<StorageClient>? _made;

    public GcsBucketStore() : this(CreateDefaultAsync)
    {
    }

    /// <summary>
    /// On Cloud Run the service's own account is asked for directly. Application Default Credentials would first
    /// probe for the metadata server, and the library remembers a probe that timed out for the life of the process:
    /// one slow moment while an instance starts would leave it without credentials until it is replaced.
    /// </summary>
    private static Task<StorageClient> CreateDefaultAsync() =>
        RunsOnCloudRun(Environment.GetEnvironmentVariable)
            ? new StorageClientBuilder { GoogleCredential = GoogleCredential.FromComputeCredential() }.BuildAsync()
            : StorageClient.CreateAsync();

    /// <summary>
    /// Whether this is a Cloud Run service using the account it runs as: Cloud Run sets <c>K_SERVICE</c>, and a
    /// credentials file named in <c>GOOGLE_APPLICATION_CREDENTIALS</c> still takes precedence.
    /// </summary>
    public static bool RunsOnCloudRun(Func<string, string?> environment) =>
        !string.IsNullOrEmpty(environment("K_SERVICE"))
        && string.IsNullOrEmpty(environment("GOOGLE_APPLICATION_CREDENTIALS"));

    /// <summary>For tests: makes the client with <paramref name="create"/>.</summary>
    public GcsBucketStore(Func<Task<StorageClient>> create) => _create = create;

    /// <summary>The client, made once. Callers share one attempt; a failed attempt is forgotten.</summary>
    public async Task<StorageClient> ClientAsync()
    {
        Task<StorageClient> attempt;
        lock (_gate)
            attempt = _made ??= _create();

        try
        {
            return await attempt;
        }
        catch
        {
            lock (_gate)
            {
                if (ReferenceEquals(_made, attempt))
                    _made = null;
            }
            throw;
        }
    }

    public async Task<bool> ExistsAsync(BucketLocation location, CancellationToken ct = default)
    {
        var client = await ClientAsync();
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
        var client = await ClientAsync();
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
        var client = await ClientAsync();
        await client.DeleteObjectAsync(location.Bucket, location.ObjectName, cancellationToken: ct);
    }

    public async Task<byte[]?> ReadAsync(BucketLocation location, CancellationToken ct = default)
    {
        var client = await ClientAsync();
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
