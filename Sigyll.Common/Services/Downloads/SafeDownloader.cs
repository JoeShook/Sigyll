#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sigyll.Common.Data;
using Sigyll.Common.Security;

namespace Sigyll.Common.Services.Downloads;

/// <summary>How a download ended.</summary>
public enum SafeDownloadStatus
{
    /// <summary>The file was read.</summary>
    Downloaded,

    /// <summary>The address lies under no safe download URL, or redirects to one that does not. Nothing was asked of it.</summary>
    NotListed,

    /// <summary>The address is listed, and no file came back: no answer, an error status, or a file over the size limit.</summary>
    NoAnswer,
}

/// <summary>What a download gave.</summary>
/// <param name="Problem">Why there is no file, in words an operator can act on; null when there is one.</param>
/// <param name="FetchedFrom">The address the file was read from, which is the https form when an https entry covered an http address.</param>
public sealed record SafeDownload(SafeDownloadStatus Status, byte[]? Bytes, string? Problem, Uri? FetchedFrom = null)
{
    public bool Succeeded => Status == SafeDownloadStatus.Downloaded;
}

/// <summary>Limits on one download.</summary>
public sealed record SafeDownloadLimits
{
    /// <summary>Largest file read. A CRL of a busy CA runs to megabytes; nothing a certificate points at is larger than this.</summary>
    public long MaxBytes { get; init; } = 20 * 1024 * 1024;

    /// <summary>How long the whole download may take, redirects included.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Redirects followed, each to an address that is itself listed.</summary>
    public int MaxRedirects { get; init; } = 3;
}

/// <summary>
/// The one way Sigyll downloads a CRL or a CA certificate from an address a certificate carries. An address is
/// fetched only when it lies under a safe download URL an Admin listed (<see cref="SafeDownloadList"/>); with none
/// listed, nothing is fetched. A redirect is followed only to an address that is listed too.
/// </summary>
[NoOperatorCheck("Downloads for a caller that has already been checked; of the CA's data it reads only the list of safe download URLs.")]
public sealed class SafeDownloader(
    IDbContextFactory<SigyllDbContext> dbFactory,
    IHttpClientFactory httpClientFactory,
    ILogger<SafeDownloader> logger,
    SafeDownloadLimits? limits = null)
{
    /// <summary>The named HTTP client downloads go through. It must not follow redirects itself.</summary>
    public const string ClientName = "SigyllSafeDownload";

    /// <summary>Where an Admin lists a safe download URL, as refusals say it.</summary>
    public const string WhereToList = "An Admin lists it under Safe download URLs in the menu.";

    private readonly SafeDownloadLimits _limits = limits ?? new SafeDownloadLimits();

    /// <summary>The safe download URLs as listed now.</summary>
    public async Task<List<string>> ListedAsync(CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.SafeDownloadUrls.AsNoTracking().OrderBy(u => u.Url).Select(u => u.Url).ToListAsync(ct);
    }

    /// <summary>
    /// Downloads the file at <paramref name="address"/>. <paramref name="fresh"/> asks caches on the way for the
    /// current file, which matters for a CRL.
    /// </summary>
    public async Task<SafeDownload> GetAsync(string address, bool fresh = false, CancellationToken ct = default)
    {
        var listed = await ListedAsync(ct);
        var target = SafeDownloadList.Resolve(listed, address);
        if (target == null)
            return NotListed(address);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(_limits.Timeout);
        try
        {
            var client = httpClientFactory.CreateClient(ClientName);
            for (var redirects = 0; ; redirects++)
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, fresh ? Fresh(target) : target);
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);

                if ((int)response.StatusCode is >= 300 and < 400 && response.Headers.Location is { } location)
                {
                    var next = location.IsAbsoluteUri ? location : new Uri(target, location);
                    if (redirects >= _limits.MaxRedirects)
                        return new SafeDownload(SafeDownloadStatus.NoAnswer, null,
                            $"{address} redirects more than {_limits.MaxRedirects} times.", target);

                    var allowed = SafeDownloadList.Resolve(listed, next);
                    if (allowed == null)
                    {
                        logger.LogWarning("Did not follow the redirect from {Address} to {Target}: it is not under a safe download URL", target, next);
                        return new SafeDownload(SafeDownloadStatus.NotListed, null,
                            $"{address} redirects to {next.GetLeftPart(UriPartial.Path)}, which is not under a safe download URL. {WhereToList}", target);
                    }

                    target = allowed;
                    continue;
                }

                if (!response.IsSuccessStatusCode)
                    return new SafeDownload(SafeDownloadStatus.NoAnswer, null,
                        $"{target.GetLeftPart(UriPartial.Path)} answered HTTP {(int)response.StatusCode} {response.ReasonPhrase}".TrimEnd() + ".", target);

                if (response.Content.Headers.ContentLength > _limits.MaxBytes)
                    return TooLarge(target);

                var bytes = await ReadAsync(response, timeout.Token);
                return bytes == null ? TooLarge(target) : new SafeDownload(SafeDownloadStatus.Downloaded, bytes, null, target);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new SafeDownload(SafeDownloadStatus.NoAnswer, null,
                $"{target.GetLeftPart(UriPartial.Path)} did not answer within {_limits.Timeout.TotalSeconds:0} seconds.", target);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidOperationException)
        {
            logger.LogWarning("Could not download {Address}: {Reason}", target, ex.Message);
            return new SafeDownload(SafeDownloadStatus.NoAnswer, null,
                $"{target.GetLeftPart(UriPartial.Path)} could not be reached: {(ex.InnerException ?? ex).Message}", target);
        }
    }

    private static SafeDownload NotListed(string address) => new(SafeDownloadStatus.NotListed, null,
        $"{address} was not downloaded: it is not under a safe download URL. {WhereToList}");

    private SafeDownload TooLarge(Uri target) => new(SafeDownloadStatus.NoAnswer, null,
        $"{target.GetLeftPart(UriPartial.Path)} is larger than {_limits.MaxBytes / (1024 * 1024)} MB and was not read.", target);

    /// <summary>The body, or null when it runs past the limit: a server need not say how long it is.</summary>
    private async Task<byte[]?> ReadAsync(HttpResponseMessage response, CancellationToken ct)
    {
        await using var body = await response.Content.ReadAsStreamAsync(ct);
        using var kept = new MemoryStream();
        var buffer = new byte[81920];
        int read;
        while ((read = await body.ReadAsync(buffer, ct)) > 0)
        {
            if (kept.Length + read > _limits.MaxBytes)
                return null;
            kept.Write(buffer, 0, read);
        }

        return kept.ToArray();
    }

    private static Uri Fresh(Uri target) =>
        new UriBuilder(target)
        {
            Query = (target.Query.Length > 1 ? target.Query[1..] + "&" : "") + $"_t={DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}",
        }.Uri;
}
