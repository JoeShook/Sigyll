#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;

namespace Sigyll.Common.Services.Downloads;

/// <summary>A URL an Admin could list with one click, and the trust domains whose base URL it comes from.</summary>
public sealed record SafeDownloadSuggestion(string Url, IReadOnlyList<string> TrustDomains);

/// <summary>What listing a URL did.</summary>
/// <param name="Error">Why nothing was listed; null when it was.</param>
public sealed record SafeDownloadAddResult(SafeDownloadUrl? Listed, string? Error);

/// <summary>
/// The safe download URLs as an Admin keeps them (<see cref="SafeDownloadList"/> says what one covers, and
/// <see cref="SafeDownloader"/> is what obeys them). Every change is in the audit trail.
/// </summary>
public sealed class SafeDownloadService(
    IDbContextFactory<SigyllDbContext> dbFactory, IOperatorContext operatorContext, AuditTrail? audit = null, TimeProvider? time = null)
{
    private readonly AuditTrail _audit = audit ?? new AuditTrail(dbFactory, operatorContext);
    private readonly TimeProvider _time = time ?? TimeProvider.System;

    /// <summary>The listed URLs, in order of host and folder.</summary>
    public async Task<List<SafeDownloadUrl>> GetAllAsync(CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.View);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.SafeDownloadUrls.AsNoTracking().OrderBy(u => u.Url).ToListAsync(ct);
    }

    /// <summary>
    /// The trust domains' base URLs that no listed URL covers yet, in their https form: an https entry covers the
    /// http addresses certificates name as well. Nothing here is safe until an Admin lists it.
    /// </summary>
    public async Task<List<SafeDownloadSuggestion>> SuggestionsAsync(CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.View);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var listed = await db.SafeDownloadUrls.AsNoTracking().Select(u => u.Url).ToListAsync(ct);
        var baseUrls = await db.TrustDomainBaseUrls.AsNoTracking()
            .OrderBy(b => b.TrustDomain.Name).ThenBy(b => b.SortOrder)
            .Select(b => new { b.Url, TrustDomain = b.TrustDomain.Name })
            .ToListAsync(ct);

        return baseUrls
            .Select(b => new { Suggested = Suggested(b.Url), b.Url, b.TrustDomain })
            .Where(b => b.Suggested != null && SafeDownloadList.Resolve(listed, Probe(b.Url)) == null)
            .GroupBy(b => b.Suggested!, StringComparer.Ordinal)
            .Select(g => new SafeDownloadSuggestion(g.Key, g.Select(b => b.TrustDomain).Distinct().ToList()))
            .ToList();

        // A file directly under the base URL: covered exactly when the base URL is.
        static string Probe(string baseUrl) => baseUrl.TrimEnd('/') + "/x";

        // An http base URL on its usual port is offered as https, which covers both. One on a port of its own is
        // offered as it is: there is no telling where its https would answer.
        static string? Suggested(string baseUrl)
        {
            if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
                return null;
            var form = uri.Scheme == "http" && uri.IsDefaultPort ? new UriBuilder(uri) { Scheme = "https", Port = -1 }.Uri : uri;
            return SafeDownloadList.Normalize(form.GetLeftPart(UriPartial.Path)).Url;
        }
    }

    /// <summary>Lists a URL. From then on addresses under it are downloaded.</summary>
    public async Task<SafeDownloadAddResult> AddAsync(string? typed, CancellationToken ct = default)
    {
        var identity = await operatorContext.DemandAsync(Permission.Administer);

        var (url, error) = SafeDownloadList.Normalize(typed);
        if (url == null)
            return new SafeDownloadAddResult(null, error);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        if (await db.SafeDownloadUrls.AnyAsync(u => u.Url == url, ct))
            return new SafeDownloadAddResult(null, $"{url} is already listed.");

        var entity = new SafeDownloadUrl { Url = url, CreatedBy = identity.Name, CreatedAt = _time.GetUtcNow().UtcDateTime };
        db.SafeDownloadUrls.Add(entity);
        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(identity, AuditActions.SafeDownloadUrlAdded, Target(entity),
            $"{url} listed as a safe download URL. CRLs and CA certificates at addresses under it are now downloaded.", ct: ct);
        return new SafeDownloadAddResult(entity, null);
    }

    /// <summary>Takes a URL off the list. Addresses only it covered are no longer downloaded.</summary>
    public async Task RemoveAsync(int id, CancellationToken ct = default)
    {
        var identity = await operatorContext.DemandAsync(Permission.Administer);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var entity = await db.SafeDownloadUrls.FindAsync([id], ct);
        if (entity == null)
            return;

        db.SafeDownloadUrls.Remove(entity);
        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(identity, AuditActions.SafeDownloadUrlRemoved, Target(entity),
            $"{entity.Url} taken off the safe download URLs. Addresses only it covered are no longer downloaded.", ct: ct);
    }

    private static AuditTarget Target(SafeDownloadUrl url) => new("SafeDownloadUrl", url.Id, url.Url);
}
