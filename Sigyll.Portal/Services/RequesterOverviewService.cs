#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services;

/// <summary>Where one of a person's certificates stands today.</summary>
public enum CertificateState
{
    InUse,
    ExpiresSoon,
    Expired,
    Revoked,
}

/// <summary>A certificate the portal issued to a person, as their own pages list it.</summary>
/// <param name="RequestId">The request that produced it; its page has the downloads and the history.</param>
/// <param name="NotAfter">When it stops being valid (UTC), or null when the stored certificate can't be read.</param>
public sealed record MyCertificate(
    int RequestId, string Subject, string ProfileName, string TrustDomainName, string? SerialNumber,
    DateTime? IssuedAt, DateTime? NotAfter, bool Revoked)
{
    /// <summary>A certificate this close to its end is called out, so there is time to replace it.</summary>
    public static readonly TimeSpan SoonWindow = TimeSpan.FromDays(30);

    public CertificateState StateAt(DateTime utcNow) =>
        Revoked ? CertificateState.Revoked
        : NotAfter is not { } end ? CertificateState.InUse
        : end <= utcNow ? CertificateState.Expired
        : end - utcNow <= SoonWindow ? CertificateState.ExpiresSoon
        : CertificateState.InUse;

    /// <summary>Whole days left, never below zero; null when the end is not known.</summary>
    public int? DaysLeftAt(DateTime utcNow) =>
        NotAfter is { } end ? Math.Max(0, (int)Math.Floor((end - utcNow).TotalDays)) : null;
}

/// <summary>A request that has not reached its end, as the person's home lists it.</summary>
public sealed record OpenRequest(int Id, string Subject, string ProfileName, RequestStatus Status, DateTime CreatedAt);

/// <summary>
/// What a signed-in person has in the portal: their certificates and the requests still under way. Read-only, and
/// always for one account.
/// </summary>
public class RequesterOverviewService(PortalDbContext db, CatalogService catalog)
{
    private static readonly RequestStatus[] Ended =
    [
        RequestStatus.Issued, RequestStatus.Rejected, RequestStatus.Failed, RequestStatus.Closed, RequestStatus.Revoked,
    ];

    /// <summary>Every certificate issued to <paramref name="userId"/>, the one that ends first at the top.</summary>
    public async Task<IReadOnlyList<MyCertificate>> CertificatesAsync(string userId, CancellationToken ct = default)
    {
        var rows = await db.CertificateRequests.AsNoTracking()
            .Where(r => r.RequesterId == userId && r.CertificatePem != null
                && (r.Status == RequestStatus.Issued || r.Status == RequestStatus.Revoked))
            .Select(r => new
            {
                r.Id, r.SubjectDn, r.ProfileName, r.TrustDomainName, r.SerialNumber, r.IssuedAt, r.Status, r.CertificatePem,
            })
            .ToListAsync(ct);

        return rows
            .Select(r => new MyCertificate(r.Id, r.SubjectDn, r.ProfileName, r.TrustDomainName, r.SerialNumber,
                r.IssuedAt, NotAfter(r.CertificatePem!), r.Status == RequestStatus.Revoked))
            .OrderBy(c => c.Revoked)
            .ThenBy(c => c.NotAfter ?? DateTime.MaxValue)
            .ToList();
    }

    /// <summary>The requests of <paramref name="userId"/> that are still under way, newest first.</summary>
    public async Task<IReadOnlyList<OpenRequest>> OpenRequestsAsync(string userId, CancellationToken ct = default)
    {
        var rows = await db.CertificateRequests.AsNoTracking()
            .Where(r => r.RequesterId == userId && !Ended.Contains(r.Status))
            .OrderByDescending(r => r.Id)
            .ToListAsync(ct);

        // A request still under way is for the profile as it is now, so it shows the name the profile has now.
        var offered = await catalog.GetCatalogAsync(ct);
        return [.. rows.Select(r => new OpenRequest(r.Id, r.SubjectDn, offered.NameOf(r).Profile, r.Status, r.CreatedAt))];
    }

    /// <summary>How many requests, anyone's, wait for a reviewer. For staff.</summary>
    public Task<int> WaitingForReviewAsync(CancellationToken ct = default) =>
        db.CertificateRequests.CountAsync(r => r.Status == RequestStatus.PendingRaApproval, ct);

    private static DateTime? NotAfter(string pem)
    {
        try
        {
            using var certificate = X509Certificate2.CreateFromPem(pem);
            return certificate.NotAfter.ToUniversalTime();
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}
