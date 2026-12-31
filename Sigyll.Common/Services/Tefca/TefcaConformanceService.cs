#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Common.Services.Downloads;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Frameworks;

namespace Sigyll.Common.Services.Tefca;

/// <summary>
/// Runs <see cref="TefcaConformanceChecker"/> on a certificate stored in Sigyll: an end-entity certificate issued here
/// or imported, with its issuing chain taken from the stored CAs. The query parameter that can carry an exchange
/// purpose is the TEFCA framework's setting in the certificate's trust domain (the one its issuing CA is in); where
/// that trust domain has not adopted TEFCA there is none, and only the fragment and last path segment are read.
/// </summary>
public class TefcaConformanceService
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly IOperatorContext _operator;
    private readonly IUrlReachabilityProbe? _probe;

    public TefcaConformanceService(
        IDbContextFactory<SigyllDbContext> dbFactory,
        IOperatorContext operatorContext,
        IUrlReachabilityProbe? probe = null)
    {
        _dbFactory = dbFactory;
        _operator = operatorContext;
        _probe = probe;
    }

    /// <summary>Whether CDP/AIA reachability can be probed (a probe is configured).</summary>
    public bool CanProbeReachability => _probe != null;

    /// <summary>
    /// Checks the stored end-entity certificate <paramref name="issuedCertificateId"/>. With
    /// <paramref name="probeReachability"/> and a configured probe, every CDP and AIA URL is fetched.
    /// Returns null when the certificate is not found.
    /// </summary>
    public async Task<IReadOnlyList<ConformanceCheckResult>?> CheckIssuedCertificateAsync(
        int issuedCertificateId, bool probeReachability = false, CancellationToken cancellationToken = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(cancellationToken);
        return await CheckAsync(db, issuedCertificateId,
            new TefcaConformanceOptions { ReachabilityProbe = probeReachability ? _probe : null }, cancellationToken);
    }

    /// <summary>
    /// Whether the trust domain of the stored end-entity certificate <paramref name="issuedCertificateId"/> (the one
    /// its issuing CA is in) follows TEFCA. Pages offer the check only where it does; false when it is not found.
    /// </summary>
    public async Task<bool> IsFollowedForAsync(int issuedCertificateId, CancellationToken cancellationToken = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(cancellationToken);
        return await TrustDomainFollowingAsync(db, issuedCertificateId, cancellationToken) is not null;
    }

    /// <summary>The certificate's trust domain when it follows TEFCA, otherwise null.</summary>
    private static async Task<int?> TrustDomainFollowingAsync(SigyllDbContext db, int issuedCertificateId, CancellationToken cancellationToken)
    {
        var trustDomainId = await db.IssuedCertificates.AsNoTracking()
            .Where(c => c.Id == issuedCertificateId)
            .Select(c => (int?)c.IssuingCaCertificate.TrustDomainId)
            .FirstOrDefaultAsync(cancellationToken);
        return trustDomainId is int id && await AdoptedFrameworks.TefcaOfTrustDomainAsync(db, id, cancellationToken) is not null
            ? id
            : null;
    }

    /// <summary>The role a profile's certificate type implies: client, server, or unknown for no profile.</summary>
    public static TefcaCertificateRole RoleOf(CertificateType? type) => type switch
    {
        CertificateType.EndEntityClient => TefcaCertificateRole.Client,
        CertificateType.EndEntityServer => TefcaCertificateRole.Server,
        _ => TefcaCertificateRole.Unknown,
    };

    /// <summary>
    /// The check issuance runs by itself: the same as <see cref="CheckAsync"/>, and only where the certificate's
    /// trust domain (the one its issuing CA is in) follows TEFCA. Null anywhere else. What the profile is called
    /// plays no part.
    /// </summary>
    internal static async Task<IReadOnlyList<ConformanceCheckResult>?> CheckWhereFollowedAsync(
        SigyllDbContext db, int issuedCertificateId, CancellationToken cancellationToken = default)
    {
        if (await TrustDomainFollowingAsync(db, issuedCertificateId, cancellationToken) is null)
            return null;

        return await CheckAsync(db, issuedCertificateId, new TefcaConformanceOptions(), cancellationToken);
    }

    /// <summary>
    /// Loads the end-entity certificate and its stored issuing chain (nearest first) and checks it, whatever its
    /// trust domain follows; the pages offer it only where <see cref="IsFollowedForAsync"/> says so. Returns null
    /// when the certificate is not found.
    /// <see cref="TefcaConformanceOptions.ExchangePurposeQueryParameter"/> is taken from the certificate's trust
    /// domain, whatever <paramref name="options"/> says.
    /// </summary>
    internal static async Task<IReadOnlyList<ConformanceCheckResult>?> CheckAsync(
        SigyllDbContext db, int issuedCertificateId, TefcaConformanceOptions options, CancellationToken cancellationToken = default)
    {
        var issued = await db.IssuedCertificates.AsNoTracking()
            .Where(c => c.Id == issuedCertificateId)
            .Select(c => new
            {
                c.X509CertificatePem,
                c.IssuingCaCertificateId,
                c.IssuingCaCertificate.TrustDomainId,
                ProfileType = c.Profile == null ? (CertificateType?)null : c.Profile.CertificateType,
            })
            .FirstOrDefaultAsync(cancellationToken);
        if (issued == null)
            return null;

        var tefca = await AdoptedFrameworks.TefcaOfTrustDomainAsync(db, issued.TrustDomainId, cancellationToken);
        options = new TefcaConformanceOptions
        {
            Environment = options.Environment,
            Role = options.Role == TefcaCertificateRole.Unknown ? RoleOf(issued.ProfileType) : options.Role,
            ExchangePurposeQueryParameter = tefca?.ExchangePurposeQueryParameter,
            SanFormatRule = options.SanFormatRule,
            ReachabilityProbe = options.ReachabilityProbe,
        };

        using var leaf = X509Certificate2.CreateFromPem(issued.X509CertificatePem);
        var issuers = new List<X509Certificate2>();
        try
        {
            int? nextId = issued.IssuingCaCertificateId;
            var seen = new HashSet<int>();
            while (nextId is int id && seen.Add(id) && seen.Count <= 16)
            {
                var ca = await db.CaCertificates.AsNoTracking()
                    .Where(c => c.Id == id)
                    .Select(c => new { c.X509CertificatePem, c.ParentId })
                    .FirstOrDefaultAsync(cancellationToken);
                if (ca == null)
                    break;
                issuers.Add(X509Certificate2.CreateFromPem(ca.X509CertificatePem));
                nextId = ca.ParentId;
            }

            return await TefcaConformanceChecker.CheckAsync(leaf, issuers, options, cancellationToken);
        }
        finally
        {
            foreach (var issuer in issuers)
                issuer.Dispose();
        }
    }
}

/// <summary>
/// Probes a CDP or AIA URL by downloading it through the <see cref="SafeDownloader"/>, so an address that is not
/// under a safe download URL is reported as such and never asked.
/// </summary>
public sealed class HttpUrlReachabilityProbe(SafeDownloader downloader) : IUrlReachabilityProbe
{
    public async Task<string?> ProbeAsync(Uri url, CancellationToken cancellationToken = default) =>
        (await downloader.GetAsync(url.AbsoluteUri, ct: cancellationToken)).Problem;
}
