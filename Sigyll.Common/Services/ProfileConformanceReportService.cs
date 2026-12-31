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
using Sigyll.Common.Data;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Frameworks;
using Sigyll.Common.ViewModels;

namespace Sigyll.Common.Services;

/// <summary>An issued certificate that does not carry what its certificate profile calls for.</summary>
public sealed record ProfileMismatch(
    int CertificateId, int TrustDomainId, string TrustDomain, string Profile, string IssuingCa, string Name,
    string Subject, string SerialNumber, string Thumbprint, DateTime NotAfter, bool IsRevoked,
    IReadOnlyList<string> Findings);

/// <summary>What a check of the issued certificates found.</summary>
/// <param name="Checked">Certificates compared with their profile.</param>
/// <param name="WithoutProfile">Certificates left out because no profile is recorded for them (imported ones).</param>
public sealed record ProfileMismatchReport(int Checked, int WithoutProfile, IReadOnlyList<ProfileMismatch> Mismatches);

/// <summary>
/// Finds end-entity certificates already issued that do not match their certificate profile, with the check the
/// issuance core applies to new ones (<see cref="ProfileConformance"/>). It reads only; nothing is changed.
/// A profile edited after a certificate was issued shows as a difference too: the comparison is with the profile
/// as it is now.
/// </summary>
public class ProfileConformanceReportService(IDbContextFactory<SigyllDbContext> dbFactory, IOperatorContext operatorContext)
{
    public async Task<ProfileMismatchReport> FindMismatchesAsync(CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.View);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var withoutProfile = await db.IssuedCertificates.CountAsync(c => !c.IsArchived && c.ProfileId == null, ct);
        var rows = await db.IssuedCertificates.AsNoTracking()
            .Where(c => !c.IsArchived && c.ProfileId != null)
            .OrderBy(c => c.IssuingCaCertificate.TrustDomain.Name).ThenBy(c => c.Name).ThenBy(c => c.Id)
            .Select(c => new
            {
                c.Id, c.Name, c.Subject, c.SerialNumber, c.Thumbprint, c.NotAfter, c.IsRevoked, c.X509CertificatePem,
                Profile = c.Profile!,
                CaId = c.IssuingCaCertificateId,
                CaName = c.IssuingCaCertificate.Name,
                CaPem = c.IssuingCaCertificate.X509CertificatePem,
                c.IssuingCaCertificate.TrustDomainId,
                TrustDomain = c.IssuingCaCertificate.TrustDomain.Name,
            })
            .ToListAsync(ct);

        // The types of name each trust domain's frameworks let any certificate carry.
        var optionalSanTypes = new Dictionary<int, IReadOnlyCollection<SanType>>();
        foreach (var trustDomainId in rows.Select(r => r.TrustDomainId).Distinct())
            optionalSanTypes[trustDomainId] = (await AdoptedFrameworks.LoadAsync(db, trustDomainId, ct)).OptionalSanTypes;

        var issuers = new Dictionary<int, X509Certificate2>();
        var mismatches = new List<ProfileMismatch>();
        try
        {
            foreach (var row in rows)
            {
                IReadOnlyList<string> findings;
                try
                {
                    if (!issuers.TryGetValue(row.CaId, out var issuer))
                        issuers[row.CaId] = issuer = X509Certificate2.CreateFromPem(row.CaPem);
                    using var certificate = X509Certificate2.CreateFromPem(row.X509CertificatePem);
                    findings = ProfileConformance.Check(certificate, row.Profile, issuer,
                        optionalSanTypes: optionalSanTypes[row.TrustDomainId]);
                }
                catch (Exception ex) when (ex is CryptographicException or ArgumentException or InvalidOperationException)
                {
                    findings = [$"could not be read: {ex.Message}"];
                }

                if (findings.Count > 0)
                    mismatches.Add(new ProfileMismatch(row.Id, row.TrustDomainId, row.TrustDomain, row.Profile.Name,
                        row.CaName, row.Name, row.Subject, row.SerialNumber, row.Thumbprint, row.NotAfter, row.IsRevoked,
                        findings));
            }
        }
        finally
        {
            foreach (var issuer in issuers.Values)
                issuer.Dispose();
        }

        return new ProfileMismatchReport(rows.Count, withoutProfile, mismatches);
    }
}
