#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;

namespace Sigyll.Common.Services.Publishing;

/// <summary>
/// Puts an issuing CA's certificate and CRL at the addresses its certificates name. A certificate says where its
/// issuer's certificate and CRL are; a relying party that follows those addresses must find the files. The issuance
/// core calls this for every certificate before signing, so no way of ordering one can skip it.
/// </summary>
public static class IssuerPublishing
{
    /// <summary>
    /// Makes sure the CA's certificate and its current CRL are at every one of <paramref name="cdp"/> and
    /// <paramref name="aia"/> that lies under a publishing location of the CA's trust domain. A file already there
    /// is left alone. Returns why a file could not be written, or null. An address outside every publishing
    /// location is someone else's to publish and is not checked here.
    /// </summary>
    public static async Task<string?> EnsureAsync(
        SigyllDbContext db, PublishedFiles files, CaCertificate ca,
        IReadOnlyList<string> cdp, IReadOnlyList<string> aia, ILogger logger, CancellationToken ct = default)
    {
        if (cdp.Count == 0 && aia.Count == 0)
            return null;

        var sites = await db.TrustDomainBaseUrls
            .Where(bu => bu.TrustDomainId == ca.TrustDomainId && bu.PublishingBasePath != null && bu.PublishingBasePath != "")
            .OrderBy(bu => bu.SortOrder).ThenBy(bu => bu.Id)
            .ToListAsync(ct);
        if (sites.Count == 0)
            return null;

        byte[]? certificate = null;
        byte[]? crl = null;
        var crlRead = false;

        foreach (var site in sites)
        {
            foreach (var location in Named(site.Url, aia))
            {
                try
                {
                    if (await files.ExistsAsync(site.PublishingBasePath!, location.Folder, location.FileName, ct))
                        continue;

                    certificate ??= Der(ca);
                    var path = await files.WriteAsync(site.PublishingBasePath!, location.Folder, location.FileName, certificate, ct);
                    logger.LogInformation("Published the certificate of CA '{CaName}' to {Path}", ca.Name, path);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "Could not publish the certificate of CA '{CaName}' at {Folder}/{File}",
                        ca.Name, location.Folder, location.FileName);
                    return $"The certificate of CA '{ca.Name}' could not be published at {Shown(location)} under {site.Url}, " +
                           $"where the new certificate would say it is: {ex.Message}";
                }
            }

            foreach (var location in Named(site.Url, cdp))
            {
                try
                {
                    if (await files.ExistsAsync(site.PublishingBasePath!, location.Folder, location.FileName, ct))
                        continue;

                    if (!crlRead)
                    {
                        crlRead = true;
                        crl = await db.Crls
                            .Where(c => c.CaCertificateId == ca.Id && !c.IsArchived)
                            .OrderByDescending(c => c.CrlNumber)
                            .Select(c => c.RawBytes)
                            .FirstOrDefaultAsync(ct);
                    }

                    if (crl == null)
                    {
                        // The CRL job makes a CA's first CRL and publishes it under the names its certificates carry.
                        logger.LogWarning(
                            "CA '{CaName}' has no CRL yet; {Folder}/{File} stays empty until one is generated",
                            ca.Name, location.Folder, location.FileName);
                        continue;
                    }

                    var path = await files.WriteAsync(site.PublishingBasePath!, location.Folder, location.FileName, crl, ct);
                    logger.LogInformation("Published the CRL of CA '{CaName}' to {Path}", ca.Name, path);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "Could not publish the CRL of CA '{CaName}' at {Folder}/{File}",
                        ca.Name, location.Folder, location.FileName);
                    return $"The CRL of CA '{ca.Name}' could not be published at {Shown(location)} under {site.Url}, " +
                           $"where the new certificate would say it is: {ex.Message}";
                }
            }
        }

        return null;
    }

    /// <summary>
    /// The same for the addresses the CA's unexpired certificates already carry: a file that went missing, or was
    /// never written, is put back.
    /// </summary>
    public static async Task<string?> EnsureIssuedAsync(
        SigyllDbContext db, PublishedFiles files, CaCertificate ca, ILogger logger, CancellationToken ct = default)
    {
        var issued = await PublishedLocations.IssuedAddressesAsync(db, ca.Id, ct);
        return await EnsureAsync(db, files, ca, issued.Crl, issued.Certificate, logger, ct);
    }

    /// <summary>The files under this site that the addresses name; none when no address is under it.</summary>
    private static IEnumerable<PublishLocation> Named(string siteUrl, IReadOnlyList<string> addresses)
    {
        if (addresses.Count == 0)
            return [];

        var nothing = new PublishLocation("", "");
        return PublishedLocations.Under(siteUrl, addresses, nothing).Where(l => l != nothing);
    }

    private static string Shown(PublishLocation location) =>
        location.Folder.Length > 0 ? $"{location.Folder}/{location.FileName}" : location.FileName;

    private static byte[] Der(CaCertificate ca)
    {
        using var cert = X509Certificate2.CreateFromPem(ca.X509CertificatePem);
        return cert.RawData;
    }
}
