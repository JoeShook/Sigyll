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
/// Puts a CA's certificate and CRL at the CA's published addresses. A certificate says where its issuer's
/// certificate and CRL are; a relying party that follows those addresses must find the files. The issuance core
/// calls this for every certificate before signing, so no way of ordering one can skip it.
/// </summary>
public static class IssuerPublishing
{
    /// <summary>
    /// Makes sure the CA's certificate, and its current CRL unless <paramref name="crl"/> is false, are at every
    /// one of the CA's addresses that lies under a publishing location of its trust domain. A file already there is
    /// left alone. Returns why a file could not be written, or null. An address outside every publishing location
    /// is someone else's to publish and is not checked here.
    /// </summary>
    public static async Task<string?> EnsureAsync(
        SigyllDbContext db, PublishedFiles files, CaCertificate ca, ILogger logger, bool crl = true,
        CancellationToken ct = default)
    {
        foreach (var target in await CaAddresses.PublishTargetsAsync(db, ca, CaAddressKind.Certificate, ct))
        {
            if (await WriteIfMissingAsync(files, ca, target, "certificate", () => Task.FromResult<byte[]?>(Der(ca)), logger, ct) is { } failed)
                return failed;
        }

        if (!crl)
            return null;

        byte[]? current = null;
        var read = false;
        foreach (var target in await CaAddresses.PublishTargetsAsync(db, ca, CaAddressKind.Crl, ct))
        {
            if (await WriteIfMissingAsync(files, ca, target, "CRL", CurrentCrlAsync, logger, ct) is { } failed)
                return failed;
        }

        return null;

        async Task<byte[]?> CurrentCrlAsync()
        {
            if (read)
                return current;

            read = true;
            return current = await db.Crls
                .Where(c => c.CaCertificateId == ca.Id && !c.IsArchived && c.SignatureValid)
                .OrderByDescending(c => c.CrlNumber)
                .Select(c => c.RawBytes)
                .FirstOrDefaultAsync(ct);
        }
    }

    private static async Task<string?> WriteIfMissingAsync(
        PublishedFiles files, CaCertificate ca, CaPublishTarget target, string what, Func<Task<byte[]?>> bytes,
        ILogger logger, CancellationToken ct)
    {
        var location = target.Location;
        try
        {
            if (await files.ExistsAsync(target.BasePath, location.Folder, location.FileName, ct))
                return null;

            var content = await bytes();
            if (content == null)
            {
                // The CRL job signs a CA's first CRL and publishes it at the CA's addresses.
                logger.LogWarning("CA '{CaName}' has no {What} yet; {Folder}/{File} stays empty until one is generated",
                    ca.Name, what, location.Folder, location.FileName);
                return null;
            }

            var path = await files.WriteAsync(target.BasePath, location.Folder, location.FileName, content, ct);
            logger.LogInformation("Published the {What} of CA '{CaName}' to {Path}", what, ca.Name, path);
            return null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Could not publish the {What} of CA '{CaName}' at {Folder}/{File}",
                what, ca.Name, location.Folder, location.FileName);
            var shown = location.Folder.Length > 0 ? $"{location.Folder}/{location.FileName}" : location.FileName;
            return $"The {what} of CA '{ca.Name}' could not be published at {shown} under {target.SiteUrl}, " +
                   $"where its certificates say it is: {ex.Message}";
        }
    }

    private static byte[] Der(CaCertificate ca)
    {
        using var cert = X509Certificate2.CreateFromPem(ca.X509CertificatePem);
        return cert.RawData;
    }
}
