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
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Sigyll.Common.Data;

namespace Sigyll.Common.Services.Publishing;

/// <summary>A file under a publishing location: <c>crl/Lab CA.crl</c> is folder <c>crl</c>, file <c>Lab CA.crl</c>.</summary>
public sealed record PublishLocation(string Folder, string FileName);

/// <summary>
/// Where a CA's CRL and certificate are published. The certificates a CA has issued say where relying parties
/// will look: their CRL distribution point names the CA's CRL, and their authority information access names the
/// CA's certificate. Publishing follows those addresses, so a profile's address templates and the files Sigyll
/// writes can't drift apart. A CA that has issued nothing yet uses the default layout.
/// </summary>
public static class PublishedLocations
{
    public static PublishLocation DefaultCrl(string caName) => new("crls", $"{caName}.crl");
    public static PublishLocation DefaultCertificate(string caName) => new("certs", $"{caName}.cer");

    /// <summary>How many of a CA's newest end-entity certificates are read for addresses.</summary>
    private const int IssuedSample = 10;

    /// <summary>The addresses naming a CA's CRL and its certificate, read from what it has issued.</summary>
    public sealed record Addresses(IReadOnlyList<string> Crl, IReadOnlyList<string> Certificate)
    {
        public static Addresses None { get; } = new([], []);
    }

    public static async Task<Addresses> IssuedAddressesAsync(SigyllDbContext db, int caId, CancellationToken ct = default)
    {
        var pems = await db.CaCertificates
            .Where(c => c.ParentId == caId && c.Id != caId)
            .Select(c => c.X509CertificatePem)
            .ToListAsync(ct);
        pems.AddRange(await db.IssuedCertificates
            .Where(i => i.IssuingCaCertificateId == caId)
            .OrderByDescending(i => i.Id)
            .Select(i => i.X509CertificatePem)
            .Take(IssuedSample)
            .ToListAsync(ct));

        var crl = new List<string>();
        var certificate = new List<string>();
        foreach (var pem in pems)
        {
            try
            {
                using var cert = X509Certificate2.CreateFromPem(pem);
                var read = Read(cert);
                crl.AddRange(read.Crl);
                certificate.AddRange(read.Certificate);
            }
            catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or ArgumentException or IOException)
            {
                // A certificate that can't be read names no address.
            }
        }

        return new Addresses(crl.Distinct().ToList(), certificate.Distinct().ToList());
    }

    /// <summary>The CRL and issuer-certificate addresses one certificate carries.</summary>
    public static Addresses Read(X509Certificate2 cert)
    {
        var crl = new List<string>();
        if (cert.Extensions["2.5.29.31"] is { } cdp)
        {
            foreach (var point in CrlDistPoint.GetInstance(Asn1Object.FromByteArray(cdp.RawData)).GetDistributionPoints())
            {
                if (point.DistributionPointName is not { Type: DistributionPointName.FullName } name)
                    continue;
                crl.AddRange(GeneralNames.GetInstance(name.Name).GetNames()
                    .Where(n => n.TagNo == GeneralName.UniformResourceIdentifier)
                    .Select(n => n.Name.ToString()!));
            }
        }

        var certificate = cert.Extensions.OfType<X509AuthorityInformationAccessExtension>()
            .SelectMany(aia => aia.EnumerateCAIssuersUris())
            .ToList();
        return new Addresses(crl, certificate);
    }

    /// <summary>
    /// The files under one base URL that <paramref name="addresses"/> name, or <paramref name="fallback"/> when none
    /// of them is under it. http and https addresses of the same host are the same site.
    /// </summary>
    public static IReadOnlyList<PublishLocation> Under(string baseUrl, IEnumerable<string> addresses, PublishLocation fallback)
    {
        if (!Uri.TryCreate(baseUrl.TrimEnd('/') + "/", UriKind.Absolute, out var site))
            return [fallback];

        var found = new List<PublishLocation>();
        foreach (var address in addresses)
        {
            if (!Uri.TryCreate(address, UriKind.Absolute, out var uri)
                || uri.Scheme is not ("http" or "https")
                || !string.Equals(uri.Host, site.Host, StringComparison.OrdinalIgnoreCase)
                || (uri.Port != site.Port && !(uri.IsDefaultPort && site.IsDefaultPort))
                || !uri.AbsolutePath.StartsWith(site.AbsolutePath, StringComparison.Ordinal))
                continue;

            var relative = Uri.UnescapeDataString(uri.AbsolutePath[site.AbsolutePath.Length..]);
            var slash = relative.LastIndexOf('/');
            var location = new PublishLocation(slash < 0 ? "" : relative[..slash], relative[(slash + 1)..]);
            if (location.FileName.Length > 0 && !found.Contains(location))
                found.Add(location);
        }

        return found.Count > 0 ? found : [fallback];
    }
}
