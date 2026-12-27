#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services.Publishing;

namespace Sigyll.Common.Services;

/// <summary>
/// The CRL Distribution Point and Authority Information Access extensions a certificate gets when it is re-signed
/// with its issuing CA's current addresses. An extension the certificate does not carry is not added, and an OCSP
/// address in its Authority Information Access is kept.
/// </summary>
public sealed class ReaddressedExtensions
{
    private const string CdpOid = "2.5.29.31";
    private const string AiaOid = "1.3.6.1.5.5.7.1.1";

    private readonly X509Extension? _cdp;
    private readonly X509Extension? _aia;

    private ReaddressedExtensions(X509Extension? cdp, X509Extension? aia, IssuanceAddresses addresses)
    {
        _cdp = cdp;
        _aia = aia;
        Addresses = addresses;
    }

    /// <summary>The addresses the re-signed certificate carries.</summary>
    public IssuanceAddresses Addresses { get; }

    /// <summary>The extension to write in place of <paramref name="existing"/>, or null to keep it.</summary>
    public X509Extension? Replacing(X509Extension existing) => existing.Oid?.Value switch
    {
        CdpOid => _cdp,
        AiaOid => _aia,
        _ => null,
    };

    /// <summary>Whether the extension is one this replaces.</summary>
    public static bool IsAddress(X509Extension extension) => extension.Oid?.Value is CdpOid or AiaOid;

    public static async Task<(ReaddressedExtensions? Extensions, string? Error)> ForAsync(
        SigyllDbContext db, X509Certificate2 certificate, CaCertificate issuingCa, CancellationToken ct = default)
    {
        var carried = PublishedLocations.Read(certificate);
        var hasCdp = certificate.Extensions[CdpOid] != null;
        var aiaExtension = certificate.Extensions.OfType<X509AuthorityInformationAccessExtension>().FirstOrDefault();
        var hasIssuerAddress = carried.Certificate.Count > 0;
        if (!hasCdp && !hasIssuerAddress)
            return (null, "The certificate carries no CRL or issuer address, so there is nothing to change.");

        await CaAddresses.EnsureFilledAsync(db, issuingCa, ct);
        var set = await CaAddresses.OfAsync(db, issuingCa.Id, ct);
        var crl = hasCdp ? set.Written(CaAddressKind.Crl) : [];
        var issuer = hasIssuerAddress ? set.Written(CaAddressKind.Certificate) : [];

        if (hasCdp && crl.Count == 0)
            return (null, $"CA '{issuingCa.Name}' has no CRL address to write into certificates. Set one under Published addresses on the CA's page.");
        if (hasIssuerAddress && issuer.Count == 0)
            return (null, $"CA '{issuingCa.Name}' has no certificate address to write into certificates. Set one under Published addresses on the CA's page.");

        var cdp = hasCdp ? CertificateExtensionHelpers.MakeCdp(crl) : null;
        var aia = hasIssuerAddress
            ? new X509AuthorityInformationAccessExtension(aiaExtension!.EnumerateOcspUris(), issuer, aiaExtension.Critical)
            : null;
        return (new ReaddressedExtensions(cdp, aia, new IssuanceAddresses(crl, issuer)), null);
    }
}

/// <summary>
/// The check a re-signed certificate passes before it replaces the old one: same subject, same key and the same
/// extensions, signed by the same issuer and not outliving it. Only the serial number, the dates and, when asked for,
/// the CRL and issuer addresses may differ.
/// </summary>
public static class ResignCheck
{
    /// <summary>What differs that should not, each as a fragment that reads after "the new certificate"; empty when nothing does.</summary>
    public static IReadOnlyList<string> Differences(
        X509Certificate2 before, X509Certificate2 after, X509Certificate2? issuer, bool readdressed)
    {
        var found = new List<string>();

        if (!before.SubjectName.RawData.AsSpan().SequenceEqual(after.SubjectName.RawData))
            found.Add("has a different subject");
        if (!before.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(after.PublicKey.ExportSubjectPublicKeyInfo()))
            found.Add("has a different key");

        var was = before.Extensions.ToDictionary(e => e.Oid?.Value ?? string.Empty);
        var now = after.Extensions.ToDictionary(e => e.Oid?.Value ?? string.Empty);
        foreach (var oid in was.Keys.Except(now.Keys))
            found.Add($"lacks extension {oid}");
        foreach (var oid in now.Keys.Except(was.Keys))
            found.Add($"adds extension {oid}");
        foreach (var (oid, extension) in was)
        {
            if (!now.TryGetValue(oid, out var kept) || (readdressed && ReaddressedExtensions.IsAddress(extension)))
                continue;
            if (kept.Critical != extension.Critical || !kept.RawData.AsSpan().SequenceEqual(extension.RawData))
                found.Add($"changes extension {oid}");
        }

        if (after.NotAfter.ToUniversalTime() <= after.NotBefore.ToUniversalTime())
            found.Add("ends before it starts");

        if (issuer != null)
        {
            if (!after.IssuerName.RawData.AsSpan().SequenceEqual(issuer.SubjectName.RawData))
                found.Add($"names '{after.Issuer}' as its issuer, not '{issuer.Subject}'");
            if (after.NotAfter.ToUniversalTime() > issuer.NotAfter.ToUniversalTime())
                found.Add("outlives its issuer");
        }

        return found;
    }
}
