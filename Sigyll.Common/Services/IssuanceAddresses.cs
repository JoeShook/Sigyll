#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services.Publishing;

namespace Sigyll.Common.Services;

/// <summary>The CRL and issuer addresses one certificate is issued with.</summary>
public sealed record IssuanceAddresses(IReadOnlyList<string> Cdp, IReadOnlyList<string> Aia)
{
    public static readonly IssuanceAddresses None = new([], []);

    /// <summary>The semicolon-joined form stored beside a CA certificate, or null when there is none.</summary>
    public string? CdpColumn => Cdp.Count > 0 ? string.Join(";", Cdp) : null;

    /// <inheritdoc cref="CdpColumn"/>
    public string? AiaColumn => Aia.Count > 0 ? string.Join(";", Aia) : null;
}

/// <summary>
/// Decides the CRL Distribution Point and Authority Information Access addresses of a certificate. The issuance core
/// calls this for every certificate. The addresses are the issuing CA's own (<see cref="CaAddresses"/>): the
/// certificate profile says only whether a certificate carries them, and no caller can name others.
/// </summary>
public static class IssuanceAddressRules
{
    /// <summary>
    /// The addresses to issue with, or why there are none. A self-signed certificate has no issuer to point at.
    /// Otherwise a profile that includes an address always yields at least one, or an error: a certificate that
    /// should say where its CRL is never goes out without it.
    /// </summary>
    public static async Task<(IssuanceAddresses? Addresses, string? Error)> ResolveAsync(
        SigyllDbContext db, CertificateProfile profile, CaCertificate? issuingCa, CancellationToken ct = default)
    {
        if (issuingCa == null || (!profile.IncludeCdp && !profile.IncludeAia))
            return (IssuanceAddresses.None, null);

        await CaAddresses.EnsureFilledAsync(db, issuingCa, ct);
        var set = await CaAddresses.OfAsync(db, issuingCa.Id, ct);
        var cdp = profile.IncludeCdp ? set.Written(CaAddressKind.Crl) : [];
        var aia = profile.IncludeAia ? set.Written(CaAddressKind.Certificate) : [];

        if (profile.IncludeCdp && cdp.Count == 0)
            return (null, Missing(profile, issuingCa, "a CRL address", "CRL"));
        if (profile.IncludeAia && aia.Count == 0)
            return (null, Missing(profile, issuingCa, "an issuer address", "certificate"));

        return (new IssuanceAddresses(cdp, aia), null);
    }

    /// <summary>What a caller is told when the CA has no address the profile calls for.</summary>
    public static string Missing(CertificateProfile profile, CaCertificate issuingCa, string address, string file) =>
        $"Certificate Profile '{profile.Name}' includes {address}, and CA '{issuingCa.Name}' has no {file} address to write " +
        "into certificates. Set one under Published addresses on the CA's page.";
}
