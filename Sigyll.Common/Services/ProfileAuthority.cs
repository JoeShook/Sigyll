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
using Sigyll.Common.Data.Entities;

namespace Sigyll.Common.Services;

/// <summary>
/// Only a CA profile makes a certificate that can sign others. A client or server profile is what requesters, ACME
/// accounts and API clients are issued from, so it may neither mark its certificates as a CA (basic constraints,
/// RFC 5280 §4.2.1.9) nor give them the keyCertSign key usage (§4.2.1.3). Held where a profile is saved or imported,
/// and again by issuance for a profile stored before the rule.
/// </summary>
public static class ProfileAuthority
{
    public static bool IsCa(CertificateType type) => type is CertificateType.RootCa or CertificateType.IntermediateCa;

    /// <summary>Why certificates from this profile could sign others when they must not; null when they cannot.</summary>
    public static string? Problem(CertificateProfile profile) => Problem(
        profile.Name, profile.CertificateType, profile.IsBasicConstraintsCa, (X509KeyUsageFlags)profile.KeyUsageFlags);

    public static string? Problem(string? name, CertificateType type, bool basicConstraintsCa, X509KeyUsageFlags keyUsage)
    {
        if (IsCa(type))
            return null;

        var signs = keyUsage.HasFlag(X509KeyUsageFlags.KeyCertSign);
        if (!basicConstraintsCa && !signs)
            return null;

        var what = basicConstraintsCa && signs
            ? "is marked as a CA and has the Certificate Signing key usage"
            : basicConstraintsCa ? "is marked as a CA" : "has the Certificate Signing key usage";
        return $"Certificate Profile '{name}' is for a client or server certificate but {what}. " +
               "Only a Root CA or Intermediate CA profile makes a certificate that can sign others.";
    }
}
