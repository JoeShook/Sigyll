#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.ViewModels;

/// <summary>
/// Wording for the Certificate Explorer summary strip and the tree's status icons.
/// Kept off the page so the labels can be checked without rendering Blazor.
/// </summary>
public static class CertificateSummaryText
{
    /// <summary>First and last eight characters of a thumbprint, so the strip stays one line.</summary>
    public static string ShortThumbprint(string? thumbprint)
    {
        if (string.IsNullOrWhiteSpace(thumbprint))
            return "";

        var compact = new string(thumbprint.Where(static c => c is not (' ' or ':' or '\t')).ToArray());
        if (compact.Length <= 16)
            return compact;

        return string.Concat(compact.AsSpan(0, 8), "…", compact.AsSpan(compact.Length - 8));
    }

    /// <summary>Trusted, Untrusted, or Not checked. Null means validation has not run.</summary>
    public static string ChainStatus(bool? trusted) => trusted switch
    {
        true => "Trusted",
        false => "Untrusted",
        _ => "Not checked"
    };

    /// <summary>
    /// The tree stores a warning while it is built; chain validation sets the same fact on a link.
    /// Either one is enough to show the mixed-chain badge.
    /// </summary>
    public static bool ShowMixedChain(string? treeWarning, bool chainLinkWarns) =>
        !string.IsNullOrEmpty(treeWarning) || chainLinkWarns;

    public static string StatusLabel(CertificateStatus status) => status switch
    {
        CertificateStatus.Valid => "valid",
        CertificateStatus.Expiring => "expiring",
        CertificateStatus.Expired => "expired",
        CertificateStatus.Revoked => "revoked",
        CertificateStatus.Untrusted => "untrusted",
        CertificateStatus.Stale => "superseded",
        _ => "unknown status"
    };

    /// <summary>Accessible name for a tree glyph: the role, then the status the color encodes.</summary>
    public static string RoleStatusLabel(string? role, CertificateStatus status)
    {
        var roleLabel = role switch
        {
            "RootCA" => "Root CA",
            "IntermediateCA" => "Intermediate CA",
            "CRL" => "Certificate revocation list",
            "EndEntity" => "End-entity certificate",
            _ => "Certificate"
        };
        return $"{roleLabel}, {StatusLabel(status)}";
    }
}
