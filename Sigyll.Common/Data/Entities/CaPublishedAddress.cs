#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Data.Entities;

/// <summary>Which of a CA's two published files an address is for.</summary>
public enum CaAddressKind
{
    /// <summary>The CA's CRL: a certificate's CRL Distribution Point.</summary>
    Crl = 0,
    /// <summary>The CA's own certificate: a certificate's Authority Information Access (CA issuers).</summary>
    Certificate = 1,
}

/// <summary>
/// One address a CA's CRL or certificate is published at. The addresses belong to the CA: every certificate it
/// issues names the ones marked <see cref="IsWritten"/>, and Sigyll publishes to all of them that lie under a
/// publishing location of the CA's trust domain.
/// </summary>
public class CaPublishedAddress
{
    public int Id { get; set; }

    public int CaCertificateId { get; set; }
    public CaCertificate CaCertificate { get; set; } = null!;

    public CaAddressKind Kind { get; set; }

    /// <summary>The full http or https address, in the form a certificate carries it (percent-encoded).</summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>
    /// Whether certificates this CA issues name the address. One that is not is only published at: certificates
    /// issued earlier, or by another tool, still point there.
    /// </summary>
    public bool IsWritten { get; set; }

    public int SortOrder { get; set; }
}
