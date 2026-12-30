#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Data.Entities;

/// <summary>
/// A certificate a CA had before it was signed again with the same key. It stays valid until it expires, so when
/// the CA is revoked its issuer's CRL lists this one too.
/// </summary>
public class SupersededCaCertificate
{
    public int Id { get; set; }

    public int CaCertificateId { get; set; }
    public CaCertificate CaCertificate { get; set; } = null!;

    public string SerialNumber { get; set; } = string.Empty;
    public string Thumbprint { get; set; } = string.Empty;
    public string X509CertificatePem { get; set; } = string.Empty;
    public DateTime NotBefore { get; set; }
    public DateTime NotAfter { get; set; }

    /// <summary>When the CA was signed again, or an import brought this certificate in (UTC).</summary>
    public DateTime SupersededAt { get; set; }
}
