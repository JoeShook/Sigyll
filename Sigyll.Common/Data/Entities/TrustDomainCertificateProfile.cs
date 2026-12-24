#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Data.Entities;

/// <summary>
/// One certificate profile a trust domain offers: certificates are issued in the trust domain only from the
/// profiles it has a row for. See <see cref="Services.TrustDomainProfiles"/>.
/// </summary>
public class TrustDomainCertificateProfile
{
    public int TrustDomainId { get; set; }
    public TrustDomain TrustDomain { get; set; } = null!;

    public int CertificateProfileId { get; set; }
    public CertificateProfile CertificateProfile { get; set; } = null!;
}
