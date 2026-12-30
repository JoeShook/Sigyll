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

public class TrustDomain
{
    public int Id { get; set; }

    /// <summary>
    /// What the portal, its API clients and exports know this by (<see cref="PublicIds"/>). Set when the row is
    /// made, never changed, never given to another.
    /// </summary>
    public string PublicId { get; set; } = PublicIds.New(PublicIds.TrustDomain);

    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }

    public int CrlValidityDays { get; set; } = 7;

    public bool Enabled { get; set; } = true;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Folder under the Vault KV mount that this trust domain's certificates are exported to, e.g. "team-a".
    /// Set by the first export to Vault; after that only an Admin changes it.
    /// </summary>
    public string? VaultNamespace { get; set; }

    /// <summary>Whether operators can back up the whole trust domain to its Vault namespace in one go.</summary>
    public bool VaultBackupEnabled { get; set; }

    /// <summary>When the last full backup to Vault wrote at least one secret (UTC), and who ran it.</summary>
    public DateTime? VaultLastBackupAt { get; set; }
    public string? VaultLastBackupBy { get; set; }

    /// <summary>
    /// Whether this trust domain's CA keys must be held in an HSM (<see cref="CertSecurityLevels.IsHardware"/>).
    /// When set, a new root or intermediate needs an HSM-held key, and a CA whose key is held in software cannot
    /// issue or re-sign. Only an Admin changes it.
    /// </summary>
    public bool RequireHardwareKeys { get; set; }

    /// <summary>
    /// Whether a post-quantum certificate may be issued under a classical CA anywhere up to the root (see
    /// <see cref="Entities.PqcChainPolicy"/>). Can't be <see cref="PqcChainPolicy.Require"/> while
    /// <see cref="RequireHardwareKeys"/> is set: no HSM provider makes post-quantum keys yet. Only an Admin changes it.
    /// </summary>
    public PqcChainPolicy PqcChainPolicy { get; set; }

    /// <summary>
    /// Whether an API client of the portal may ask the CA to make the key for a certificate in this trust domain
    /// and return it with the certificate as a P12. Off, such a client must send a CSR. Meant for test
    /// communities; only an Admin changes it.
    /// </summary>
    public bool ApiSoftwareP12 { get; set; }

    /// <summary>
    /// Whether a P12 made for an API client holds the root certificate as well as the issuing CAs. On unless an
    /// Admin switches it off.
    /// </summary>
    public bool ApiP12IncludesRoot { get; set; } = true;

    /// <summary>
    /// The CA in this trust domain that signs orders from the portal and its API. Not set, the only CA that can
    /// sign does (an intermediate before a root); where several can, orders are refused until an Admin chooses
    /// (see <see cref="Services.OrderIssuer"/>).
    /// </summary>
    public int? OrderIssuingCaId { get; set; }

    /// <summary>
    /// The certificate profiles this trust domain offers; certificates are issued in it from these only. A new
    /// trust domain starts with every profile (see <see cref="Services.TrustDomainProfiles"/>).
    /// </summary>
    public ICollection<TrustDomainCertificateProfile> OfferedProfiles { get; set; } = new List<TrustDomainCertificateProfile>();

    /// <summary>
    /// The trust frameworks this trust domain adopted, each with its settings here
    /// (<see cref="Services.Frameworks.TrustFramework"/>). A new trust domain adopts none; only an Admin changes
    /// them. Issuance reads them in a query of its own (<see cref="Services.Frameworks.AdoptedFrameworks.LoadAsync"/>),
    /// never from this list.
    /// </summary>
    public ICollection<TrustDomainFramework> Frameworks { get; set; } = new List<TrustDomainFramework>();

    public ICollection<TrustDomainBaseUrl> BaseUrls { get; set; } = new List<TrustDomainBaseUrl>();
    public ICollection<CaCertificate> CaCertificates { get; set; } = new List<CaCertificate>();
    public ICollection<DidDocument> DidDocuments { get; set; } = new List<DidDocument>();
    public ICollection<IssuedCredential> IssuedCredentials { get; set; } = new List<IssuedCredential>();
}
