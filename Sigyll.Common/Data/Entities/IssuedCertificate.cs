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

public class IssuedCertificate
{
    public int Id { get; set; }

    public int IssuingCaCertificateId { get; set; }
    public CaCertificate IssuingCaCertificate { get; set; } = null!;

    public int? ProfileId { get; set; }
    public CertificateProfile? Profile { get; set; }

    public string Name { get; set; } = string.Empty;
    public string Subject { get; set; } = string.Empty;
    public string? SubjectAltNames { get; set; }
    public string X509CertificatePem { get; set; } = string.Empty;
    public byte[]? EncryptedPfxBytes { get; set; }
    public string? PfxPassword { get; set; }
    public string Thumbprint { get; set; } = string.Empty;
    public string SerialNumber { get; set; } = string.Empty;
    public string KeyAlgorithm { get; set; } = "RSA";
    public int KeySize { get; set; } = 2048;
    public DateTime NotBefore { get; set; }
    public DateTime NotAfter { get; set; }
    public bool IsRevoked { get; set; }
    public DateTime? RevokedAt { get; set; }
    public int RevocationReason { get; set; }

    /// <summary>
    /// 1-based renewal generation within this certificate's lineage. Incremented each time
    /// the certificate is re-keyed (renewed); the first issuance is version 1.
    /// </summary>
    public int Version { get; set; } = 1;

    /// <summary>
    /// The certificate this one was renewed from (its direct predecessor), or null for the
    /// first issuance. Basis for renewal lineage and future ACME ARI "replaces" support.
    /// </summary>
    public int? RenewalOfId { get; set; }
    public IssuedCertificate? RenewalOf { get; set; }
    public CertSecurityLevel CertSecurityLevel { get; set; } = CertSecurityLevel.Software;
    public string? StoreProviderHint { get; set; }
    public bool Enabled { get; set; } = true;
    public bool AutoRenew { get; set; } = true;
    /// <summary>Left out of the full trust domain backup to Vault (set on every generation of a renewal lineage).</summary>
    public bool VaultBackupExcluded { get; set; }
    /// <summary>When this certificate was last written to Vault (UTC); a renewal of one that was is offered as an update.</summary>
    public DateTime? VaultExportedAt { get; set; }
    public bool IsArchived { get; set; }
    public DateTime? ArchivedAt { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>The portal (the registration authority) asked for the certificate. The portal can revoke no other.</summary>
    public bool IssuedThroughRa { get; set; }

    /// <summary>
    /// The portal's API client the certificate was issued to, by its client id; null when it was not issued to one.
    /// Only a revocation for that client is carried out.
    /// </summary>
    public string? ApiClientId { get; set; }

    /// <summary>
    /// The portal's permanent id (<c>org_...</c>) of the organization the certificate was issued for; null when it was
    /// for none, and on a certificate from before this was kept. The portal withdraws an exchange purpose from one
    /// organization, and no other organization's certificate is revoked for it.
    /// </summary>
    public string? RaOrganizationId { get; set; }

    /// <summary>
    /// The id in the portal of the account answerable for the order: the person who made the request, or the owner
    /// of the app that ordered. Null when the portal named none, and on a certificate from before this was kept.
    /// What the account is called is in <see cref="RaParty"/>.
    /// </summary>
    public string? RaRequesterId { get; set; }

    /// <summary>
    /// Whom the app said it was asking for, as the app wrote it. A note for people to read: nothing is looked up
    /// by it. Null when the app said nothing, or no app ordered.
    /// </summary>
    public string? RaRequestedFor { get; set; }
}
