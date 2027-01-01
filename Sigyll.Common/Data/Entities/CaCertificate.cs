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

/// <summary>Where a certificate's private key is held.</summary>
public enum CertSecurityLevel : byte
{
    /// <summary>In a P12 file stored by Sigyll.</summary>
    Software = 0,
    /// <summary>In a FIPS 140-3 hardware security module.</summary>
    Fips1403 = 1,
    /// <summary>
    /// In a key service or token that protects it in software: GCP Cloud KMS at the software level, Vault Transit,
    /// SoftHSM, or a PKCS #11 token not configured as a hardware HSM.
    /// </summary>
    CloudKms = 2,
    /// <summary>In GCP Cloud HSM: a Cloud KMS key with protection level HSM (FIPS 140-2 Level 3).</summary>
    CloudHsm = 3,
}

public static class CertSecurityLevels
{
    /// <summary>Whether the key is held in a hardware security module.</summary>
    public static bool IsHardware(this CertSecurityLevel level) =>
        level is CertSecurityLevel.Fips1403 or CertSecurityLevel.CloudHsm;
}

public class CaCertificate
{
    public int Id { get; set; }

    public int TrustDomainId { get; set; }
    public TrustDomain TrustDomain { get; set; } = null!;

    /// <summary>
    /// Null for root CAs; set for intermediates pointing to their issuing CA.
    /// </summary>
    public int? ParentId { get; set; }
    public CaCertificate? Parent { get; set; }

    /// <summary>
    /// The certificate profile the CA certificate was made with. Null for one that was imported, and for one made
    /// before this was kept.
    /// </summary>
    public int? ProfileId { get; set; }
    public CertificateProfile? Profile { get; set; }

    public string Name { get; set; } = string.Empty;
    public string Subject { get; set; } = string.Empty;
    public string X509CertificatePem { get; set; } = string.Empty;
    public byte[]? EncryptedPfxBytes { get; set; }
    public string? PfxPassword { get; set; }
    public string Thumbprint { get; set; } = string.Empty;
    public string SerialNumber { get; set; } = string.Empty;
    public string KeyAlgorithm { get; set; } = "RSA";
    public int KeySize { get; set; } = 4096;
    public DateTime NotBefore { get; set; }
    public DateTime NotAfter { get; set; }
    public string? CrlDistributionPoint { get; set; }
    public string? AuthorityInfoAccessUri { get; set; }
    public CertSecurityLevel CertSecurityLevel { get; set; } = CertSecurityLevel.Software;
    public string? StoreProviderHint { get; set; }
    public bool IsRevoked { get; set; }
    public DateTime? RevokedAt { get; set; }
    public int RevocationReason { get; set; }

    /// <summary>
    /// 1-based renewal generation within this CA's lineage. Incremented each time the CA
    /// is re-keyed (renewed); the first issuance is version 1.
    /// </summary>
    public int Version { get; set; } = 1;

    /// <summary>
    /// The CA certificate this one was renewed from (its direct predecessor), or null for
    /// the first issuance.
    /// </summary>
    public int? RenewalOfId { get; set; }
    public CaCertificate? RenewalOf { get; set; }
    public bool Enabled { get; set; } = true;
    public bool AutoRenew { get; set; } = true;
    /// <summary>Left out of the full trust domain backup to Vault (set on every generation of a renewal lineage).</summary>
    public bool VaultBackupExcluded { get; set; }
    /// <summary>When this certificate was last written to Vault (UTC); a renewal of one that was is offered as an update.</summary>
    public DateTime? VaultExportedAt { get; set; }
    public bool IsArchived { get; set; }
    public DateTime? ArchivedAt { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// When this CA's published addresses were first set (UTC), by an operator or from the default layout. Null
    /// until then: the addresses are filled in the first time they can be (see <c>CaAddresses.EnsureFilledAsync</c>).
    /// </summary>
    public DateTime? AddressesSetAt { get; set; }

    /// <summary>
    /// The hash this CA signs certificates and CRLs with (SHA256, SHA384 or SHA512). Null means the one that goes
    /// with its key; a post-quantum CA uses none. Read it through <c>CaSignatureHash</c>.
    /// </summary>
    public string? SignatureHash { get; set; }

    /// <summary>
    /// True for a CA from before the hash belonged to the CA, until it has been given the hash its certificate
    /// profiles used (see <c>CaSignatureHash.FillAllAsync</c>). A new CA never has it set.
    /// </summary>
    public bool SignatureHashPending { get; set; }

    public bool IsRootCa => ParentId == null;

    public ICollection<CaCertificate> Children { get; set; } = new List<CaCertificate>();
    public ICollection<IssuedCertificate> IssuedCertificates { get; set; } = new List<IssuedCertificate>();
    public ICollection<Crl> Crls { get; set; } = new List<Crl>();
    public ICollection<SupersededCaCertificate> SupersededCertificates { get; set; } = new List<SupersededCaCertificate>();
    public ICollection<CaPublishedAddress> PublishedAddresses { get; set; } = new List<CaPublishedAddress>();
}
