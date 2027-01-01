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

public class CertificateChainNodeViewModel
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Subject { get; set; } = string.Empty;
    public string Thumbprint { get; set; } = string.Empty;
    public DateTime NotAfter { get; set; }
    public CertificateStatus Status { get; set; }

    /// <summary>
    /// The certificate itself was revoked here. <see cref="Status"/> is also Revoked when a CA above it was.
    /// </summary>
    public bool IsRevoked { get; set; }

    /// <summary>
    /// "RootCA", "IntermediateCA", "EndEntity", or "CRL".
    /// </summary>
    public string CertificateRole { get; set; } = string.Empty;

    /// <summary>
    /// Entity type for navigation: "CaCertificate", "IssuedCertificate", or "Crl".
    /// </summary>
    public string EntityType { get; set; } = string.Empty;

    /// <summary>
    /// Key storage type: "local", "vault-transit", or null (no private key / CRL).
    /// </summary>
    public string? KeyStorage { get; set; }

    /// <summary>
    /// For remote-keyed entries, the provider-specific key identifier (e.g. Vault Transit
    /// key name). Used to verify the key still exists in the remote provider.
    /// </summary>
    public string? KeyIdentifier { get; set; }

    /// <summary>
    /// For certificate nodes: what the certificate profile it was made with is called now. Null when none is on
    /// record: the certificate was imported, its profile was deleted, or it is a CA certificate from before that
    /// was kept.
    /// </summary>
    public string? ProfileName { get; set; }

    public bool IsSuperseded { get; set; }

    /// <summary>
    /// True when the certificate's expiry warning is switched off: it is being left to expire on
    /// purpose, so an expired or expiring status is shown without the alarm colour.
    /// </summary>
    public bool LeftToExpire { get; set; }

    /// <summary>
    /// For remote-keyed certificates (Vault Transit, GCP KMS): true when the remote
    /// signing key is missing in the provider (e.g. Vault dev mode was restarted).
    /// null = not checked or not applicable (local key).
    /// </summary>
    public bool? RemoteKeyMissing { get; set; }

    /// <summary>
    /// For CA nodes: freshness of the most recently published CRL. Surfaced on the tree
    /// row so operators can spot an expired CRL without expanding the node.
    /// </summary>
    public CrlFreshness LatestCrlFreshness { get; set; } = CrlFreshness.Missing;

    /// <summary>
    /// For CRL nodes: true when this is the most recent (highest CrlNumber) non-archived
    /// CRL for its issuing CA. Re-publishing only makes sense for the latest CRL.
    /// </summary>
    public bool IsLatestCrl { get; set; }

    /// <summary>
    /// For certificate nodes: set when the key is post-quantum but a CA above it, up to the root, is classical
    /// (RSA or ECDSA), so the chain gives no quantum protection. Says which CA; null otherwise.
    /// </summary>
    public string? MixedPqcChainWarning { get; set; }

    public List<CertificateChainNodeViewModel> Children { get; set; } = new();
}

public enum CrlFreshness
{
    Missing,
    Fresh,
    ExpiringSoon,
    Expired
}
