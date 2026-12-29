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
/// Request DTO for certificate issuance. Designed for use by UI, CLI, or API consumers.
/// </summary>
public class CertificateIssuanceRequest
{
    /// <summary>
    /// The ID of the issuing CA certificate. Null for self-signed root CA generation.
    /// </summary>
    public int? IssuingCaCertificateId { get; set; }

    /// <summary>
    /// The profile that defines extensions, key parameters, and defaults.
    /// </summary>
    public int ProfileId { get; set; }

    /// <summary>
    /// The key to make, by name (<c>RSA-3072</c>, <c>ECDSA-P384</c>, <c>ML-DSA-65</c>): one the profile allows.
    /// Null makes the profile's default key.
    /// </summary>
    public string? KeyAlgorithm { get; set; }

    /// <summary>
    /// The trustDomain this certificate belongs to.
    /// </summary>
    public int TrustDomainId { get; set; }

    /// <summary>
    /// The X.500 distinguished name for the certificate subject.
    /// Example: "CN=My Cert, O=My Org, C=US"
    /// </summary>
    public string SubjectDn { get; set; } = string.Empty;

    /// <summary>
    /// A friendly display name for the certificate in the UI.
    /// </summary>
    public string CertificateName { get; set; } = string.Empty;

    /// <summary>
    /// Subject Alternative Name entries to include in the certificate.
    /// </summary>
    public List<SanEntry> SubjectAltNames { get; set; } = [];

    /// <summary>
    /// For a profile that makes a CA: the new CA's own published addresses, as the operator confirmed them. Null
    /// gives the default layout under the trust domain's base URLs. The addresses this certificate itself carries
    /// are never a request's to choose: they are its issuing CA's.
    /// </summary>
    public IReadOnlyList<Services.Publishing.CaAddressEntry>? NewCaAddresses { get; set; }

    /// <summary>
    /// Certificate validity start. Defaults to UtcNow if not specified.
    /// </summary>
    public DateTimeOffset? NotBefore { get; set; }

    /// <summary>
    /// Certificate validity end. Defaults to NotBefore + profile.ValidityDays if not specified.
    /// </summary>
    public DateTimeOffset? NotAfter { get; set; }

    /// <summary>
    /// Password for the exported PFX (PKCS#12) file containing the private key.
    /// Not required when using a remote signing provider (e.g. Vault Transit).
    /// </summary>
    public string PfxPassword { get; set; } = string.Empty;

    /// <summary>
    /// Override for the signing provider to use for this request.
    /// "local" = PFX-based local signing (default).
    /// "vault-transit" = HashiCorp Vault Transit remote signing.
    /// Null = use the globally configured provider.
    /// </summary>
    public string? SigningProviderOverride { get; set; }

    /// <summary>
    /// When this issuance is a renewal (re-key), the ID of the certificate being replaced
    /// (a CaCertificate for CA profiles, an IssuedCertificate for end-entity profiles).
    /// The new certificate records the lineage link and Version = predecessor + 1.
    /// </summary>
    public int? RenewalOfCertificateId { get; set; }

    /// <summary>
    /// An issued certificate this one belongs with (e.g. the signing half of a Direct PQC pair).
    /// The new certificate carries an RFC 9763 RelatedCertificate extension hashing it. Local signing only.
    /// </summary>
    public int? RelatedCertificateId { get; set; }
}

/// <summary>
/// Request DTO for re-signing an existing certificate with the same key pair.
/// Creates a new certificate with a new serial number and validity period,
/// but preserves the original private key and SKI so downstream chains remain valid.
/// </summary>
public class CertificateResignRequest
{
    /// <summary>
    /// The database ID of the existing certificate to re-sign.
    /// Must be a CaCertificate (Root or Intermediate) with a private key.
    /// </summary>
    public int ExistingCertificateId { get; set; }

    /// <summary>
    /// "CaCertificate" or "IssuedCertificate".
    /// </summary>
    public string EntityType { get; set; } = "CaCertificate";

    /// <summary>
    /// New validity start. Defaults to UtcNow if not specified.
    /// </summary>
    public DateTimeOffset? NotBefore { get; set; }

    /// <summary>
    /// New validity end. Defaults to NotBefore + original validity duration if not specified.
    /// </summary>
    public DateTimeOffset? NotAfter { get; set; }

    /// <summary>
    /// Replace the CRL and issuer addresses the certificate carries with its issuing CA's current written addresses.
    /// Everything else stays as it is. Not for a self-signed certificate, which names no issuer.
    /// </summary>
    public bool UseIssuerAddresses { get; set; }

    /// <summary>
    /// Password for the exported PFX containing the (same) private key.
    /// </summary>
    public string PfxPassword { get; set; } = string.Empty;
}

/// <summary>
/// A single Subject Alternative Name entry.
/// </summary>
public record SanEntry(SanType Type, string Value);

/// <summary>
/// The type of Subject Alternative Name.
/// </summary>
public enum SanType
{
    Uri,
    Dns,
    Email,
    IpAddress,

    /// <summary>
    /// A National Provider Identifier carried as an otherName (OID 2.16.840.1.113883.4.6, UTF8String).
    /// The value is the 10-digit NPI; see <see cref="Sigyll.Common.Services.NpiNumber"/>.
    /// </summary>
    Npi
}

/// <summary>
/// Result DTO returned after certificate issuance.
/// </summary>
public class CertificateIssuanceResult
{
    public bool Success { get; set; }
    public string? Error { get; set; }

    /// <summary>With a failure: the order was understood and a rule of the issuance gate refused it.</summary>
    public bool Refused { get; set; }

    /// <summary>
    /// The database ID of the newly created certificate entity.
    /// </summary>
    public int? EntityId { get; set; }

    /// <summary>
    /// "CaCertificate" for Root/Intermediate CAs, "IssuedCertificate" for end-entity certs.
    /// </summary>
    public string? EntityType { get; set; }

    public string? Thumbprint { get; set; }
    public string? SerialNumber { get; set; }

    /// <summary>
    /// The TEFCA conformance check of an end-entity certificate issued from a TEFCA profile (see
    /// <see cref="Services.Tefca.TefcaConformanceService.IsTefcaProfile"/>); null for other issuances. Failures
    /// are reported, not enforced: the certificate is issued either way.
    /// </summary>
    public IReadOnlyList<Services.Tefca.ConformanceCheckResult>? ConformanceResults { get; set; }

    /// <summary>
    /// Things the operator should know about a certificate that was issued anyway, such as a post-quantum certificate
    /// under a classical CA in a trust domain whose policy is <see cref="Data.Entities.PqcChainPolicy.Warn"/>. They
    /// are also written to the audit trail.
    /// </summary>
    public List<string> Warnings { get; set; } = [];

    public static CertificateIssuanceResult Failure(string error) =>
        new() { Success = false, Error = error };
}
