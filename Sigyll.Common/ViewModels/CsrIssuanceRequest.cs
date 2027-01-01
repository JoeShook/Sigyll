#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Contracts;

namespace Sigyll.Common.ViewModels;

/// <summary>
/// Request DTO for issuing an end-entity certificate from a caller-supplied PKCS#10 CSR.
/// The CA uses the public key and subject from the CSR and never sees the requester's private key.
/// Consumed by the internal RA issuance API (the portal) and by tests.
/// </summary>
public class CsrIssuanceRequest
{
    /// <summary>
    /// What stands behind the order: its route, who asked, and on whose word its names and exchange purposes are
    /// taken. Required, so no caller reaches the issuance core without saying.
    /// </summary>
    public required Services.Issuance.IssuanceEvidence Evidence { get; init; }

    /// <summary>The issuing CA. Required — CSR issuance always produces a CA-signed end-entity cert.</summary>
    public int IssuingCaCertificateId { get; set; }

    /// <summary>Profile (classification) that defines extensions, EKU/KU, and validity.</summary>
    public int ProfileId { get; set; }

    /// <summary>Trust domain the certificate belongs to.</summary>
    public int TrustDomainId { get; set; }

    /// <summary>The PKCS#10 certificate signing request, PEM-encoded.</summary>
    public string CsrPem { get; set; } = string.Empty;

    /// <summary>
    /// The subject to give the certificate in place of the CSR's, as an X.500 name ("CN=a, O=b, C=US").
    /// Null or empty: the CSR's subject as it is.
    /// </summary>
    public string? SubjectDnOverride { get; set; }

    /// <summary>Who this was issued for, added to the audit trail's entry (e.g. the API client that asked).</summary>
    public string? AuditNote { get; set; }

    /// <summary>The client id of the portal's API client the certificate is for; null when it is not for one.</summary>
    public string? ApiClientId { get; set; }

    /// <summary>The portal's permanent id of the organization the certificate is for; null when it is for none.</summary>
    public string? RaOrganizationId { get; set; }

    /// <summary>The id of the portal account answerable for the order; null when the portal named none.</summary>
    public string? RaRequesterId { get; set; }

    /// <summary>Whom the app said it was asking for, as it wrote it; null when it said nothing or no app ordered.</summary>
    public string? RaRequestedFor { get; set; }

    /// <summary>Friendly display name; defaults to the CSR subject CN when empty.</summary>
    public string CertificateName { get; set; } = string.Empty;

    /// <summary>Authoritative SAN set to place on the certificate (profile/portal-driven).</summary>
    public List<SanEntry> SubjectAltNames { get; set; } = [];

    public DateTimeOffset? NotBefore { get; set; }
    public DateTimeOffset? NotAfter { get; set; }

    /// <summary>Override for the issuer's signing provider; null uses the configured provider.</summary>
    public string? SigningProviderOverride { get; set; }

    /// <summary>
    /// When this issuance is a renewal (re-key), the ID of the IssuedCertificate being
    /// replaced. The new certificate records the lineage link and Version = predecessor + 1.
    /// </summary>
    public int? RenewalOfCertificateId { get; set; }

    /// <summary>
    /// Has the certificate signed by a CA made for it and thrown away (<see cref="Services.ThrowawayIssuer"/>) in
    /// place of the issuing CA: everything else about it is what the profile calls for, and nobody trusts who
    /// signed it. Only a recipe sets this (<see cref="Services.Recipes.RecipeFault.Untrusted"/>); nothing a caller
    /// of the RA API sends reaches it.
    /// </summary>
    internal bool UntrustedIssuer { get; set; }
}

/// <summary>
/// Result of CSR-based issuance. Carries the issued certificate and chain as PEM so the caller
/// (the RA portal) can return them without any private-key material.
/// </summary>
public class CsrIssuanceResult : CertificateIssuanceResult
{
    /// <summary>The issued end-entity certificate, PEM-encoded.</summary>
    public string? CertificatePem { get; set; }

    /// <summary>The issuing chain (issuer up to root), PEM-encoded, in order.</summary>
    public string? ChainPem { get; set; }

    public static new CsrIssuanceResult Failure(string error) =>
        new() { Success = false, Error = error };

    /// <summary>A failure whoever asked can do something about, of one of the kinds in <see cref="IssuanceRefusals"/>.</summary>
    public static CsrIssuanceResult Failure(string error, string refusalKind) =>
        new() { Success = false, Error = error, RefusalKind = refusalKind };

    /// <summary>One of <see cref="IssuanceRefusals"/>; null when the reason is Sigyll's own.</summary>
    public string? RefusalKind { get; set; }

    /// <summary>The id of the issuance gate's rule that refused the order; null when none did.</summary>
    public string? RefusedByRule { get; set; }

    /// <summary>The order was understood and is not allowed: a rule of the issuance gate refused it.</summary>
    public static CsrIssuanceResult Refusal(string error, string ruleId) =>
        new()
        {
            Success = false, Error = error, Refused = true, RefusedByRule = ruleId,
            RefusalKind = Services.Issuance.IssuanceGate.RefusalKind(ruleId),
        };
}
