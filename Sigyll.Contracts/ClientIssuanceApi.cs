#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Contracts;

/// <summary>
/// Sent by the portal to the CA core (<c>POST /api/ra/issue-for-client</c>) when an approved API client asks for a
/// certificate. Either the client made its own key and sends a CSR, or (where the trust domain allows it) the CA
/// makes the key and returns it with the certificate as a P12 protected by the password the client supplied.
/// The portal has already checked that the client may use this trust domain and profile.
/// </summary>
public class ClientIssuanceApiRequest
{
    /// <summary>The trust domain's id from the catalog (<c>td_...</c>).</summary>
    public string? TrustDomainId { get; set; }

    /// <summary>The profile's id from the catalog (<c>prof_...</c>). The id of a profile that was merged into
    /// another means the one that stayed.</summary>
    public string? ProfileId { get; set; }

    /// <summary>
    /// The API client's client id. Required: the CA keeps it with the certificate, and revokes the certificate only
    /// for that client.
    /// </summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>The API client as the CA's audit trail names it.</summary>
    public string ClientRef { get; set; } = string.Empty;

    /// <summary>Who the client says asked for the certificate (free text from the client), for the audit trail.</summary>
    public string? RequesterRef { get; set; }

    /// <summary>The client's PKCS#10 request, PEM. Set this, or <see cref="KeyAlgorithm"/> with <see cref="P12Password"/>.</summary>
    public string? CsrPem { get; set; }

    /// <summary>The key the CA is to make: one of <see cref="ClientKeyAlgorithms.All"/>.</summary>
    public string? KeyAlgorithm { get; set; }

    /// <summary>The password for the returned P12. Always the client's own; the CA never makes one up or keeps it.</summary>
    public string? P12Password { get; set; }

    /// <summary>The subject to give the certificate. Null: the CSR's subject, or CN = the first SAN.</summary>
    public ClientSubject? Subject { get; set; }

    /// <summary>The Subject Alternative Names, placed on the certificate as given and in this order.</summary>
    public List<ApiSanEntry> RequestedSans { get; set; } = [];

    /// <summary>How long the certificate is to be valid. Null: the profile's own. Never longer than the profile's.</summary>
    public int? ValidityDays { get; set; }

    /// <summary>Set when the client is renewing a certificate it holds, not ordering a new one.</summary>
    public bool Renewal { get; set; }

    /// <summary>
    /// The exchange purpose codes the client is authorized for; an empty list for none. Required: the CA refuses
    /// an order that leaves it out, and refuses a URI name that carries any other code.
    /// </summary>
    public List<string>? AuthorizedExchangePurposes { get; set; }

    /// <summary>
    /// The portal's permanent id (<c>org_...</c>) of the organization the client acts for, which the CA keeps with
    /// every certificate it makes; null when it acts for none. Required with any <see cref="AuthorizedExchangePurposes"/>:
    /// withdrawing one of them revokes only certificates of the organization it was authorized for.
    /// </summary>
    public string? OrganizationId { get; set; }

    /// <summary>Who stands behind the order, for the CA to keep and show with the certificate. Null from a portal
    /// that does not say; the certificate is then kept without a person.</summary>
    public OrderOrigin? Origin { get; set; }
}

/// <summary>The parts of a subject name an API client may set.</summary>
public class ClientSubject
{
    /// <summary>CN.</summary>
    public string? CommonName { get; set; }

    /// <summary>O.</summary>
    public string? Organization { get; set; }

    /// <summary>OU.</summary>
    public string? OrganizationalUnit { get; set; }

    /// <summary>L.</summary>
    public string? Locality { get; set; }

    /// <summary>ST.</summary>
    public string? StateOrProvince { get; set; }

    /// <summary>Two letters (ISO 3166-1).</summary>
    public string? Country { get; set; }
}

/// <summary>The keys the CA will make for an API client.</summary>
public static class ClientKeyAlgorithms
{
    public static readonly IReadOnlyList<string> All =
        ["RSA-2048", "RSA-3072", "RSA-4096", "ECDSA-P256", "ECDSA-P384", "ECDSA-P521", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
}

/// <summary>Result of <see cref="ClientIssuanceApiRequest"/>.</summary>
public class ClientIssuanceApiResult
{
    public bool Success { get; set; }

    /// <summary>Populated on failure with a human-readable reason.</summary>
    public string? Error { get; set; }

    /// <summary>True when the failure is a refusal by policy (the trust domain does not allow it), not a bad request.</summary>
    public bool Refused { get; set; }

    /// <summary>With <see cref="Refused"/>: the order asked the CA for a key, and the trust domain makes none for API clients.</summary>
    public bool NoServerMadeKeys { get; set; }

    /// <summary>With <see cref="Refused"/>: a name is of a type the certificate profile does not list.</summary>
    public bool NameTypeNotListed { get; set; }

    public string? CertificatePem { get; set; }

    /// <summary>The issuing chain (issuer up to root), PEM, in order.</summary>
    public string? ChainPem { get; set; }

    public string? SerialNumber { get; set; }
    public string? Thumbprint { get; set; }
    public string? Subject { get; set; }
    public string? KeyAlgorithm { get; set; }
    public DateTime? NotBefore { get; set; }
    public DateTime? NotAfter { get; set; }

    /// <summary>
    /// The certificate and its new private key as a P12 (base64), when the CA made the key. It holds the issuing
    /// CAs too, and the root only where the trust domain says so. The CA keeps neither the P12 nor the key.
    /// </summary>
    public string? Pkcs12Base64 { get; set; }

    public static ClientIssuanceApiResult Failure(string error, bool refused = false) =>
        new() { Success = false, Error = error, Refused = refused };
}

/// <summary>
/// Sent by the portal to the CA core (<c>POST /api/ra/revoke-for-client</c>) to revoke one end-entity certificate
/// an API client was issued. The CA refuses it when the certificate was not issued to that client.
/// </summary>
public class ClientRevocationApiRequest
{
    /// <summary>Serial number (hex, as returned on issuance).</summary>
    public string SerialNumber { get; set; } = string.Empty;

    /// <summary>RFC 5280 reason code. Null: unspecified (0).</summary>
    public int? Reason { get; set; }

    /// <summary>The client id of the API client the certificate was issued to. Required.</summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>The API client as the CA's audit trail names it.</summary>
    public string ClientRef { get; set; } = string.Empty;

    /// <summary>Who ordered it: the client itself or a staff account, for the audit trail.</summary>
    public string RequestedBy { get; set; } = string.Empty;
}

/// <summary>Result of <see cref="ClientRevocationApiRequest"/>.</summary>
public class ClientRevocationApiResult
{
    public bool Success { get; set; }
    public string? Error { get; set; }

    /// <summary>True when the certificate was already revoked: nothing changed.</summary>
    public bool AlreadyRevoked { get; set; }

    public DateTime? RevokedAt { get; set; }

    /// <summary>A problem publishing the new CRL; the revocation itself stands.</summary>
    public string? CrlError { get; set; }

    public static ClientRevocationApiResult Failure(string error) => new() { Success = false, Error = error };
}
