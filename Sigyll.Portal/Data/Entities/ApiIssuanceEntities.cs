#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Portal.Data.Entities;

/// <summary>
/// One Trust Domain and Certificate Profile pair an API client may ask for certificates from. Staff add and remove
/// them; a client with none can call the API but is issued nothing.
/// </summary>
public class ApiClientGrant
{
    public int Id { get; set; }

    public int ApiClientId { get; set; }
    public ApiClient ApiClient { get; set; } = null!;

    /// <summary>
    /// Which trust domain, by the CA's id for it (<c>td_...</c>). This is what the grant goes by. Null only on a
    /// grant made before ids whose trust domain the CA no longer has: such a grant gives nothing.
    /// </summary>
    public string? TrustDomainId { get; set; }

    /// <summary>Which certificate profile, by the CA's id for it (<c>prof_...</c>). Null as <see cref="TrustDomainId"/> is.</summary>
    public string? ProfileId { get; set; }

    /// <summary>What the trust domain was called when the grant was made. For people to read; nothing is looked up by it.</summary>
    public string TrustDomainName { get; set; } = string.Empty;

    /// <summary>What the profile was called when the grant was made. For people to read; nothing is looked up by it.</summary>
    public string ProfileName { get; set; } = string.Empty;

    /// <summary>The staff account that added it, and when.</summary>
    public string GrantedBy { get; set; } = string.Empty;
    public DateTime GrantedAt { get; set; } = DateTime.UtcNow;
}

/// <summary>Where a certificate an API client asked for stands. Stored as a number: never renumber.</summary>
public enum ApiCertificateStatus
{
    /// <summary>The request is with the CA.</summary>
    Pending = 0,

    /// <summary>The CA issued it.</summary>
    Issued = 1,

    /// <summary>It was not issued; <see cref="ApiCertificate.Error"/> says why.</summary>
    Failed = 2,

    /// <summary>It was issued and later revoked.</summary>
    Revoked = 3,
}

/// <summary>
/// One request an API client made for a certificate, and what came of it: who asked, for what, the certificate
/// when it was issued, and its revocation. The private key is never here, and neither is a P12 or its password.
/// </summary>
public class ApiCertificate
{
    public long Id { get; set; }

    public int ApiClientId { get; set; }
    public ApiClient ApiClient { get; set; } = null!;

    /// <summary>
    /// The organization the client acted for when it asked, whatever it acts for now: an exchange purpose withdrawn
    /// from it revokes this certificate too. Null when it acted for none, and on a record from before this was kept
    /// for which the audit trail does not say.
    /// </summary>
    public int? OrganizationId { get; set; }

    /// <summary>
    /// The trust domain and the profile asked for, by the CA's ids for them. Null only on a record from before ids
    /// whose trust domain or profile the CA no longer has.
    /// </summary>
    public string? TrustDomainId { get; set; }
    public string? ProfileId { get; set; }

    /// <summary>What they were called when the certificate was asked for. For people to read; nothing is looked up by them.</summary>
    public string TrustDomainName { get; set; } = string.Empty;
    public string ProfileName { get; set; } = string.Empty;

    /// <summary>Who the client says asked for the certificate: free text from the client, not checked.</summary>
    public string? Requester { get; set; }

    /// <summary>True when the CA made the key and returned a P12; false when the client sent a CSR.</summary>
    public bool ServerMadeKey { get; set; }

    public string? KeyAlgorithm { get; set; }
    public string? Subject { get; set; }

    /// <summary>The Subject Alternative Names asked for, as JSON: [{"type":"uri","value":"..."}], in order.</summary>
    public string SubjectAltNames { get; set; } = "[]";

    public ApiCertificateStatus Status { get; set; }

    /// <summary>Why it was not issued.</summary>
    public string? Error { get; set; }

    /// <summary>Serial number (hex, upper case) once issued.</summary>
    public string? SerialNumber { get; set; }
    public string? Thumbprint { get; set; }
    public DateTime? NotBefore { get; set; }
    public DateTime? NotAfter { get; set; }

    /// <summary>The certificate and its issuing chain (issuer up to root), PEM.</summary>
    public string? CertificatePem { get; set; }
    public string? ChainPem { get; set; }

    /// <summary>The client's Idempotency-Key for this request, kept a day, and a hash of what it asked for.</summary>
    public string? IdempotencyKey { get; set; }
    public string? RequestHash { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public DateTime? RevokedAt { get; set; }

    /// <summary>The client itself or the staff account that revoked it.</summary>
    public string? RevokedBy { get; set; }

    /// <summary>RFC 5280 reason code.</summary>
    public int? RevocationReason { get; set; }

    /// <summary>The run of a recipe that made this certificate; null for a certificate asked for on its own.</summary>
    public long? RecipeRunId { get; set; }
    public ApiRecipeRun? RecipeRun { get; set; }

    /// <summary>
    /// The entry of the recipe the certificate was made from, by the id the CA gives it (<c>rce_...</c>). Null
    /// outside a recipe, and for a certificate made before entries had ids.
    /// </summary>
    public string? RecipeEntryId { get; set; }

    /// <summary>What the entry was labelled when the certificate was made, for people to read; null outside a recipe.</summary>
    public string? RecipeLabel { get; set; }

    /// <summary>What the recipe made deliberately wrong with it (<c>expired</c>, <c>revoked</c>, ...); null for nothing.</summary>
    public string? RecipeFault { get; set; }

    /// <summary>The version of the recipe the certificate was made from; null for one asked for on its own, and for one made before recipes had versions.</summary>
    public int? RecipeVersion { get; set; }

    /// <summary>The fingerprint of the recipe's entry when the certificate was made; null as <see cref="RecipeVersion"/> is.</summary>
    public string? RecipeFingerprint { get; set; }

    /// <summary>
    /// The serial number of the certificate this one renews, or null for one that renews none. A renewal counts
    /// as a request of its own towards the client's limits, also when the certificate belongs to a recipe's set.
    /// </summary>
    public string? ReplacesSerialNumber { get; set; }

    /// <summary>
    /// The subject the client asked for, as JSON, or null when it asked for none. Kept so a renewal can ask for
    /// the same again.
    /// </summary>
    public string? RequestedSubject { get; set; }
}
