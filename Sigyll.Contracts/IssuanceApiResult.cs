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
/// Result returned by the CA core's internal issuance API (<c>POST /api/ra/issue</c>).
/// </summary>
public class IssuanceApiResult
{
    public bool Success { get; set; }

    /// <summary>Populated on failure with a human-readable reason.</summary>
    public string? Error { get; set; }

    /// <summary>
    /// With <see cref="Error"/>: what kind of refusal it is, one of <see cref="IssuanceRefusals"/>. Null when the CA
    /// could not issue for a reason of its own (its settings, its issuing CA, a fault), and from a CA too old to say.
    /// <see cref="Error"/> is for staff and the audit trail; what an ACME client is told goes by this.
    /// </summary>
    public string? RefusalKind { get; set; }

    /// <summary>The issued end-entity certificate, PEM-encoded.</summary>
    public string? CertificatePem { get; set; }

    /// <summary>The issuing chain (issuer up to root), PEM-encoded, in order.</summary>
    public string? ChainPem { get; set; }

    public string? SerialNumber { get; set; }
    public string? Thumbprint { get; set; }

    public static IssuanceApiResult Failure(string error, string? refusalKind = null) =>
        new() { Success = false, Error = error, RefusalKind = refusalKind };
}

/// <summary>The values of <see cref="IssuanceApiResult.RefusalKind"/>: what whoever asked could do something about.</summary>
public static class IssuanceRefusals
{
    /// <summary>The CSR cannot be read, or its subject is not one the certificate may have.</summary>
    public const string Csr = "csr";

    /// <summary>The key in the CSR is not one the CA certifies here.</summary>
    public const string Key = "key";

    /// <summary>The certificate may not carry one of the names asked for.</summary>
    public const string Names = "names";

    /// <summary>What was asked for is not allowed for another reason: the profile, the route or the trust domain.</summary>
    public const string Policy = "policy";
}
