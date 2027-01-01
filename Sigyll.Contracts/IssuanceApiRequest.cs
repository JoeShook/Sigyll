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
/// Wire contract sent by the RA portal to the CA core's internal issuance API
/// (<c>POST /api/ra/issue</c>). The portal never holds CA signing keys; it submits a CSR plus the
/// profile selection and proof of authorization (domain-validated identifiers and/or an RA approval
/// reference). The CA re-checks these before signing.
/// </summary>
public class IssuanceApiRequest
{
    /// <summary>The PKCS#10 certificate signing request, PEM-encoded. The CA uses the public key
    /// from this CSR and never sees the requester's private key.</summary>
    public string CsrPem { get; set; } = string.Empty;

    /// <summary>The id, from the catalog, of the trust domain the certificate is issued under (<c>td_...</c>).</summary>
    public string? TrustDomainId { get; set; }

    /// <summary>The id, from the catalog, of the certificate profile (the "classification") to apply
    /// (<c>prof_...</c>). The id of a profile that was merged into another means the one that stayed.</summary>
    public string? ProfileId { get; set; }

    /// <summary>How the certificate was asked for: one of <see cref="IssuanceApiRoutes"/>. Required.</summary>
    public string? Route { get; set; }

    /// <summary>Portal reference for the requesting user or organization, recorded in the CA's audit trail. Required.</summary>
    public string RequesterRef { get; set; } = string.Empty;

    /// <summary>Set by the portal when a human RA approved the request. Null for auto-issued
    /// (domain-validated) requests. Presence authorizes identifiers that were not domain-validated.</summary>
    public string? RaApprovalRef { get; set; }

    /// <summary>With <see cref="RaApprovalRef"/>: the subject the RA was shown and approved, as an X.500 name
    /// (empty for a CSR with no subject). Required then; the CA refuses a CSR whose subject is another.</summary>
    public string? ApprovedSubject { get; set; }

    /// <summary>DNS identifiers the portal proved control of (http-01). The CA requires every DNS
    /// SAN in the CSR/request to appear here unless an <see cref="RaApprovalRef"/> is present.</summary>
    public List<string> ValidatedIdentifiers { get; set; } = [];

    /// <summary>Subject Alternative Names requested for the certificate.</summary>
    public List<ApiSanEntry> RequestedSans { get; set; } = [];

    /// <summary>Exchange purpose codes the subscriber is authorized for; an empty list for none. Required: the CA
    /// refuses a request that leaves it out, and refuses a URI SAN carrying any other exchange purpose
    /// (see <see cref="ExchangePurposeSan"/>).</summary>
    public List<string>? AuthorizedExchangePurposes { get; set; }

    /// <summary>
    /// The portal's permanent id (<c>org_...</c>) of the organization the certificate is for, which the CA keeps
    /// with the certificate; null when it is for none. Required with any <see cref="AuthorizedExchangePurposes"/>:
    /// withdrawing one of them revokes only certificates of the organization it was authorized for.
    /// </summary>
    public string? OrganizationId { get; set; }

    /// <summary>Who stands behind the order, for the CA to keep and show with the certificate. Null from a portal
    /// that does not say; the certificate is then kept without a person.</summary>
    public OrderOrigin? Origin { get; set; }
}

/// <summary>The values of <see cref="IssuanceApiRequest.Route"/>.</summary>
public static class IssuanceApiRoutes
{
    /// <summary>A person's request in the portal, issued on domain validation or after staff approved it.</summary>
    public const string Request = "request";

    /// <summary>An ACME order. Its names stand on domain validation only.</summary>
    public const string Acme = "acme";
}

/// <summary>A single Subject Alternative Name entry on the wire.</summary>
public class ApiSanEntry
{
    /// <summary>One of: <c>Uri</c>, <c>Dns</c>, <c>Email</c>, <c>IpAddress</c>.</summary>
    public string Type { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
}
