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
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services;

/// <summary>
/// Decides how a certificate request is fulfilled: automated issuance after domain validation
/// (Let's-Encrypt-style, for TLS server certs) versus routing to a human Registration Authority.
/// Pure and deterministic so it is unit-testable. The CA's profile flags (carried in the catalog)
/// are the source of truth for policy.
/// </summary>
public class IssuancePolicyService
{
    /// <summary>
    /// Evaluates policy for a request. <paramref name="requesterAuthorizedForTrustDomain"/> reflects
    /// org membership; it never blocks domain-validated auto-issue (TLS is open like ACME), but a
    /// lack of authorization keeps non-auto-issue requests on the human RA path.
    /// </summary>
    /// <param name="subjectCommonNameOnly">The common name of the CSR's subject, when that is all the subject says.</param>
    /// <param name="subjectIsEmpty">The CSR has no subject. Neither has a default: a caller that has no CSR yet has to
    /// say what it will hold the subject to.</param>
    public PolicyDecision Evaluate(
        CatalogProfile? profile,
        IReadOnlyList<ApiSanEntry> sans,
        bool requesterAuthorizedForTrustDomain,
        string? subjectCommonNameOnly,
        bool subjectIsEmpty)
    {
        if (profile is null)
            return new PolicyDecision(PolicyDecisionKind.Denied, "Unknown or unavailable profile.");

        // Said on every request a person reviews, for the RA's context.
        var membershipNote = requesterAuthorizedForTrustDomain
            ? "requester is authorized for the trust domain"
            : "requester is not yet authorized for the trust domain";

        // Profiles explicitly flagged for RA always require human review (e.g. UDAP client certs).
        if (profile.RequiresRaApproval)
            return new PolicyDecision(PolicyDecisionKind.RequiresRaApproval,
                $"Profile '{profile.Name}' requires Registration Authority approval ({membershipNote}).");

        // TLS server certs with DNS SANs can auto-issue after domain validation — regardless of
        // org membership (domain control is the proof, as with ACME).
        bool allDns = sans.Count > 0 &&
            sans.All(s => string.Equals(s.Type, "Dns", StringComparison.OrdinalIgnoreCase));
        bool isServer = string.Equals(profile.CertificateType, "EndEntityServer", StringComparison.OrdinalIgnoreCase);

        // Nobody reads the subject of an auto-issued certificate, so it may say only what domain validation proves:
        // nothing, or one of the names being validated. Any other subject is a person's to review.
        bool subjectProven = subjectIsEmpty || (subjectCommonNameOnly is not null
            && sans.Any(s => string.Equals(s.Value, subjectCommonNameOnly, StringComparison.OrdinalIgnoreCase)));

        if (profile.AllowAutoIssue && isServer && allDns && !subjectProven)
            return new PolicyDecision(PolicyDecisionKind.RequiresRaApproval,
                $"The CSR's subject says more than the DNS names being validated, so a person reviews it ({membershipNote}).");

        if (profile.AllowAutoIssue && isServer && allDns)
            return new PolicyDecision(PolicyDecisionKind.AutoIssue,
                "TLS server certificate with DNS SANs — eligible for domain-validated auto-issue.",
                ValidationMethod: "http-01");

        // Everything else is reviewed by a human.
        return new PolicyDecision(PolicyDecisionKind.RequiresRaApproval,
            $"Manual RA review required ({membershipNote}).");
    }
}

/// <summary>Result of a policy evaluation.</summary>
public record PolicyDecision(PolicyDecisionKind Kind, string Reason, string? ValidationMethod = null);
