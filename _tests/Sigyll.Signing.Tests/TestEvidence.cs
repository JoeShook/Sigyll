#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Common.Services.Issuance;

namespace Sigyll.Signing.Tests;

/// <summary>What stands behind an order, for tests that issue: one for each way a certificate is asked for.</summary>
public static class TestEvidence
{
    public const string Requester = "user:1";

    /// <summary>The subject of the CSRs these tests send, unless one says otherwise.</summary>
    public const string CsrSubject = "CN=from a csr";

    /// <summary>The DNS name an ACME order is for, unless a test says otherwise.</summary>
    public const string AcmeName = "acme.example.test";

    /// <summary>A person's request that staff approved, with the subject <see cref="CsrSubject"/>.</summary>
    public static IssuanceEvidence StaffApproved(params string[] authorizedCodes) => StaffApprovedFor(CsrSubject, authorizedCodes);

    /// <summary>A person's request that staff approved with this subject.</summary>
    public static IssuanceEvidence StaffApprovedFor(string subject, params string[] authorizedCodes) => new()
    {
        Route = IssuanceRoute.PortalRequest, Requester = Requester,
        Names = new NameAuthority.StaffApproval("approval-1", subject),
        Purposes = new PurposeAuthority.Subscriber(authorizedCodes),
    };

    /// <summary>A person's request issued on its own, for DNS names the portal validated.</summary>
    public static IssuanceEvidence Validated(params string[] dnsNames) => new()
    {
        Route = IssuanceRoute.PortalRequest, Requester = Requester,
        Names = new NameAuthority.DomainValidation(dnsNames),
        Purposes = new PurposeAuthority.Subscriber([]),
    };

    /// <summary>An ACME order for DNS names the portal validated.</summary>
    public static IssuanceEvidence Acme(IReadOnlyCollection<string> dnsNames, params string[] authorizedCodes) => new()
    {
        Route = IssuanceRoute.Acme, Requester = "acme:1",
        Names = new NameAuthority.DomainValidation(dnsNames),
        Purposes = new PurposeAuthority.Subscriber(authorizedCodes),
    };

    /// <summary>An order the route allows; where a subscriber is behind it, authorized for the codes.</summary>
    public static IssuanceEvidence For(IssuanceRoute route, params string[] authorizedCodes) => route switch
    {
        IssuanceRoute.Operator => IssuanceEvidence.ByOperator("test"),
        IssuanceRoute.PortalRequest => StaffApproved(authorizedCodes),
        IssuanceRoute.Acme => Acme([AcmeName], authorizedCodes),
        IssuanceRoute.ApiOrder or IssuanceRoute.ApiRenewal or IssuanceRoute.Recipe => new IssuanceEvidence
        {
            Route = route, Requester = "client-1", Names = new NameAuthority.StaffGrant("client-1"),
            Purposes = new PurposeAuthority.Subscriber(authorizedCodes),
        },
        _ => throw new ArgumentOutOfRangeException(nameof(route), route, "Say here what may stand behind an order by the new route."),
    };
}
