#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Sigyll.Contracts;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services;
using Xunit;

namespace Sigyll.Signing.Tests;

public class IssuancePolicyServiceTests
{
    private readonly IssuancePolicyService _policy = new();

    private static List<ApiSanEntry> Dns(params string[] names) =>
        names.Select(n => new ApiSanEntry { Type = "Dns", Value = n }).ToList();

    [Fact]
    public void ServerCert_WithDnsSans_AutoIssues()
    {
        var profile = new CatalogProfile
        {
            Name = "SSL Server",
            CertificateType = "EndEntityServer",
            AllowAutoIssue = true,
            RequiresRaApproval = false,
        };

        var decision = _policy.Evaluate(profile, Dns("api.example.com"), requesterAuthorizedForTrustDomain: false, subjectCommonNameOnly: null, subjectIsEmpty: true);

        decision.Kind.ShouldBe(PolicyDecisionKind.AutoIssue);
        decision.ValidationMethod.ShouldBe("http-01");
    }

    [Theory]
    [InlineData(true, null, true)]
    [InlineData(false, "api.example.com", true)]
    [InlineData(false, "API.Example.com", true)]
    [InlineData(false, "other.example.com", false)]
    [InlineData(false, null, false)]
    public void ServerCert_AutoIssues_OnlyWithASubjectTheValidationProves(bool empty, string? commonNameOnly, bool automatic)
    {
        var profile = new CatalogProfile { Name = "SSL Server", CertificateType = "EndEntityServer", AllowAutoIssue = true };

        var decision = _policy.Evaluate(profile, Dns("www.example.com", "api.example.com"), requesterAuthorizedForTrustDomain: false,
            commonNameOnly, empty);

        decision.Kind.ShouldBe(automatic ? PolicyDecisionKind.AutoIssue : PolicyDecisionKind.RequiresRaApproval);
        if (!automatic)
            decision.Reason.ShouldBe("The CSR's subject says more than the DNS names being validated, so a person reviews it " +
                                     "(requester is not yet authorized for the trust domain).");
    }

    [Fact]
    public void ProfileFlaggedForRa_AlwaysRequiresApproval()
    {
        var profile = new CatalogProfile
        {
            Name = "UDAP Client",
            CertificateType = "EndEntityClient",
            AllowAutoIssue = false,
            RequiresRaApproval = true,
        };

        var decision = _policy.Evaluate(profile, Dns("client.example.com"), requesterAuthorizedForTrustDomain: true, subjectCommonNameOnly: null, subjectIsEmpty: true);

        decision.Kind.ShouldBe(PolicyDecisionKind.RequiresRaApproval);
    }

    [Fact]
    public void ServerCert_WithNonDnsSan_FallsBackToRaApproval()
    {
        var profile = new CatalogProfile
        {
            Name = "SSL Server",
            CertificateType = "EndEntityServer",
            AllowAutoIssue = true,
        };
        var sans = new List<ApiSanEntry> { new() { Type = "Uri", Value = "https://example.com/fhir" } };

        var decision = _policy.Evaluate(profile, sans, requesterAuthorizedForTrustDomain: false, subjectCommonNameOnly: null, subjectIsEmpty: true);

        decision.Kind.ShouldBe(PolicyDecisionKind.RequiresRaApproval);
    }

    [Fact]
    public void UnknownProfile_IsDenied()
    {
        var decision = _policy.Evaluate(profile: null, Dns("x.example.com"), requesterAuthorizedForTrustDomain: true, subjectCommonNameOnly: null, subjectIsEmpty: true);

        decision.Kind.ShouldBe(PolicyDecisionKind.Denied);
    }

    [Fact]
    public void NonAutoIssueProfile_DefaultsToRaApproval()
    {
        var profile = new CatalogProfile
        {
            Name = "Custom",
            CertificateType = "EndEntityClient",
            AllowAutoIssue = false,
            RequiresRaApproval = false,
        };

        var decision = _policy.Evaluate(profile, Dns("c.example.com"), requesterAuthorizedForTrustDomain: false, subjectCommonNameOnly: null, subjectIsEmpty: true);

        decision.Kind.ShouldBe(PolicyDecisionKind.RequiresRaApproval);
    }
}
