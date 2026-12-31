#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Integration.Tests.Acme;
using Sigyll.Portal.Services;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests.Requests;

/// <summary>
/// A person's request means its trust domain and profile by their ids, from the request page to the certificate:
/// a rename on the CA in between changes what the pages call them and nothing else, and an organization's
/// authorization is for the trust domain, not for its name.
/// </summary>
[Collection(PortalAppCollection.Name)]
public sealed class RequestReferenceTests : IAsyncLifetime
{
    private const string TrustDomainNow = "Renamed Trust";
    private const string ProfileNow = "Renamed Profile";

    private readonly PortalApp _app;
    private readonly FakeCa _ca = new() { Catalog = CatalogueCa.CatalogWithLists };
    private readonly WebApplicationFactory<Program> _portal;

    public RequestReferenceTests(PortalApp app)
    {
        _app = app;
        _portal = app.Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddHttpClient<CaApiClient>().ConfigurePrimaryHttpMessageHandler(() => _ca)));
        _ = _portal.Server;
    }

    public Task InitializeAsync() => Task.CompletedTask;

    /// <summary>The staff queue is shared with the other tests: nothing is left waiting in it.</summary>
    public async Task DisposeAsync()
    {
        await WithAsync<PortalDbContext, int>(db => db.CertificateRequests.Where(r => _requesters.Contains(r.RequesterId)).ExecuteDeleteAsync());
        await _portal.DisposeAsync();
    }

    private readonly List<string> _requesters = [];

    private async Task<T> WithAsync<TService, T>(Func<TService, Task<T>> work) where TService : notnull
    {
        using var scope = _portal.Services.CreateScope();
        return await work(scope.ServiceProvider.GetRequiredService<TService>());
    }

    private async Task<(string Id, string Email)> RequesterAsync()
    {
        var email = $"user-{Guid.NewGuid():N}@example.test";
        await _app.CreateUserAsync(email);
        var id = (await _app.FindUserAsync(email))!.Id;
        _requesters.Add(id);
        return (id, email);
    }

    private Task<CertificateRequest> SubmitAsync(string requesterId, string trustDomainId, string profileId) =>
        WithAsync<RequestWorkflowService, CertificateRequest>(workflow => workflow.SubmitAsync(
            requesterId, null, trustDomainId, profileId,
            [new ApiSanEntry { Type = "Uri", Value = "https://app.example.test/fhir" }],
            PemEncoding.WriteString("CERTIFICATE REQUEST", TestAcmeClient.Csr(["app.example.test"], "CN=app.example.test"))));

    private Task<CertificateRequest> StoredAsync(int id) =>
        WithAsync<PortalDbContext, CertificateRequest>(db => db.CertificateRequests.AsNoTracking().SingleAsync(r => r.Id == id));

    /// <summary>The CA changes its catalog, and the portal reads it again now, not when its copy runs out.</summary>
    private Task CaChangesAsync(Action<CatalogResponse> change) => WithAsync<CatalogService, bool>(catalog =>
    {
        change(_ca.Catalog);
        catalog.Invalidate();
        return Task.FromResult(true);
    });

    /// <summary>
    /// The CA gives the trust domain and the UDAP client profile new names. It says nothing of the old ones, so
    /// only the ids still say which they are.
    /// </summary>
    private Task CaRenamesBothAsync() => CaChangesAsync(catalog =>
    {
        catalog.TrustDomains.Single(t => t.Id == CatalogueCa.TrustDomainId).Name = TrustDomainNow;
        catalog.Profiles.Single(p => p.Id == CatalogueCa.UdapClientId).Name = ProfileNow;
    });

    private async Task<HttpClient> SignedInAsync(string email, string? authenticatorKey = null)
    {
        var browser = _portal.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = true,
            HandleCookies = true,
        });
        var page = await Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });
        if (authenticatorKey is not null)
            await Browser.SubmitAsync(browser, page.PathAndQuery, "login-with-2fa",
                new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(authenticatorKey) });
        return browser;
    }

    /// <summary>The trust domain and the profile the staff queue shows for the request.</summary>
    private static (string TrustDomain, string Profile) InQueue(string html, int requestId)
    {
        var start = html.IndexOf($"aria-label=\"Request {requestId}\"", StringComparison.Ordinal);
        start.ShouldBeGreaterThan(0, "the request is not in the queue");
        var section = html[start..html.IndexOf("</section>", start, StringComparison.Ordinal)];
        string Fact(string name) => Regex.Match(section, $@"<dt[^>]*>{name}</dt>\s*<dd[^>]*>(.*?)</dd>", RegexOptions.Singleline).Groups[1].Value;
        return (Fact("Trust domain"), Fact("Certificate profile"));
    }

    [Fact]
    public async Task ARenameOnTheCa_ChangesWhatAWaitingRequestIsCalled_AndItIsStillIssued()
    {
        var (requesterId, email) = await RequesterAsync();
        var request = await SubmitAsync(requesterId, CatalogueCa.TrustDomainId, CatalogueCa.UdapClientId);
        request.Status.ShouldBe(RequestStatus.PendingRaApproval);
        var staff = $"ra-{Guid.NewGuid():N}@example.test";
        var staffKey = await _app.CreateUserAsync(staff, authenticator: true, roles: "RA");
        using var reviewer = await SignedInAsync(staff, staffKey);
        using var requester = await SignedInAsync(email);

        InQueue((await Browser.GetAsync(reviewer, "/ra/queue")).Html, request.Id).ShouldBe((CatalogueCa.TrustDomain, CatalogueCa.UdapClient));

        await CaRenamesBothAsync();

        InQueue((await Browser.GetAsync(reviewer, "/ra/queue")).Html, request.Id).ShouldBe((TrustDomainNow, ProfileNow));
        var list = await Browser.GetAsync(requester, "/requests");
        list.Status.ShouldBe(HttpStatusCode.OK);
        list.Html.ShouldContain("CN=app.example.test");
        list.Html.ShouldContain(TrustDomainNow);
        list.Html.ShouldContain(ProfileNow);
        list.Html.ShouldNotContain(CatalogueCa.TrustDomain);
        list.Html.ShouldNotContain(CatalogueCa.UdapClient);
        // What the policy said when the request was sent still has the old name; the request's own line has the new.
        var detail = await Browser.GetAsync(requester, $"/requests/{request.Id}");
        detail.Html.ShouldMatch($@"Certificate Profile:</strong>\s*{ProfileNow}\s*<span[^>]*>\({TrustDomainNow}\)</span>");

        var approved = await WithAsync<RequestWorkflowService, CertificateRequest>(async w => await w.ApproveAsync(await _app.StaffAsync("ra-user"), request.Id, "Looks right."));

        approved.Status.ShouldBe(RequestStatus.Issued, approved.FailureReason);
        var asked = _ca.Requests.ShouldHaveSingleItem();
        (asked.TrustDomainId, asked.ProfileId).ShouldBe((CatalogueCa.TrustDomainId, CatalogueCa.UdapClientId));
        // The CA is told how it was asked for, by whom, who approved it, and that no exchange purpose is authorized.
        (asked.Route, asked.RequesterRef).ShouldBe((IssuanceApiRoutes.Request, requesterId));
        asked.RaApprovalRef.ShouldNotBeNull().ShouldStartWith("ra:ra-user:");
        asked.ApprovedSubject.ShouldBe("CN=app.example.test");
        asked.AuthorizedExchangePurposes.ShouldNotBeNull().ShouldBeEmpty();
        // The row keeps what the two were called when the request was sent.
        var stored = await StoredAsync(request.Id);
        (stored.TrustDomainId, stored.ProfileId).ShouldBe((CatalogueCa.TrustDomainId, CatalogueCa.UdapClientId));
        (stored.TrustDomainName, stored.ProfileName).ShouldBe((CatalogueCa.TrustDomain, CatalogueCa.UdapClient));
    }

    [Fact]
    public async Task ANameWithAnExchangePurpose_IsIssuedUnread_WhereTheTrustDomainHasNotAdoptedTefca_AndForAnAuthorizedOrganizationWhereItHas()
    {
        var (requesterId, _) = await RequesterAsync();
        var organization = new Organization { Name = $"Clinic {Guid.NewGuid():N}" };
        organization.Memberships.Add(new OrganizationMembership { UserId = requesterId });
        organization.ExchangePurposes.Add(new OrganizationExchangePurpose { Code = "T-TRTMNT", ApprovedBy = "ra" });
        await WithAsync<PortalDbContext, int>(db => { db.Organizations.Add(organization); return db.SaveChangesAsync(); });

        async Task<CertificateRequest> ApprovedAsync()
        {
            var request = await WithAsync<RequestWorkflowService, CertificateRequest>(workflow => workflow.SubmitAsync(
                requesterId, null, CatalogueCa.TrustDomainId, CatalogueCa.UdapClientId,
                [new ApiSanEntry { Type = "Uri", Value = "https://fhir.example.test/r4/T-TRTMNT" }],
                PemEncoding.WriteString("CERTIFICATE REQUEST", TestAcmeClient.Csr(["app.example.test"], "CN=app.example.test"))));
            return await WithAsync<RequestWorkflowService, CertificateRequest>(async w => await w.ApproveAsync(await _app.StaffAsync("ra-user"), request.Id, "Looks right."));
        }

        // Not adopted: the name is not read for a purpose, here or at the CA.
        var unread = await ApprovedAsync();
        unread.Status.ShouldBe(RequestStatus.Issued, unread.FailureReason);

        await CaChangesAsync(catalog => catalog.TrustDomains.Single(t => t.Id == CatalogueCa.TrustDomainId).AdoptTefca());
        var issued = await ApprovedAsync();
        issued.Status.ShouldBe(RequestStatus.Issued, issued.FailureReason);
        // With the organization the purpose is authorized for, by the id that never changes.
        _ca.Requests.ShouldAllBe(r => r.AuthorizedExchangePurposes!.Single() == "T-TRTMNT" && r.OrganizationId == organization.PublicId);
        organization.PublicId.ShouldStartWith("org_");
    }

    [Fact]
    public async Task ANameWithAnExchangePurposeTheRequesterIsNotAuthorizedFor_IsFlaggedAndHeldBack_OnlyWhereTheTrustDomainAdoptedTefca()
    {
        var (requesterId, _) = await RequesterAsync();
        Task<CertificateRequest> SubmittedAsync() => WithAsync<RequestWorkflowService, CertificateRequest>(workflow => workflow.SubmitAsync(
            requesterId, null, CatalogueCa.TrustDomainId, CatalogueCa.UdapClientId,
            [new ApiSanEntry { Type = "Uri", Value = "https://fhir.example.test/r4/T-TRTMNT" }],
            PemEncoding.WriteString("CERTIFICATE REQUEST", TestAcmeClient.Csr(["app.example.test"], "CN=app.example.test"))));
        Task<CertificateRequest> ApprovedAsync(int id) =>
            WithAsync<RequestWorkflowService, CertificateRequest>(async w => await w.ApproveAsync(await _app.StaffAsync("ra-user"), id, "Looks right."));
        const string flag = "Subscriber is not authorized for exchange purpose(s): T-TRTMNT.";

        // Not adopted: nothing is said about exchange purposes, and staff approval issues it.
        var plain = await SubmittedAsync();
        plain.PolicyReason!.ShouldNotContain("exchange purpose");
        (await ApprovedAsync(plain.Id)).Status.ShouldBe(RequestStatus.Issued);

        await CaChangesAsync(catalog => catalog.TrustDomains.Single(t => t.Id == CatalogueCa.TrustDomainId).AdoptTefca());
        var flagged = await SubmittedAsync();
        flagged.PolicyReason!.ShouldEndWith(flag);
        var held = await ApprovedAsync(flagged.Id);
        held.Status.ShouldBe(RequestStatus.PendingRaApproval);
        (await WithAsync<ExchangePurposeService, SanAuthorizationCheck>(purposes => purposes.CheckRequestAsync(held))).Describe().ShouldBe(flag);
    }

    [Fact]
    public async Task AProfileMergedIntoAnother_IsRequestedAsTheOneItBecame()
    {
        var (requesterId, _) = await RequesterAsync();
        await CaChangesAsync(catalog => catalog.Profiles.Single(p => p.Id == CatalogueCa.UdapClientId).FormerIds.Add("prof_merged-away"));

        var request = await SubmitAsync(requesterId, CatalogueCa.TrustDomainId, "prof_merged-away");

        var stored = await StoredAsync(request.Id);
        (stored.ProfileId, stored.ProfileName).ShouldBe((CatalogueCa.UdapClientId, CatalogueCa.UdapClient));
    }

    [Fact]
    public void ARequest_IsCalledWhatTheCaCallsThingsNow_OrWhatItSaidWhenTheCaNoLongerHasThem()
    {
        var catalog = CatalogueCa.CatalogWithLists;
        catalog.Profiles.Single(p => p.Id == CatalogueCa.ServerId).FormerIds.Add("prof_merged-away");
        CertificateRequest Asked(string? trustDomainId, string? profileId) => new()
        {
            TrustDomainId = trustDomainId, ProfileId = profileId, TrustDomainName = "Trust domain then", ProfileName = "Profile then",
        };

        // Switched off, or merged into another: still what the request means.
        catalog.NameOf(Asked(CatalogueCa.RetiredId, "prof_merged-away")).ShouldBe((CatalogueCa.Retired, CatalogueCa.Server));
        catalog.NameOf(Asked("td_gone", "prof_gone")).ShouldBe(("Trust domain then", "Profile then"));
        catalog.NameOf(Asked(null, null)).ShouldBe(("Trust domain then", "Profile then"));
        // The CA cannot be reached: the pages still have something to say.
        new CatalogResponse().NameOf(Asked(CatalogueCa.TrustDomainId, CatalogueCa.ServerId)).ShouldBe(("Trust domain then", "Profile then"));
    }

    [Fact]
    public async Task AnOrganization_IsAuthorizedForTheTrustDomainWithThatId_WhateverItIsCalled()
    {
        // A kind that is neither issued automatically nor always reviewed: the policy's reason says whether the
        // requester is authorized for the trust domain.
        await CaChangesAsync(catalog => catalog.TrustDomains.Single(t => t.Id == CatalogueCa.TrustDomainId).ProfileIds.Add(CatalogueCa.MtlsClientId));

        async Task<string> ReasonAsync(bool enabled, params (string? Id, string Name)[] held)
        {
            var (requesterId, _) = await RequesterAsync();
            var organization = new Organization { Name = $"Member of {Guid.NewGuid():N}", Enabled = enabled };
            organization.Memberships.Add(new OrganizationMembership { UserId = requesterId });
            foreach (var (id, name) in held)
                organization.TrustDomains.Add(new OrganizationTrustDomain { TrustDomainId = id, TrustDomainName = name });
            await WithAsync<PortalDbContext, int>(db => { db.Organizations.Add(organization); return db.SaveChangesAsync(); });
            return (await SubmitAsync(requesterId, CatalogueCa.TrustDomainId, CatalogueCa.MtlsClientId)).PolicyReason!;
        }
        const string authorized = "requester is authorized for the trust domain";
        const string notAuthorized = "requester is not yet authorized for the trust domain";

        (await ReasonAsync(enabled: true, (CatalogueCa.TrustDomainId, "What it was called"))).ShouldContain(authorized);
        (await ReasonAsync(enabled: true, (CatalogueCa.PartnerId, CatalogueCa.Partner), (CatalogueCa.TrustDomainId, CatalogueCa.TrustDomain)))
            .ShouldContain(authorized);

        // The right name on a row without an id, or on another trust domain's row, gives nothing.
        (await ReasonAsync(enabled: true, (null, CatalogueCa.TrustDomain))).ShouldContain(notAuthorized);
        (await ReasonAsync(enabled: true, (CatalogueCa.PartnerId, CatalogueCa.TrustDomain))).ShouldContain(notAuthorized);
        (await ReasonAsync(enabled: false, (CatalogueCa.TrustDomainId, CatalogueCa.TrustDomain))).ShouldContain(notAuthorized);
        (await ReasonAsync(enabled: true)).ShouldContain(notAuthorized);
    }
}
