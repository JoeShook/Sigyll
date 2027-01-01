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
using System.Security.Claims;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Integration.Tests.Acme;
using Sigyll.Portal.Integration.Tests.Requests;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.Staff;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests.Staff;

/// <summary>
/// Staff keep the organizations people request for: which exist, who is in each, and which trust domains each may
/// request from. A trust domain is given by its id, every change is audited, and nobody but staff can make one.
/// </summary>
[Collection(PortalAppCollection.Name)]
public sealed class OrganizationTests : IAsyncLifetime
{
    private readonly PortalApp _app;
    private readonly FakeCa _ca = new() { Catalog = CatalogueCa.CatalogWithLists };
    private readonly WebApplicationFactory<Program> _portal;
    private readonly string _staffEmail = $"ra-{Guid.NewGuid():N}@example.test";
    private readonly List<int> _organizations = [];
    private ClaimsPrincipal _staff = null!;
    private string _staffKey = null!;

    public OrganizationTests(PortalApp app)
    {
        _app = app;
        _portal = app.Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddHttpClient<CaApiClient>().ConfigurePrimaryHttpMessageHandler(() => _ca)));
        _ = _portal.Server;
    }

    public async Task InitializeAsync()
    {
        _staffKey = (await _app.CreateUserAsync(_staffEmail, authenticator: true, roles: StaffService.Ra))!;
        _staff = ApiAccess.ApiIssuanceHost.Principal((await _app.FindUserAsync(_staffEmail))!.Id, _staffEmail, StaffService.Ra);
    }

    public async Task DisposeAsync()
    {
        await WithDbAsync(db => db.Organizations.Where(o => _organizations.Contains(o.Id)).ExecuteDeleteAsync());
        await _portal.DisposeAsync();
    }

    private static ClaimsPrincipal Principal(string name, params string[] roles) => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.NameIdentifier, name), new Claim(ClaimTypes.Name, name), .. roles.Select(r => new Claim(ClaimTypes.Role, r))],
        "test", ClaimTypes.Name, ClaimTypes.Role));

    private async Task<T> WithServiceAsync<T>(Func<OrganizationService, Task<T>> work)
    {
        await using var scope = _portal.Services.CreateAsyncScope();
        return await work(scope.ServiceProvider.GetRequiredService<OrganizationService>());
    }

    private Task WithServiceAsync(Func<OrganizationService, Task> work) =>
        WithServiceAsync(async service => { await work(service); return true; });

    private async Task<T> WithDbAsync<T>(Func<PortalDbContext, Task<T>> work)
    {
        await using var scope = _portal.Services.CreateAsyncScope();
        return await work(scope.ServiceProvider.GetRequiredService<PortalDbContext>());
    }

    /// <summary>The CA changes its catalog, and the portal reads it again now, not when its copy runs out.</summary>
    private void CaChanges(Action<CatalogResponse> change)
    {
        change(_ca.Catalog);
        using var scope = _portal.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<CatalogService>().Invalidate();
    }

    private async Task<Organization> CreateAsync(string? name = null)
    {
        var organization = await WithServiceAsync(s => s.CreateAsync(_staff, name ?? $"Clinic {Guid.NewGuid():N}"));
        _organizations.Add(organization.Id);
        return organization;
    }

    private async Task<string> PersonAsync()
    {
        var email = $"person-{Guid.NewGuid():N}@example.test";
        await _app.CreateUserAsync(email);
        return email;
    }

    private async Task<string> RefusalAsync(Func<OrganizationService, Task> work) =>
        (await Should.ThrowAsync<OrganizationException>(() => WithServiceAsync(work))).Message;

    private async Task<OrganizationListing> ListedAsync(int id) =>
        (await WithServiceAsync(s => s.ListAsync(_staff))).Single(l => l.Organization.Id == id);

    /// <summary>What the staff member's changes left in the audit trail, oldest first.</summary>
    private async Task<List<AuditEvent>> AuditedAsync() =>
        [.. (await _app.AuditEventsAsync(_staffEmail)).Where(e => e.Actor == _staffEmail && e.Action.StartsWith("organization."))];

    [Fact]
    public async Task AnOrganization_IsAddedUnderATrimmedName_ThatNoOtherHas()
    {
        var name = $"Clinic {Guid.NewGuid():N}";
        var organization = await CreateAsync($"  {name} ");

        organization.Name.ShouldBe(name);
        var listed = await ListedAsync(organization.Id);
        (listed.Organization.Name, listed.Organization.Enabled).ShouldBe((name, true));
        listed.Organization.TrustDomains.ShouldBeEmpty();
        listed.Members.ShouldBeEmpty();

        (await RefusalAsync(s => s.CreateAsync(_staff, name.ToUpperInvariant()))).ShouldContain("already an organization");
        (await RefusalAsync(s => s.CreateAsync(_staff, null))).ShouldContain("a name");
        (await RefusalAsync(s => s.CreateAsync(_staff, "   "))).ShouldContain("a name");
        (await RefusalAsync(s => s.CreateAsync(_staff, new string('n', OrganizationService.MaxNameLength + 1)))).ShouldContain("at most 200");
        var longest = await CreateAsync(Guid.NewGuid().ToString("N").PadRight(OrganizationService.MaxNameLength, 'n'));
        longest.Name.Length.ShouldBe(OrganizationService.MaxNameLength);

        // What was refused left no trace.
        var events = await AuditedAsync();
        events.Select(e => e.Action).ShouldBe([PortalAuditActions.OrganizationCreated, PortalAuditActions.OrganizationCreated]);
        events[0].Detail!.ShouldContain($"{name} (organization {organization.Id})");
    }

    [Fact]
    public async Task ATrustDomain_IsGivenByItsId_OnlyOnce_AndOnlyWhileTheCaOffersIt()
    {
        var organization = await CreateAsync();

        foreach (var id in new[] { "td_no-such-trust-domain", CatalogueCa.TrustDomain, CatalogueCa.RetiredId, "", null })
            (await RefusalAsync(s => s.AuthorizeTrustDomainAsync(_staff, organization.Id, id))).ShouldContain("does not offer that trust domain");
        (await RefusalAsync(s => s.AuthorizeTrustDomainAsync(_staff, int.MaxValue, CatalogueCa.TrustDomainId))).ShouldContain("no longer exists");

        var held = await WithServiceAsync(s => s.AuthorizeTrustDomainAsync(_staff, organization.Id, CatalogueCa.TrustDomainId));
        // The same again, after a rename: it is the same trust domain, and the row keeps the name of its moment.
        CaChanges(catalog => catalog.TrustDomains.Single(t => t.Id == CatalogueCa.TrustDomainId).Name = "Renamed Trust");
        (await WithServiceAsync(s => s.AuthorizeTrustDomainAsync(_staff, organization.Id, CatalogueCa.TrustDomainId))).Id.ShouldBe(held.Id);

        var row = (await ListedAsync(organization.Id)).Organization.TrustDomains.ShouldHaveSingleItem();
        (row.Id, row.TrustDomainId, row.TrustDomainName).ShouldBe((held.Id, CatalogueCa.TrustDomainId, CatalogueCa.TrustDomain));

        CaChanges(catalog => { catalog.TrustDomains.Clear(); catalog.Profiles.Clear(); });
        (await RefusalAsync(s => s.AuthorizeTrustDomainAsync(_staff, organization.Id, CatalogueCa.PartnerId))).ShouldContain("could not read what the CA offers");

        // Withdrawing asks nothing of the CA, and is by the organization's own row.
        var other = await CreateAsync();
        (await RefusalAsync(s => s.WithdrawTrustDomainAsync(_staff, other.Id, held.Id))).ShouldContain("no longer has that trust domain");
        await WithServiceAsync(s => s.WithdrawTrustDomainAsync(_staff, organization.Id, held.Id));
        (await ListedAsync(organization.Id)).Organization.TrustDomains.ShouldBeEmpty();
        (await RefusalAsync(s => s.WithdrawTrustDomainAsync(_staff, organization.Id, held.Id))).ShouldContain("no longer has that trust domain");

        var events = await AuditedAsync();
        events.Select(e => e.Action).ShouldBe(
        [
            PortalAuditActions.OrganizationCreated, PortalAuditActions.OrganizationTrustDomainAuthorized,
            PortalAuditActions.OrganizationCreated, PortalAuditActions.OrganizationTrustDomainWithdrawn,
        ]);
        events[1].Detail!.ShouldContain($"'{CatalogueCa.TrustDomain}' ({CatalogueCa.TrustDomainId})");
        events[3].Detail!.ShouldContain(CatalogueCa.TrustDomainId);
    }

    [Fact]
    public async Task APerson_IsAddedByEmail_Once_AndTakenOut()
    {
        var organization = await CreateAsync();
        var email = await PersonAsync();

        var member = await WithServiceAsync(s => s.AddMemberAsync(_staff, organization.Id, $" {email.ToUpperInvariant()} "));

        member.Account.ShouldBe(email);
        (await ListedAsync(organization.Id)).Members.ShouldBe([member]);
        (await RefusalAsync(s => s.AddMemberAsync(_staff, organization.Id, email))).ShouldContain("already in");
        (await RefusalAsync(s => s.AddMemberAsync(_staff, organization.Id, "nobody@example.test"))).ShouldContain("No account is registered");
        (await RefusalAsync(s => s.AddMemberAsync(_staff, organization.Id, " "))).ShouldContain("Enter the email");

        var other = await CreateAsync();
        (await RefusalAsync(s => s.RemoveMemberAsync(_staff, other.Id, member.MembershipId))).ShouldContain("no longer in");
        await WithServiceAsync(s => s.RemoveMemberAsync(_staff, organization.Id, member.MembershipId));
        (await ListedAsync(organization.Id)).Members.ShouldBeEmpty();
        (await RefusalAsync(s => s.RemoveMemberAsync(_staff, organization.Id, member.MembershipId))).ShouldContain("no longer in");

        var events = (await AuditedAsync()).Where(e => e.Account == email).ToList();
        events.Select(e => e.Action).ShouldBe([PortalAuditActions.OrganizationMemberAdded, PortalAuditActions.OrganizationMemberRemoved]);
        events.ShouldAllBe(e => e.Detail!.Contains($"(organization {organization.Id})"));
    }

    [Fact]
    public async Task WhatStaffGive_IsWhatThePersonIsAuthorizedFor_UntilAnyOfItIsTakenBack()
    {
        var organization = await CreateAsync();
        var email = await PersonAsync();
        var userId = (await _app.FindUserAsync(email))!.Id;
        Task<bool> AuthorizedAsync(string trustDomainId) => WithDbAsync(db =>
            db.Organizations.Where(o => o.Memberships.Any(m => m.UserId == userId)).AnyAuthorizedForAsync(trustDomainId));

        var held = await WithServiceAsync(s => s.AuthorizeTrustDomainAsync(_staff, organization.Id, CatalogueCa.TrustDomainId));
        (await AuthorizedAsync(CatalogueCa.TrustDomainId)).ShouldBeFalse();
        var member = await WithServiceAsync(s => s.AddMemberAsync(_staff, organization.Id, email));
        (await AuthorizedAsync(CatalogueCa.TrustDomainId)).ShouldBeTrue();
        (await AuthorizedAsync(CatalogueCa.PartnerId)).ShouldBeFalse();

        await WithServiceAsync(s => s.SetEnabledAsync(_staff, organization.Id, false));
        (await AuthorizedAsync(CatalogueCa.TrustDomainId)).ShouldBeFalse();
        // Disabling it again changes nothing, and says nothing.
        await WithServiceAsync(s => s.SetEnabledAsync(_staff, organization.Id, false));
        await WithServiceAsync(s => s.SetEnabledAsync(_staff, organization.Id, true));
        (await AuthorizedAsync(CatalogueCa.TrustDomainId)).ShouldBeTrue();

        await WithServiceAsync(s => s.WithdrawTrustDomainAsync(_staff, organization.Id, held.Id));
        (await AuthorizedAsync(CatalogueCa.TrustDomainId)).ShouldBeFalse();
        await WithServiceAsync(s => s.AuthorizeTrustDomainAsync(_staff, organization.Id, CatalogueCa.TrustDomainId));
        (await AuthorizedAsync(CatalogueCa.TrustDomainId)).ShouldBeTrue();

        await WithServiceAsync(s => s.RemoveMemberAsync(_staff, organization.Id, member.MembershipId));
        (await AuthorizedAsync(CatalogueCa.TrustDomainId)).ShouldBeFalse();

        (await AuditedAsync()).Select(e => e.Action).ShouldBe(
        [
            PortalAuditActions.OrganizationCreated, PortalAuditActions.OrganizationTrustDomainAuthorized,
            PortalAuditActions.OrganizationMemberAdded, PortalAuditActions.OrganizationDisabled, PortalAuditActions.OrganizationEnabled,
            PortalAuditActions.OrganizationTrustDomainWithdrawn, PortalAuditActions.OrganizationTrustDomainAuthorized,
            PortalAuditActions.OrganizationMemberRemoved,
        ]);
    }

    [Fact]
    public async Task ADomain_IsKeptAsDnsHasIt_Once_AndTakenBack()
    {
        var organization = await CreateAsync();

        var added = await WithServiceAsync(s => s.AddDomainAsync(_staff, organization.Id, "  *.Clinic.Example.ORG. "));

        (added.Domain, added.AddedBy).ShouldBe(("clinic.example.org", _staffEmail));
        (await RefusalAsync(s => s.AddDomainAsync(_staff, organization.Id, "CLINIC.example.org"))).ShouldContain("already has 'clinic.example.org'");
        foreach (var notOne in new[] { null, " ", "https://clinic.example.org", "clinic.example.org/path", "clinic_one.example.org", "-clinic.example.org", "a..example.org" })
            (await RefusalAsync(s => s.AddDomainAsync(_staff, organization.Id, notOne))).ShouldMatch("Enter a domain|is not a domain name");
        (await RefusalAsync(s => s.AddDomainAsync(_staff, organization.Id, "org"))).ShouldContain("whole top-level domain");
        (await RefusalAsync(s => s.AddDomainAsync(_staff, organization.Id, "192.0.2.1"))).ShouldContain("not an IP address");
        (await RefusalAsync(s => s.AddDomainAsync(_staff, int.MaxValue, "clinic.example.org"))).ShouldContain("no longer exists");
        await WithServiceAsync(s => s.AddDomainAsync(_staff, organization.Id, "second.example.net"));

        (await ListedAsync(organization.Id)).Organization.Domains.Select(d => d.Domain)
            .ShouldBe(["clinic.example.org", "second.example.net"], ignoreOrder: true);

        // Another organization may have the same domain, and a domain is taken back by the organization's own row.
        var other = await CreateAsync();
        await WithServiceAsync(s => s.AddDomainAsync(_staff, other.Id, "clinic.example.org"));
        (await RefusalAsync(s => s.RemoveDomainAsync(_staff, other.Id, added.Id))).ShouldContain("no longer has that domain");
        await WithServiceAsync(s => s.RemoveDomainAsync(_staff, organization.Id, added.Id));
        (await ListedAsync(organization.Id)).Organization.Domains.Select(d => d.Domain).ShouldBe(["second.example.net"]);
        (await RefusalAsync(s => s.RemoveDomainAsync(_staff, organization.Id, added.Id))).ShouldContain("no longer has that domain");

        // What was refused left no trace.
        var events = (await AuditedAsync()).Where(e => e.Action.StartsWith("organization.domain-")).ToList();
        events.Select(e => e.Action).ShouldBe(
        [
            PortalAuditActions.OrganizationDomainAdded, PortalAuditActions.OrganizationDomainAdded,
            PortalAuditActions.OrganizationDomainAdded, PortalAuditActions.OrganizationDomainRemoved,
        ]);
        events[0].Detail!.ShouldContain($"(organization {organization.Id}) controls the domain 'clinic.example.org'");
        events[3].Detail!.ShouldContain("'clinic.example.org'");
    }

    [Fact]
    public async Task OnlyStaff_ManageOrganizations()
    {
        var organization = await CreateAsync();
        var domain = await WithServiceAsync(s => s.AddDomainAsync(_staff, organization.Id, "clinic.example.org"));
        var held = await WithServiceAsync(s => s.AuthorizeTrustDomainAsync(_staff, organization.Id, CatalogueCa.TrustDomainId));
        var email = await PersonAsync();
        var member = await WithServiceAsync(s => s.AddMemberAsync(_staff, organization.Id, email));

        foreach (var actor in new[] { Principal(email), Principal(email, "Requester"), new ClaimsPrincipal(new ClaimsIdentity()) })
        {
            Func<OrganizationService, Task>[] everything =
            [
                s => s.ListAsync(actor),
                s => s.CreateAsync(actor, $"Clinic {Guid.NewGuid():N}"),
                s => s.SetEnabledAsync(actor, organization.Id, false),
                s => s.AuthorizeTrustDomainAsync(actor, organization.Id, CatalogueCa.PartnerId),
                s => s.WithdrawTrustDomainAsync(actor, organization.Id, held.Id),
                s => s.AddMemberAsync(actor, organization.Id, _staffEmail),
                s => s.RemoveMemberAsync(actor, organization.Id, member.MembershipId),
                s => s.AddDomainAsync(actor, organization.Id, "other.example.org"),
                s => s.RemoveDomainAsync(actor, organization.Id, domain.Id),
            ];
            foreach (var work in everything)
                await Should.ThrowAsync<UnauthorizedAccessException>(() => WithServiceAsync(work));
        }

        var listed = await ListedAsync(organization.Id);
        listed.Organization.Enabled.ShouldBeTrue();
        listed.Organization.TrustDomains.Select(t => t.Id).ShouldBe([held.Id]);
        listed.Members.ShouldBe([member]);
        // A portal admin is staff too.
        (await WithServiceAsync(s => s.ListAsync(Principal("admin@example.test", StaffService.PortalAdmin)))).ShouldNotBeEmpty();
    }

    private async Task<HttpClient> SignedInAsync(string email, string? authenticatorKey = null)
    {
        var browser = NewBrowser();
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

    private HttpClient NewBrowser() => _portal.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = true,
        HandleCookies = true,
    });

    /// <summary>The page's section for one organization.</summary>
    private static string Row(string html, string organization)
    {
        var start = html.IndexOf($"aria-label=\"{organization}\"", StringComparison.Ordinal);
        start.ShouldBeGreaterThan(0, $"the page does not list {organization}");
        return html[start..html.IndexOf("</section>", start, StringComparison.Ordinal)];
    }

    /// <summary>Each trust domain listed in an organization's section, as its piece of the page.</summary>
    private static string[] Held(string row) =>
        [.. row.Split("data-testid=\"organization-trust-domain\"").Skip(1).Select(piece => piece[..piece.IndexOf("</li>", StringComparison.Ordinal)])];

    [Fact]
    public async Task ThePage_IsForStaff()
    {
        using var anonymous = NewBrowser();
        (await Browser.GetAsync(anonymous, "/ra/organizations")).Url.AbsolutePath.ShouldBe("/Account/Login");

        using var requester = await SignedInAsync(await PersonAsync());
        (await Browser.GetAsync(requester, "/ra/organizations")).Url.AbsolutePath.ShouldBe("/Account/AccessDenied");
        (await Browser.GetAsync(requester, "/")).Html.ShouldNotContain("href=\"ra/organizations\"");

        using var staff = await SignedInAsync(_staffEmail, _staffKey);
        var page = await Browser.GetAsync(staff, "/ra/organizations");
        page.Status.ShouldBe(HttpStatusCode.OK);
        page.Url.AbsolutePath.ShouldBe("/ra/organizations");
        page.Html.ShouldContain("Add an organization");
        page.Html.ShouldContain("href=\"ra/organizations\"");
    }

    [Fact]
    public async Task ThePage_ShowsWhatEachOrganizationHas_ByTheNamesTheCaHasNow_AndMarksWhatGivesNothing()
    {
        var organization = await CreateAsync();
        var empty = await CreateAsync();
        var email = await PersonAsync();
        await WithServiceAsync(s => s.AddMemberAsync(_staff, organization.Id, email));
        await WithServiceAsync(s => s.AuthorizeTrustDomainAsync(_staff, organization.Id, CatalogueCa.TrustDomainId));
        await WithServiceAsync(s => s.AddDomainAsync(_staff, organization.Id, "clinic.example.org"));
        await WithDbAsync(db =>
        {
            foreach (var (id, name) in new[] { ("td_gone", "Gone Trust"), (CatalogueCa.RetiredId, "Retired then"), (null, "Old list name") })
                db.OrganizationTrustDomains.Add(new OrganizationTrustDomain { OrganizationId = organization.Id, TrustDomainId = id, TrustDomainName = name });
            return db.SaveChangesAsync();
        });
        CaChanges(catalog => catalog.TrustDomains.Single(t => t.Id == CatalogueCa.TrustDomainId).Name = "Renamed Trust");
        using var staff = await SignedInAsync(_staffEmail, _staffKey);

        var html = (await Browser.GetAsync(staff, "/ra/organizations")).Html;

        var row = Row(html, organization.Name);
        row.ShouldContain(email);
        row.ShouldContain("clinic.example.org");
        row.ShouldContain("orders only these names");
        row.ShouldNotContain(CatalogueCa.TrustDomain);
        var held = Held(row);
        held.Length.ShouldBe(4);
        var renamed = held.Single(h => h.Contains("Renamed Trust"));
        renamed.ShouldNotContain("class=\"state");
        held.Single(h => h.Contains("Gone Trust")).ShouldContain("Gone from the CA");
        held.Single(h => h.Contains(CatalogueCa.Retired)).ShouldContain("Disabled at the CA");
        held.Single(h => h.Contains("Old list name")).ShouldContain("Not matched");
        // Left to give: what is on offer and not held yet, by id.
        row.ShouldContain($"<option value=\"{CatalogueCa.PartnerId}\"");
        row.ShouldNotContain($"<option value=\"{CatalogueCa.TrustDomainId}\"");
        row.ShouldNotContain($"<option value=\"{CatalogueCa.RetiredId}\"");

        var bare = Row(html, empty.Name);
        bare.ShouldContain("No trust domain yet.");
        bare.ShouldContain("Nobody yet.");
        bare.ShouldContain("None listed, so an ACME credential that acts for it is not kept to any domain.");
        Held(bare).ShouldBeEmpty();
        bare.ShouldContain($"<option value=\"{CatalogueCa.TrustDomainId}\"");
    }

    // ---- exchange purposes, which belong to TEFCA ----

    private void AdoptsTefca(bool adopts) => CaChanges(catalog =>
    {
        var trustDomain = catalog.TrustDomains.Single(t => t.Id == CatalogueCa.TrustDomainId);
        if (adopts) trustDomain.AdoptTefca();
        else trustDomain.StopUsingTefca();
    });

    private const string MenuItem = "href=\"ra/exchange-purposes\"";
    private const string OnTheOrganization = "data-testid=\"organization-exchange-purposes\"";

    [Fact]
    public async Task ExchangePurposes_AreInTheMenuAndOnThePages_OnlyWhileATrustDomainFollowsTefca_AndWhatWasRecordedStays()
    {
        var organization = await CreateAsync();
        using (var scope = _portal.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<ExchangePurposeService>().AuthorizeAsync(_staff, organization.Id, "T-TRTMNT");
        using var staff = await SignedInAsync(_staffEmail, _staffKey);

        async Task ShownAsync(bool shown)
        {
            (await Browser.GetAsync(staff, "/")).Html.Contains(MenuItem).ShouldBe(shown);
            var organizations = (await Browser.GetAsync(staff, "/ra/organizations")).Html;
            Row(organizations, organization.Name).Contains(OnTheOrganization).ShouldBe(shown);
            Row(organizations, organization.Name).Contains("T-TRTMNT").ShouldBe(shown);

            // The page's own address answers either way.
            var page = await Browser.GetAsync(staff, "/ra/exchange-purposes");
            (page.Status, page.Url.AbsolutePath).ShouldBe((HttpStatusCode.OK, "/ra/exchange-purposes"));
            page.Html.Contains("data-testid=\"exchange-purposes-no-tefca\"").ShouldBe(!shown);
            page.Html.Contains("No trust domain follows TEFCA, so exchange purposes are not used.").ShouldBe(!shown);
            page.Html.Contains(organization.Name).ShouldBe(shown);
            page.Html.Contains("Authorize exchange purpose").ShouldBe(shown);
            page.Html.ShouldNotContain("exchange-purposes-no-catalog");

            (await WithDbAsync(db => db.OrganizationExchangePurposes.Where(p => p.OrganizationId == organization.Id).Select(p => p.Code).ToListAsync()))
                .ShouldBe(["T-TRTMNT"]);
        }

        await ShownAsync(false);
        AdoptsTefca(true);
        await ShownAsync(true);
        AdoptsTefca(false);
        await ShownAsync(false);

        // A framework this portal does not know is no reason to show it, and breaks nothing.
        CaChanges(catalog => catalog.TrustDomains.Single(t => t.Id == CatalogueCa.TrustDomainId).Frameworks.Add(new CatalogFramework { Id = "from-a-newer-sigyll" }));
        await ShownAsync(false);
        // Nor is a trust domain that is switched off.
        CaChanges(catalog => catalog.TrustDomains.Single(t => t.Id == CatalogueCa.RetiredId).AdoptTefca());
        await ShownAsync(false);

        AdoptsTefca(true);
        await ShownAsync(true);
    }

    [Fact]
    public async Task WhenTheCatalogCannotBeRead_TheExchangePurposesPageSaysThat_NotThatNobodyFollowsTefca()
    {
        AdoptsTefca(true);
        using var staff = await SignedInAsync(_staffEmail, _staffKey);
        (await Browser.GetAsync(staff, "/")).Html.ShouldContain(MenuItem);

        CaChanges(catalog => { catalog.TrustDomains.Clear(); catalog.Profiles.Clear(); });

        var page = (await Browser.GetAsync(staff, "/ra/exchange-purposes")).Html;
        page.ShouldContain("data-testid=\"exchange-purposes-no-catalog\"");
        page.ShouldNotContain("No trust domain follows TEFCA");
    }

    [Fact]
    public async Task ExchangePurposes_AreForStaff_WhateverTheTrustDomainsFollow()
    {
        AdoptsTefca(true);
        using var requester = await SignedInAsync(await PersonAsync());
        (await Browser.GetAsync(requester, "/")).Html.ShouldNotContain(MenuItem);
        (await Browser.GetAsync(requester, "/ra/exchange-purposes")).Url.AbsolutePath.ShouldBe("/Account/AccessDenied");
    }
}
