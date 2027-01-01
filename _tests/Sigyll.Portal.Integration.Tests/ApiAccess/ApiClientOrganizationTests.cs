#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Integration.Tests.Acme;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.ApiAccess;
using Sigyll.Portal.Services.Staff;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests.ApiAccess;

/// <summary>
/// The organization an app acts for: its owner chooses it when registering the app, from the ones they belong to, it
/// never changes afterwards, and the pages say what it is. What it lets the app be given is in
/// <see cref="ApiClientOrganizationRuleTests"/>.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class ApiClientOrganizationTests(PortalApp app) : IAsyncLifetime
{
    private const string SoftwareId = FakeIssuingCa.SoftwareTrustId;
    private const string NotAMember = "You are not a member of that organization.";

    private ApiIssuanceHost _host = null!;

    public Task InitializeAsync()
    {
        _host = new ApiIssuanceHost(app);
        return Task.CompletedTask;
    }

    public async Task DisposeAsync() => await _host.DisposeAsync();

    private async Task<ApiClient> RegisterAsync(ClaimsPrincipal owner, int? organizationId, string name = "Test app")
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return await _host.WithAsync<ApiClientService, ApiClient>(s => s.RegisterAsync(owner, name, TestKeys.Certificate(key), organizationId));
    }

    private async Task<string> RefusalAsync(ClaimsPrincipal owner, int organizationId) =>
        (await Should.ThrowAsync<ApiClientException>(() => RegisterAsync(owner, organizationId))).Message;

    private Task<List<ApiClient>> StoredAsync(ClaimsPrincipal owner)
    {
        var id = owner.FindFirstValue(ClaimTypes.NameIdentifier)!;
        return _host.WithAsync<PortalDbContext, List<ApiClient>>(db => db.ApiClients.AsNoTracking().Where(c => c.OwnerUserId == id).ToListAsync());
    }

    // ---- choosing it ----

    [Fact]
    public async Task AMember_RegistersAnAppForTheOrganization_AndTheAuditTrailSaysWhich()
    {
        var clinic = await _host.OrganizationAsync(null, "T-TRTMNT");
        var (owner, email) = await _host.PersonAsync();
        await _host.AddMemberAsync(clinic, email);

        var client = await RegisterAsync(owner, clinic.Id);

        var stored = (await StoredAsync(owner)).ShouldHaveSingleItem();
        (stored.Id, stored.OrganizationId, stored.Status).ShouldBe((client.Id, clinic.Id, ApiClientStatus.Pending));
        var registered = (await app.AuditEventsAsync(email)).Single(e => e.Action == PortalAuditActions.ApiClientRegistered);
        (registered.Actor, registered.Succeeded).ShouldBe((email, true));
        registered.Detail!.ShouldStartWith($"API client {client.ClientId} ('Test app') registered with ");
        registered.Detail!.ShouldEndWith($", for organization '{clinic.Name}' (#{clinic.Id}); waiting for approval.");
        // Staff see it, with what it is authorized for, on the list of apps.
        var listed = (await _host.WithAsync<ApiClientService, List<ApiClientListing>>(s => s.ListAllAsync(ApiIssuanceHost.Staff)))
            .Single(l => l.Client.Id == client.Id).Client.Organization.ShouldNotBeNull();
        (listed.Name, listed.ExchangePurposes.Single().Code).ShouldBe((clinic.Name, "T-TRTMNT"));
    }

    [Fact]
    public async Task AnAppRegisteredForNone_ActsForNone_AndTheAuditTrailSaysSo()
    {
        // Also when its owner belongs to an organization: none is an answer too.
        var (owner, email) = await _host.PersonAsync();
        await _host.AddMemberAsync(await _host.OrganizationAsync(null), email);

        var client = await RegisterAsync(owner, null);

        (await StoredAsync(owner)).ShouldHaveSingleItem().OrganizationId.ShouldBeNull();
        var registered = (await app.AuditEventsAsync(email)).Single(e => e.Action == PortalAuditActions.ApiClientRegistered);
        registered.Detail!.ShouldStartWith($"API client {client.ClientId} ('Test app') registered with ");
        registered.Detail!.ShouldEndWith(", for no organization; waiting for approval.");
    }

    [Fact]
    public async Task AnOrganizationTheOwnerIsNotIn_IsRefused_InTheSameWordsAsOneThatDoesNotExist()
    {
        var clinic = await _host.OrganizationAsync(SoftwareId);
        var disabled = await _host.OrganizationAsync(SoftwareId);
        await _host.EnableAsync(disabled, false);
        var (owner, email) = await _host.PersonAsync();

        (await RefusalAsync(owner, clinic.Id)).ShouldBe(NotAMember);
        (await RefusalAsync(owner, int.MaxValue)).ShouldBe(NotAMember);
        // Not that it is disabled, either: that would say there is one.
        (await RefusalAsync(owner, disabled.Id)).ShouldBe(NotAMember);
        // Once a member is not enough.
        await _host.AddMemberAsync(clinic, email);
        await _host.RemoveMemberAsync(clinic, email);
        (await RefusalAsync(owner, clinic.Id)).ShouldBe(NotAMember);
        // Nor is being staff.
        (await RefusalAsync(ApiIssuanceHost.Staff, clinic.Id)).ShouldBe(NotAMember);

        (await StoredAsync(owner)).ShouldBeEmpty();
        (await app.AuditEventsAsync(email)).ShouldNotContain(e => e.Action == PortalAuditActions.ApiClientRegistered);
    }

    [Fact]
    public async Task ADisabledOrganization_IsRefused_AlsoToAMember()
    {
        var clinic = await _host.OrganizationAsync(SoftwareId);
        var (owner, email) = await _host.PersonAsync();
        await _host.AddMemberAsync(clinic, email);
        await _host.EnableAsync(clinic, false);

        (await RefusalAsync(owner, clinic.Id)).ShouldBe($"Organization '{clinic.Name}' is disabled.");
        (await StoredAsync(owner)).ShouldBeEmpty();

        await _host.EnableAsync(clinic, true);
        (await RegisterAsync(owner, clinic.Id)).OrganizationId.ShouldBe(clinic.Id);
    }

    [Fact]
    public async Task TheOrganizationsToChooseFrom_AreTheEnabledOnesTheAccountIsIn_ByName()
    {
        var (owner, email) = await _host.PersonAsync();
        Task<List<Organization>> ChoicesAsync(ClaimsPrincipal who) =>
            _host.WithAsync<ApiClientService, List<Organization>>(s => s.ListMyOrganizationsAsync(who));
        (await ChoicesAsync(owner)).ShouldBeEmpty();

        var mine = new[] { await _host.OrganizationAsync(null), await _host.OrganizationAsync(null), await _host.OrganizationAsync(null) };
        foreach (var organization in mine)
            await _host.AddMemberAsync(organization, email);
        await _host.EnableAsync(mine[1], false);
        var (other, otherEmail) = await _host.PersonAsync();
        var theirs = await _host.OrganizationAsync(null);
        await _host.AddMemberAsync(theirs, otherEmail);

        (await ChoicesAsync(owner)).Select(o => o.Name).ShouldBe(new[] { mine[0].Name, mine[2].Name }.Order(StringComparer.Ordinal));
        (await ChoicesAsync(other)).Select(o => o.Id).ShouldBe([theirs.Id]);
        await Should.ThrowAsync<UnauthorizedAccessException>(() => ChoicesAsync(new ClaimsPrincipal(new ClaimsIdentity())));
    }

    // ---- and it stays ----

    [Fact]
    public void NothingTheServiceOffers_ChangesTheOrganizationOfAnApp()
    {
        // Every way in that takes an organization: registering an app, and reading what an organization gives.
        typeof(ApiClientService).GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly)
            .Where(m => m.GetParameters().Any(p => p.Name!.Contains("organization", StringComparison.OrdinalIgnoreCase)
                || p.ParameterType == typeof(Organization) || p.ParameterType == typeof(ApiClient)))
            .Select(m => m.Name).ShouldBe([nameof(ApiClientService.RegisterAsync), nameof(ApiClientService.AuthorizedExchangePurposesAsync)], ignoreOrder: true);
    }

    [Fact]
    public async Task WhatAnAppIsAuthorizedFor_IsItsEnabledOrganizationsCodes_AndNoOthers()
    {
        var clinic = await _host.OrganizationAsync(null, "T-TRTMNT", "T-PYMNT");
        await _host.OrganizationAsync(null, "T-IAS");
        Task<List<string>> CodesAsync(int? id) => _host.WithAsync<PortalDbContext, List<string>>(db => ApiClientService.AuthorizedExchangePurposesAsync(db, id));

        (await CodesAsync(clinic.Id)).ShouldBe(["T-PYMNT", "T-TRTMNT"]);
        (await CodesAsync(null)).ShouldBeEmpty();
        (await CodesAsync(int.MaxValue)).ShouldBeEmpty();
        await _host.EnableAsync(clinic, false);
        (await CodesAsync(clinic.Id)).ShouldBeEmpty();
    }

    // ---- the pages ----

    /// <summary>A browser signed in as the account, with its authenticator app's code when it has one.</summary>
    private async Task<HttpClient> SignedInAsync(string email, string? authenticator = null)
    {
        var browser = _host.Browser();
        var page = await Browser.SubmitAsync(browser, "/Account/Login", "login",
            new Dictionary<string, string> { ["Input.Email"] = email, ["Input.Password"] = PortalApp.Password });
        if (authenticator is not null)
            await Browser.SubmitAsync(browser, page.PathAndQuery, "login-with-2fa",
                new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(authenticator) });
        return browser;
    }

    private async Task<HttpClient> StaffBrowserAsync()
    {
        var email = $"ra-{Guid.NewGuid():N}@example.test";
        return await SignedInAsync(email, (await app.CreateUserAsync(email, authenticator: true, roles: StaffService.Ra))!);
    }

    /// <summary>The page as a person reads it: entities decoded, and each run of white space one space.</summary>
    private static async Task<string> PageAsync(HttpClient browser, string path)
    {
        var page = await Browser.GetAsync(browser, path);
        page.Status.ShouldBe(HttpStatusCode.OK);
        page.Url.AbsolutePath.ShouldBe(path);
        return string.Join(' ', WebUtility.HtmlDecode(page.Html).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
    }

    /// <summary>What stands between <paramref name="from"/> and the next <paramref name="to"/>, looking only after <paramref name="after"/>.</summary>
    private static string Between(string html, string from, string to, string? after = null)
    {
        var start = after is null ? 0 : html.IndexOf(after, StringComparison.Ordinal);
        start.ShouldBeGreaterThanOrEqualTo(0, $"the page does not have {after}");
        start = html.IndexOf(from, start, StringComparison.Ordinal);
        start.ShouldBeGreaterThanOrEqualTo(0, $"the page does not have {from}");
        var end = html.IndexOf(to, start, StringComparison.Ordinal);
        end.ShouldBeGreaterThan(start, $"the page does not have {to} after {from}");
        return html[start..end];
    }

    private static void ShouldHaveNoControl(string html)
    {
        foreach (var control in new[] { "<select", "<input", "<button", "<fluent-", "<form" })
            html.ShouldNotContain(control);
    }

    [Fact]
    public async Task TheRegisterPage_OffersTheOwnersEnabledOrganizations_AndSaysTheChoiceIsPermanent()
    {
        var (_, email) = await _host.PersonAsync();
        var mine = new[] { await _host.OrganizationAsync(null), await _host.OrganizationAsync(null) };
        var disabled = await _host.OrganizationAsync(null);
        var theirs = await _host.OrganizationAsync(null);
        using var browser = await SignedInAsync(email);
        async Task<(string Choice, string Note)> ShownAsync()
        {
            var html = await PageAsync(browser, "/api-access/new");
            return (Between(html, "data-testid=\"api-client-organization-choice\"", "</select>"),
                Between(html, "data-testid=\"api-client-organization-note\"", "</span>"));
        }

        // In none: nothing to choose, and the page says what that means.
        var (choice, note) = await ShownAsync();
        choice.Split("<option").Length.ShouldBe(2);
        choice.ShouldContain("No organization");
        note.ShouldContain("You are not a member of any organization, so the app will act for none.");
        note.ShouldContain("This cannot be changed once the app is registered, and an app registered for no organization never gains one.");

        foreach (var organization in mine.Append(disabled))
            await _host.AddMemberAsync(organization, email);
        await _host.EnableAsync(disabled, false);

        (choice, note) = await ShownAsync();
        choice.Split("<option").Length.ShouldBe(4);
        foreach (var organization in mine)
        {
            choice.ShouldContain($"value=\"{organization.Id}\"");
            choice.ShouldContain(organization.Name);
        }
        choice.ShouldContain("No organization");
        choice.ShouldNotContain(disabled.Name);
        choice.ShouldNotContain(theirs.Name);
        note.ShouldNotContain("You are not a member");
        note.ShouldContain("This cannot be changed once the app is registered");
    }

    [Fact]
    public async Task TheOwnersPage_SaysWhichOrganizationTheAppActsFor_AndHasNothingToChangeIt()
    {
        var clinic = await _host.OrganizationAsync(null);
        var (owner, email) = await _host.PersonAsync();
        await _host.AddMemberAsync(clinic, email);
        var acting = await RegisterAsync(owner, clinic.Id);
        var alone = await RegisterAsync(owner, null);
        using var browser = await SignedInAsync(email);
        async Task<string> FactAsync(ApiClient client) =>
            Between(await PageAsync(browser, $"/api-access/{client.Id}"), "data-testid=\"api-client-organization\"", "data-testid=\"api-client-limits\"");

        var fact = await FactAsync(acting);
        fact.ShouldContain(clinic.Name);
        fact.ShouldContain("Chosen when the app was registered, and not changed afterwards.");
        fact.ShouldNotContain("Disabled");
        ShouldHaveNoControl(fact);

        var none = await FactAsync(alone);
        none.ShouldContain("None");
        none.ShouldContain("To act for one, register a new app.");
        none.ShouldNotContain(clinic.Name);
        ShouldHaveNoControl(none);

        await _host.EnableAsync(clinic, false);
        (await FactAsync(acting)).ShouldContain("Disabled");
    }

    [Fact]
    public async Task TheStaffPage_SaysWhichOrganizationAnAppActsFor_WhatThatGives_AndWhatIsRefused_WithNothingToChangeIt()
    {
        _host.Ca.TrustDomains.Single(t => t.Id == SoftwareId).AdoptTefca();
        await _host.CatalogChangedAsync();
        var grant = (SoftwareId, FakeIssuingCa.ClientProfileId);
        var authorized = await _host.OrganizationAsync(SoftwareId, "T-TRTMNT", "T-PYMNT");
        var bare = await _host.OrganizationAsync(null);
        var disabled = await _host.OrganizationAsync(SoftwareId, "T-TRTMNT");
        var left = await _host.OrganizationAsync(SoftwareId);

        var none = await _host.ClientAsync();
        var noneGranted = await _host.ClientAsync(grant);
        var good = await _host.ClientAsync(authorized, grant);
        // Granted only where no framework is followed: nothing of it is refused.
        var elsewhere = await _host.ClientAsync(bare, (FakeIssuingCa.RootTrustId, FakeIssuingCa.ClientProfileId));
        var notHeld = await _host.ClientAsync(bare, grant);
        var ofDisabled = await _host.ClientAsync(disabled);
        var ownerGone = await _host.ClientAsync(left, grant);
        await _host.EnableAsync(disabled, false);
        await _host.RemoveMemberAsync(left, ownerGone.OwnerEmail);
        using var staff = await StaffBrowserAsync();

        const string closed = "data-testid=\"api-client-organization-closed\"";
        const string gone = "data-testid=\"api-client-organization-owner-gone\"";
        const string noOrganization = "data-testid=\"api-client-organization-none\"";
        var html = await PageAsync(staff, "/ra/api-clients");

        foreach (var client in new[] { none, noneGranted, good, elsewhere, notHeld, ofDisabled, ownerGone })
        {
            ShouldHaveNoControl(Section(client));
            Section(client).ShouldContain($"{client.OwnerEmail} chose this when registering the app. It is not changed afterwards");
            Section(client).Contains(closed).ShouldBe(client == noneGranted || client == notHeld);
            Section(client).Contains(gone).ShouldBe(client == ownerGone);
            Section(client).Contains(noOrganization).ShouldBe(client == none || client == noneGranted);
        }
        html.ShouldNotContain("api-client-organization-edit");

        Section(good).ShouldContain(authorized.Name);
        Section(good).ShouldContain("It is enabled and the app's owner is one of its people.");
        Section(good).ShouldContain("Authorized for T-PYMNT, T-TRTMNT.");

        Section(elsewhere).ShouldContain("It is authorized for no exchange purpose, so neither is the app.");

        Section(ofDisabled).ShouldContain("While it is disabled the app is given no certificate.");
        Section(ofDisabled).ShouldNotContain("T-TRTMNT");

        Section(ownerGone).ShouldContain("Owner is not a member");
        Section(ownerGone).ShouldContain($"{ownerGone.OwnerEmail} is not one of its people, so the app is given no certificate.");

        Section(notHeld).ShouldContain($"Granted above, and refused all the same: {FakeIssuingCa.SoftwareTrust}. It follows TEFCA, and {bare.Name} is not authorized for it.");
        Section(noneGranted).ShouldContain($"Granted above, and refused all the same: {FakeIssuingCa.SoftwareTrust}. It follows TEFCA, and the app acts for no organization.");

        // It decides what an app is given wherever it asks, so it is shown also where no trust domain follows TEFCA.
        _host.Ca.TrustDomains.Single(t => t.Id == SoftwareId).StopUsingTefca();
        await _host.CatalogChangedAsync();
        html = await PageAsync(staff, "/ra/api-clients");
        Section(good).ShouldContain(authorized.Name);
        Section(ownerGone).ShouldContain(gone);
        Section(notHeld).ShouldNotContain(closed);
        Section(noneGranted).ShouldNotContain(closed);

        string Section(TestApiClient client) =>
            Between(html, "data-testid=\"api-client-organization\"", "data-testid=\"api-client-limits\"", after: client.Client.ClientId);
    }

    [Fact]
    public async Task TheOrganizationsPage_ListsTheAppsRegisteredForEach_AndMarksOneWhoseOwnerLeft()
    {
        var clinic = await _host.OrganizationAsync(null);
        var empty = await _host.OrganizationAsync(null);
        var (first, firstEmail) = await _host.PersonAsync();
        var (second, secondEmail) = await _host.PersonAsync();
        foreach (var email in new[] { firstEmail, secondEmail })
            await _host.AddMemberAsync(clinic, email);
        var stays = await RegisterAsync(first, clinic.Id, "Stays");
        var leaves = await RegisterAsync(second, clinic.Id, "Leaves");
        var alone = await RegisterAsync(first, null, "Acts for none");
        await _host.RemoveMemberAsync(clinic, secondEmail);

        (await _host.ListedAsync(clinic)).Apps.ShouldBe(
        [
            new OrganizationApp(leaves.Id, "Leaves", leaves.ClientId, secondEmail, OwnerIsMember: false),
            new OrganizationApp(stays.Id, "Stays", stays.ClientId, firstEmail, OwnerIsMember: true),
        ]);
        (await _host.ListedAsync(empty)).Apps.ShouldBeEmpty();

        using var staff = await StaffBrowserAsync();
        var html = await PageAsync(staff, "/ra/organizations");
        string AppsOf(Organization organization) =>
            Between(html, "data-testid=\"organization-apps\"", "</section>", after: $"aria-label=\"{organization.Name}\"");

        var items = AppsOf(clinic).Split("data-testid=\"organization-app\"").Skip(1).ToList();
        items.Count.ShouldBe(2);
        items[0].ShouldContain(leaves.ClientId);
        items[0].ShouldContain($"owned by {secondEmail}");
        items[0].ShouldContain("data-testid=\"organization-app-owner-gone\"");
        items[1].ShouldContain(stays.ClientId);
        items[1].ShouldContain($"owned by {firstEmail}");
        items[1].ShouldNotContain("organization-app-owner-gone");
        html.ShouldNotContain(alone.ClientId);
        AppsOf(empty).ShouldContain("None. One of its people chooses it when they register an app");
    }
}
