#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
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
/// The organization an app acts for: who may say so, and that the app gets names with that organization's exchange
/// purposes, and no others, for as long as the organization has them and the app acts for it.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class ApiClientOrganizationTests(PortalApp app) : IAsyncLifetime
{
    private const string Password = "a-password-the-app-chose";
    private const string SoftwareId = FakeIssuingCa.SoftwareTrustId;
    private const string TestSetId = FakeIssuingCa.TestSetId;
    private const string Purpose = "T-TRTMNT";
    private const string Name = "https://fhir.example.test/client/T-TRTMNT";

    private readonly List<int> _organizations = [];
    private ApiIssuanceHost _host = null!;

    public async Task InitializeAsync()
    {
        _host = new ApiIssuanceHost(app);
        _host.Ca.TrustDomains.Single(t => t.Id == SoftwareId).AdoptTefca();
        await _host.CaOffersRecipesAsync(SoftwareId, TestSetId);
    }

    public async Task DisposeAsync()
    {
        await _host.WithAsync<PortalDbContext>(db => db.Organizations.Where(o => _organizations.Contains(o.Id)).ExecuteDeleteAsync());
        await _host.DisposeAsync();
    }

    private async Task<Organization> OrganizationAsync(params string[] codes)
    {
        var organization = await _host.WithAsync<OrganizationService, Organization>(s => s.CreateAsync(ApiIssuanceHost.Staff, $"Clinic {Guid.NewGuid():N}"));
        _organizations.Add(organization.Id);
        foreach (var code in codes)
            await _host.WithAsync<ExchangePurposeService>(s => s.AuthorizeAsync(ApiIssuanceHost.Staff, organization.Id, code));
        return organization;
    }

    private Task ActForAsync(TestApiClient client, int? organizationId) =>
        _host.WithAsync<ApiClientService>(s => s.SetOrganizationAsync(ApiIssuanceHost.Staff, client.Client.Id, organizationId));

    private Task<ApiClient> StoredAsync(TestApiClient client) =>
        _host.WithAsync<PortalDbContext, ApiClient>(db => db.ApiClients.AsNoTracking().SingleAsync(c => c.Id == client.Client.Id));

    private async Task<string> RefusalAsync(TestApiClient client, int? organizationId) =>
        (await Should.ThrowAsync<ApiClientException>(() => ActForAsync(client, organizationId))).Message;

    // ---- who may say so ----

    [Fact]
    public async Task Staff_SayWhichOrganizationAnAppActsFor_AndEachChangeIsAudited()
    {
        var client = await _host.ClientAsync();
        var clinic = await OrganizationAsync(Purpose);
        var other = await OrganizationAsync();
        (await StoredAsync(client)).OrganizationId.ShouldBeNull();
        (await RefusalAsync(client, null)).ShouldBe("That is what the app already has.");

        await ActForAsync(client, clinic.Id);
        (await StoredAsync(client)).OrganizationId.ShouldBe(clinic.Id);
        (await RefusalAsync(client, clinic.Id)).ShouldBe("That is what the app already has.");
        // Staff see it, with what it is authorized for, on the list of apps.
        var listed = (await _host.WithAsync<ApiClientService, List<ApiClientListing>>(s => s.ListAllAsync(ApiIssuanceHost.Staff)))
            .Single(l => l.Client.Id == client.Client.Id).Client.Organization.ShouldNotBeNull();
        (listed.Name, listed.ExchangePurposes.Single().Code).ShouldBe((clinic.Name, Purpose));

        await ActForAsync(client, other.Id);
        await ActForAsync(client, null);
        (await StoredAsync(client)).OrganizationId.ShouldBeNull();

        var audited = (await app.AuditEventsAsync(client.OwnerEmail)).Where(e => e.Action == PortalAuditActions.ApiClientOrganizationChanged).ToList();
        var who = $"API client {client.Client.ClientId} ('Test app')";
        audited.Select(e => e.Detail).ShouldBe(
        [
            $"{who} now acts for organization '{clinic.Name}' (#{clinic.Id}) and is authorized for its exchange purposes.",
            $"{who} now acts for organization '{other.Name}' (#{other.Id}) and is authorized for its exchange purposes.",
            $"{who} no longer acts for an organization and is authorized for no exchange purpose.",
        ]);
        audited.ShouldAllBe(e => e.Actor == "ra@example.test" && e.Succeeded);
    }

    [Fact]
    public async Task AnOrganizationThatIsGoneOrDisabled_CannotBeChosen()
    {
        var client = await _host.ClientAsync();
        var disabled = await OrganizationAsync(Purpose);
        var enabled = await OrganizationAsync();
        await _host.WithAsync<OrganizationService>(s => s.SetEnabledAsync(ApiIssuanceHost.Staff, disabled.Id, false));

        (await RefusalAsync(client, disabled.Id)).ShouldBe($"Organization '{disabled.Name}' is disabled.");
        (await RefusalAsync(client, int.MaxValue)).ShouldBe("That organization no longer exists.");
        (await StoredAsync(client)).OrganizationId.ShouldBeNull();
        (await Should.ThrowAsync<ApiClientException>(() => _host.WithAsync<ApiClientService>(s =>
            s.SetOrganizationAsync(ApiIssuanceHost.Staff, int.MaxValue, enabled.Id)))).Message.ShouldBe("That app no longer exists.");

        // The choices are the enabled ones.
        var choices = (await _host.WithAsync<ApiClientService, List<Organization>>(s => s.ListOrganizationsAsync(ApiIssuanceHost.Staff))).Select(o => o.Id).ToList();
        choices.ShouldContain(enabled.Id);
        choices.ShouldNotContain(disabled.Id);
        (await app.AuditEventsAsync(client.OwnerEmail)).ShouldNotContain(e => e.Action == PortalAuditActions.ApiClientOrganizationChanged);
    }

    [Fact]
    public async Task TheAppsOwner_CannotSayWhichOrganizationItActsFor()
    {
        var client = await _host.ClientAsync();
        var clinic = await OrganizationAsync(Purpose);
        var owner = ApiIssuanceHost.Principal((await app.FindUserAsync(client.OwnerEmail))!.Id, client.OwnerEmail);

        await Should.ThrowAsync<UnauthorizedAccessException>(() =>
            _host.WithAsync<ApiClientService>(s => s.SetOrganizationAsync(owner, client.Client.Id, clinic.Id)));
        await Should.ThrowAsync<UnauthorizedAccessException>(() => _host.WithAsync<ApiClientService>(s => s.ListOrganizationsAsync(owner)));
        (await StoredAsync(client)).OrganizationId.ShouldBeNull();
    }

    [Fact]
    public async Task WhatAnAppIsAuthorizedFor_IsItsEnabledOrganizationsCodes_AndNoOthers()
    {
        var clinic = await OrganizationAsync("T-TRTMNT", "T-PYMNT");
        await OrganizationAsync("T-IAS");
        Task<List<string>> CodesAsync(int? id) => _host.WithAsync<PortalDbContext, List<string>>(db => ApiClientService.AuthorizedExchangePurposesAsync(db, id));

        (await CodesAsync(clinic.Id)).ShouldBe(["T-PYMNT", "T-TRTMNT"]);
        (await CodesAsync(null)).ShouldBeEmpty();
        (await CodesAsync(int.MaxValue)).ShouldBeEmpty();
        await _host.WithAsync<OrganizationService>(s => s.SetEnabledAsync(ApiIssuanceHost.Staff, clinic.Id, false));
        (await CodesAsync(clinic.Id)).ShouldBeEmpty();
    }

    // ---- what it gives ----

    [Fact]
    public async Task AnApp_GetsNamesWithItsOrganizationsPurpose_EveryWayItCanAsk_UntilAnyOfItIsTakenBack()
    {
        var client = await _host.ClientAsync((SoftwareId, FakeIssuingCa.ClientProfileId));
        await _host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, TestSetId));
        var clinic = await OrganizationAsync(Purpose);
        await ActForAsync(client, clinic.Id);

        // An order and a run first: they make the certificates the renewals are asked for.
        var ordered = await client.OrderAsync(Order());
        ordered.Status.ShouldBe(HttpStatusCode.Created, ordered.Body);
        (await RunAsync()).ShouldBe(HttpStatusCode.OK);
        var fromTheRecipe = await _host.WithAsync<PortalDbContext, string>(db => db.ApiCertificates
            .Where(c => c.ApiClientId == client.Client.Id && c.RecipeLabel == "good-ec").Select(c => c.SerialNumber!).SingleAsync());

        (string What, Func<Task<ApiReply>> AskAsync)[] ways =
        [
            ("an order", () => client.OrderAsync(Order())),
            ("a renewal", () => client.PostAsync($"/api/v1/certificates/{ordered.Text("serialNumber")}/renew", new { p12Password = Password })),
            ("a recipe run", () => client.PostAsync("/api/v1/recipes/run", RunOrder())),
            ("a renewal of a recipe's certificate", () => client.PostAsync($"/api/v1/certificates/{fromTheRecipe}/renew", new { p12Password = Password })),
        ];
        async Task ShouldBeIssuedAsync(string when)
        {
            foreach (var (what, askAsync) in ways)
            {
                var reply = await askAsync();
                ((int)reply.Status).ShouldBeInRange(200, 201, $"{what} {when}: {reply.Body}");
                LastSent(what).ShouldBe(new[] { Purpose }, ignoreOrder: false, customMessage: $"{what} {when}");
                // And whose they are, by the id the CA keeps with the certificate.
                (what.Contains("recipe") ? _host.Ca.RecipeRuns.Last().OrganizationId : _host.Ca.Requests.Last().OrganizationId)
                    .ShouldBe(clinic.PublicId, $"{what} {when}");
            }
        }
        async Task ShouldBeRefusedAsync(string when, params string[] sent)
        {
            var before = await IssuedAsync();
            foreach (var (what, askAsync) in ways)
            {
                var problem = (await askAsync()).ShouldBeProblem(HttpStatusCode.BadRequest, "issuance-refused");
                problem.Text("detail").ShouldBe(FakePurposeRule.NotAuthorized(Purpose), $"{what} {when}");
                LastSent(what).ShouldBe(sent, ignoreOrder: false, customMessage: $"{what} {when}");
            }
            (await IssuedAsync()).ShouldBe(before, when);
        }
        IEnumerable<string> LastSent(string what) => what.Contains("recipe")
            ? _host.Ca.RecipeRuns.Last().AuthorizedExchangePurposes! : _host.Ca.Requests.Last().AuthorizedExchangePurposes!;

        await ShouldBeIssuedAsync("for an organization that has the code");

        await _host.WithAsync<OrganizationService>(s => s.SetEnabledAsync(ApiIssuanceHost.Staff, clinic.Id, false));
        await ShouldBeRefusedAsync("after the organization is disabled");
        await _host.WithAsync<OrganizationService>(s => s.SetEnabledAsync(ApiIssuanceHost.Staff, clinic.Id, true));
        await ShouldBeIssuedAsync("after it is enabled again");

        await _host.WithAsync<ExchangePurposeService>(s => s.AuthorizeAsync(ApiIssuanceHost.Staff, clinic.Id, "T-PYMNT"));
        await _host.WithAsync<ExchangePurposeService>(s => s.WithdrawAsync(ApiIssuanceHost.Staff, clinic.Id, Purpose));
        await ShouldBeRefusedAsync("after the code is withdrawn and another given", "T-PYMNT");
        await _host.WithAsync<ExchangePurposeService>(s => s.AuthorizeAsync(ApiIssuanceHost.Staff, clinic.Id, Purpose));
        await _host.WithAsync<ExchangePurposeService>(s => s.WithdrawAsync(ApiIssuanceHost.Staff, clinic.Id, "T-PYMNT"));
        await ShouldBeIssuedAsync("after the code is given again");

        await ActForAsync(client, null);
        await ShouldBeRefusedAsync("after the organization is taken off the app");
        await ActForAsync(client, clinic.Id);
        await ShouldBeIssuedAsync("after the app acts for it again");

        // Deleting the organization leaves the app, which then acts for none.
        await _host.WithAsync<PortalDbContext>(db => db.Organizations.Where(o => o.Id == clinic.Id).ExecuteDeleteAsync());
        (await StoredAsync(client)).OrganizationId.ShouldBeNull();
        await ShouldBeRefusedAsync("after the organization is deleted");

        async Task<HttpStatusCode> RunAsync() => (await client.PostAsync("/api/v1/recipes/run", RunOrder())).Status;
        Task<int> IssuedAsync() => _host.WithAsync<PortalDbContext, int>(db =>
            db.ApiCertificates.CountAsync(c => c.ApiClientId == client.Client.Id && c.SerialNumber != null));
    }

    [Fact]
    public async Task ARefusedRun_IsOnRecordAsFailed_WithNoCertificate_AndCanBeSentAgain()
    {
        var client = await _host.ClientAsync();
        await _host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, TestSetId));
        var key = Guid.NewGuid().ToString("N");

        var problem = (await client.PostAsync("/api/v1/recipes/run", RunOrder(), key)).ShouldBeProblem(HttpStatusCode.BadRequest, "issuance-refused");
        problem.Text("title").ShouldBe("The CA did not issue the certificates.");

        var run = await _host.WithAsync<PortalDbContext, ApiRecipeRun>(db => db.ApiRecipeRuns.AsNoTracking().Include(r => r.Certificates)
            .SingleAsync(r => r.ApiClientId == client.Client.Id));
        (run.Status, run.Error, run.Certificates.Count).ShouldBe((ApiRecipeRunStatus.Failed, FakePurposeRule.NotAuthorized(Purpose), 0));

        await ActForAsync(client, (await OrganizationAsync(Purpose)).Id);
        (await client.PostAsync("/api/v1/recipes/run", RunOrder(), key)).Status.ShouldBe(HttpStatusCode.OK);
    }

    // ---- the page ----

    [Fact]
    public async Task TheStaffPage_SaysWhichOrganizationAnAppActsFor_AndWhatThatGives()
    {
        var clients = new List<TestApiClient>();
        foreach (var _ in Enumerable.Range(0, 4))
            clients.Add(await _host.ClientAsync());
        var authorized = await OrganizationAsync("T-TRTMNT", "T-PYMNT");
        var bare = await OrganizationAsync();
        var disabled = await OrganizationAsync(Purpose);
        await ActForAsync(clients[1], authorized.Id);
        await ActForAsync(clients[2], bare.Id);
        await ActForAsync(clients[3], disabled.Id);
        await _host.WithAsync<OrganizationService>(s => s.SetEnabledAsync(ApiIssuanceHost.Staff, disabled.Id, false));
        var staff = $"ra-{Guid.NewGuid():N}@example.test";
        var authenticator = (await app.CreateUserAsync(staff, authenticator: true, roles: StaffService.Ra))!;
        using var browser = _host.Browser();
        var page = await Browser.SubmitAsync(browser, "/Account/Login", "login",
            new Dictionary<string, string> { ["Input.Email"] = staff, ["Input.Password"] = PortalApp.Password });
        await Browser.SubmitAsync(browser, page.PathAndQuery, "login-with-2fa",
            new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(authenticator) });

        var html = (await Browser.GetAsync(browser, "/ra/api-clients")).Html;

        Section(clients[0]).ShouldContain("data-testid=\"api-client-organization-none\"");
        Section(clients[1]).ShouldContain(authorized.Name);
        Section(clients[1]).ShouldContain("Authorized for T-PYMNT, T-TRTMNT.");
        Section(clients[2]).ShouldContain("It is authorized for no exchange purpose, so neither is the app.");
        Section(clients[3]).ShouldContain("While it is disabled the app is authorized for no exchange purpose.");
        Section(clients[3]).ShouldNotContain(Purpose);

        // An organization gives an app its exchange purposes and nothing else, so without TEFCA there is nothing to choose.
        _host.Ca.TrustDomains.Single(t => t.Id == SoftwareId).StopUsingTefca();
        await _host.CatalogChangedAsync();
        var without = (await Browser.GetAsync(browser, "/ra/api-clients")).Html;
        without.ShouldContain(clients[1].Client.ClientId);
        without.ShouldNotContain("data-testid=\"api-client-organization\"");
        (await StoredAsync(clients[1])).OrganizationId.ShouldBe(authorized.Id);

        string Section(TestApiClient client)
        {
            var start = html.IndexOf(client.Client.ClientId, StringComparison.Ordinal);
            start.ShouldBeGreaterThan(0);
            start = html.IndexOf("data-testid=\"api-client-organization\"", start, StringComparison.Ordinal);
            start.ShouldBeGreaterThan(0);
            return html[start..html.IndexOf("data-testid=\"api-client-organization-edit\"", start, StringComparison.Ordinal)];
        }
    }

    private static object Order() => new
    {
        trustDomainId = SoftwareId, profileId = FakeIssuingCa.ClientProfileId, keyAlgorithm = "ECDSA-P256", p12Password = Password,
        subjectAltNames = new[] { new { type = "uri", value = Name } },
    };

    private static object RunOrder() => new
    {
        trustDomainId = SoftwareId, recipeId = TestSetId, p12Password = Password, subjectAltNames = new[] { new { type = "uri", value = Name } },
    };
}
