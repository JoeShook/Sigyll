#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Integration.Tests.Acme;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.ApiAccess;
using CertificateRequest = System.Security.Cryptography.X509Certificates.CertificateRequest;

namespace Sigyll.Portal.Integration.Tests.ApiAccess;

/// <summary>
/// What an app's organization must be for the app to be given a certificate, asked again each time and every way the
/// app can ask: an order, a renewal, a recipe run, and the renewal of a certificate a recipe made. What is taken
/// back stops the app at once, and what is given again lets it go on.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class ApiClientOrganizationRuleTests(PortalApp app) : IAsyncLifetime
{
    private const string Password = "a-password-the-app-chose";
    private const string SoftwareId = FakeIssuingCa.SoftwareTrustId;
    private const string TestSetId = FakeIssuingCa.TestSetId;
    private const string Purpose = "T-TRTMNT";
    private const string Name = "https://fhir.example.test/client/T-TRTMNT";

    private ApiIssuanceHost _host = null!;

    public async Task InitializeAsync()
    {
        _host = new ApiIssuanceHost(app);
        await _host.CaOffersRecipesAsync(SoftwareId, TestSetId);
    }

    public async Task DisposeAsync() => await _host.DisposeAsync();

    /// <summary>Whether the trust domain follows TEFCA from now on.</summary>
    private Task FollowsTefcaAsync(bool follows = true)
    {
        var trustDomain = _host.Ca.TrustDomains.Single(t => t.Id == SoftwareId);
        if (follows) trustDomain.AdoptTefca();
        else trustDomain.StopUsingTefca();
        return _host.CatalogChangedAsync();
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

    private sealed record Way(string What, bool OfARecipe, Func<Task<ApiReply>> AskAsync);

    /// <summary>
    /// An app that may ask every way there is. It orders a certificate and runs the recipe first, which makes the
    /// certificates the two renewals are asked for, so what holds now must let it.
    /// </summary>
    private async Task<(TestApiClient Client, Way[] Ways)> AppAsync(Organization? organization)
    {
        var client = await _host.ClientAsync(organization, (SoftwareId, FakeIssuingCa.ClientProfileId));
        await _host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, TestSetId));

        var ordered = await client.OrderAsync(Order());
        ordered.Status.ShouldBe(HttpStatusCode.Created, ordered.Body);
        (await client.PostAsync("/api/v1/recipes/run", RunOrder())).Status.ShouldBe(HttpStatusCode.OK);
        var fromTheRecipe = await _host.WithAsync<PortalDbContext, string>(db => db.ApiCertificates
            .Where(c => c.ApiClientId == client.Client.Id && c.RecipeLabel == "good-ec").Select(c => c.SerialNumber!).SingleAsync());
        Task<ApiReply> RenewAsync(string? serial) => client.PostAsync($"/api/v1/certificates/{serial}/renew", new { p12Password = Password });

        return (client,
        [
            new("an order", false, () => client.OrderAsync(Order())),
            new("a renewal", false, () => RenewAsync(ordered.Text("serialNumber"))),
            new("a recipe run", true, () => client.PostAsync("/api/v1/recipes/run", RunOrder())),
            new("a renewal of a recipe's certificate", true, () => RenewAsync(fromTheRecipe)),
        ]);
    }

    /// <summary>What the CA was last told of the app, whichever way it asked.</summary>
    private (string? OrganizationId, List<string> Purposes) Told(Way way)
    {
        if (!way.OfARecipe)
            return (_host.Ca.Requests.Last().OrganizationId, [.. _host.Ca.Requests.Last().AuthorizedExchangePurposes!]);
        return (_host.Ca.RecipeRuns.Last().OrganizationId, [.. _host.Ca.RecipeRuns.Last().AuthorizedExchangePurposes!]);
    }

    private async Task ShouldBeIssuedAsync(Way[] ways, string when, Organization? organization, params string[] purposes)
    {
        foreach (var way in ways)
        {
            var reply = await way.AskAsync();
            ((int)reply.Status).ShouldBeInRange(200, 201, $"{way.What} {when}: {reply.Body}");
            var told = Told(way);
            told.OrganizationId.ShouldBe(organization?.PublicId, $"{way.What} {when}");
            told.Purposes.ShouldBe(purposes, ignoreOrder: false, customMessage: $"{way.What} {when}");
        }
    }

    /// <summary>Every row an app's asking can leave, and everything the CA was asked.</summary>
    private async Task<(int Certificates, int Runs, int Orders, int RecipeRuns)> TracesAsync(TestApiClient client) => (
        await _host.WithAsync<PortalDbContext, int>(db => db.ApiCertificates.CountAsync(c => c.ApiClientId == client.Client.Id)),
        await _host.WithAsync<PortalDbContext, int>(db => db.ApiRecipeRuns.CountAsync(r => r.ApiClientId == client.Client.Id)),
        _host.Ca.Requests.Count, _host.Ca.RecipeRuns.Count);

    /// <summary>Refused every way with this code, saying each of <paramref name="says"/>, with no row made and nothing asked of the CA.</summary>
    private async Task ShouldBeRefusedAsync(TestApiClient client, Way[] ways, string when, string code, params string[] says)
    {
        var before = await TracesAsync(client);
        foreach (var way in ways)
        {
            var reply = await way.AskAsync();
            reply.Status.ShouldBe(HttpStatusCode.Forbidden, $"{way.What} {when}: {reply.Body}");
            var detail = reply.ShouldBeProblem(HttpStatusCode.Forbidden, code).Text("detail").ShouldNotBeNull();
            foreach (var said in says)
                detail.ShouldContain($"'{said}'", customMessage: $"{way.What} {when}");
            detail.ShouldEndWith("Nothing was issued.");
        }
        (await TracesAsync(client)).ShouldBe(before, when);
    }

    // ---- each part of the rule, every way an app can ask ----

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ADisabledOrganization_StopsItsApps_UntilItIsEnabledAgain(bool tefca)
    {
        await FollowsTefcaAsync(tefca);
        var clinic = await _host.OrganizationAsync(SoftwareId, Purpose);
        var (client, ways) = await AppAsync(clinic);
        await ShouldBeIssuedAsync(ways, "while all of it holds", clinic, Purpose);

        await _host.EnableAsync(clinic, false);
        await ShouldBeRefusedAsync(client, ways, "after the organization is disabled", "organization-disabled", clinic.Name);

        await _host.EnableAsync(clinic, true);
        await ShouldBeIssuedAsync(ways, "after it is enabled again", clinic, Purpose);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnOwnerWhoLeavesTheOrganization_StopsTheApp_UntilTheyAreAddedAgain(bool tefca)
    {
        await FollowsTefcaAsync(tefca);
        var clinic = await _host.OrganizationAsync(SoftwareId, Purpose);
        var (client, ways) = await AppAsync(clinic);

        await _host.RemoveMemberAsync(clinic, client.OwnerEmail);
        await ShouldBeRefusedAsync(client, ways, "after its owner left", "owner-not-member", clinic.Name);
        // Somebody else of the organization does not stand in for the owner.
        var (_, colleague) = await _host.PersonAsync();
        await _host.AddMemberAsync(clinic, colleague);
        await ShouldBeRefusedAsync(client, ways, "with only a colleague in it", "owner-not-member", clinic.Name);

        await _host.AddMemberAsync(clinic, client.OwnerEmail);
        await ShouldBeIssuedAsync(ways, "after its owner is added again", clinic, Purpose);
    }

    [Fact]
    public async Task WhereTefcaIsFollowed_TheOrganizationMustHoldTheTrustDomain()
    {
        await FollowsTefcaAsync();
        var clinic = await _host.OrganizationAsync(SoftwareId, Purpose);
        var (client, ways) = await AppAsync(clinic);

        await _host.WithdrawAsync(clinic, SoftwareId);
        // Another trust domain it holds is not this one.
        await _host.AuthorizeAsync(clinic, FakeIssuingCa.RootTrustId);
        await ShouldBeRefusedAsync(client, ways, "after the trust domain is withdrawn", "organization-not-authorized", clinic.Name, FakeIssuingCa.SoftwareTrust);

        await _host.AuthorizeAsync(clinic, SoftwareId);
        await ShouldBeIssuedAsync(ways, "after it is authorized again", clinic, Purpose);
    }

    [Fact]
    public async Task WhereTefcaIsNotFollowed_TheOrganizationNeedNotHoldTheTrustDomain()
    {
        var clinic = await _host.OrganizationAsync(null);
        var (_, ways) = await AppAsync(clinic);

        await ShouldBeIssuedAsync(ways, "with no trust domain authorized", clinic);
    }

    [Fact]
    public async Task AnAppThatActsForNone_IsIssued_ExceptWhereTefcaIsFollowed()
    {
        var (client, ways) = await AppAsync(null);
        await ShouldBeIssuedAsync(ways, "where TEFCA is not followed", null);

        await FollowsTefcaAsync();
        await ShouldBeRefusedAsync(client, ways, "where it is", "organization-required", FakeIssuingCa.SoftwareTrust);

        await FollowsTefcaAsync(false);
        await ShouldBeIssuedAsync(ways, "once it no longer is", null);
    }

    [Fact]
    public async Task AnExchangePurposeTheOrganizationDoesNotHold_IsForTheCaToRefuse()
    {
        await FollowsTefcaAsync();
        var clinic = await _host.OrganizationAsync(SoftwareId, Purpose);
        var (client, ways) = await AppAsync(clinic);

        await _host.WithAsync<ExchangePurposeService>(s => s.AuthorizeAsync(ApiIssuanceHost.Staff, clinic.Id, "T-PYMNT"));
        await _host.WithAsync<ExchangePurposeService>(s => s.WithdrawAsync(ApiIssuanceHost.Staff, clinic.Id, Purpose));
        var issued = await IssuedAsync();
        foreach (var way in ways)
        {
            (await way.AskAsync()).ShouldBeProblem(HttpStatusCode.BadRequest, "issuance-refused")
                .Text("detail").ShouldBe(FakePurposeRule.NotAuthorized(Purpose), way.What);
            // The CA was asked, and told whose app it is and what that organization has now.
            var told = Told(way);
            told.OrganizationId.ShouldBe(clinic.PublicId, way.What);
            told.Purposes.ShouldBe(["T-PYMNT"], way.What);
        }
        (await IssuedAsync()).ShouldBe(issued);

        await _host.WithAsync<ExchangePurposeService>(s => s.AuthorizeAsync(ApiIssuanceHost.Staff, clinic.Id, Purpose));
        await ShouldBeIssuedAsync(ways, "after the purpose is given again", clinic, "T-PYMNT", Purpose);

        Task<int> IssuedAsync() => _host.WithAsync<PortalDbContext, int>(db =>
            db.ApiCertificates.CountAsync(c => c.ApiClientId == client.Client.Id && c.SerialNumber != null));
    }

    [Fact]
    public async Task DeletingTheOrganization_LeavesTheApp_ActingForNone()
    {
        await FollowsTefcaAsync();
        var clinic = await _host.OrganizationAsync(SoftwareId, Purpose);
        var (client, ways) = await AppAsync(clinic);

        await _host.WithAsync<PortalDbContext>(db => db.Organizations.Where(o => o.Id == clinic.Id).ExecuteDeleteAsync());

        var stored = await _host.WithAsync<PortalDbContext, ApiClient>(db => db.ApiClients.AsNoTracking().SingleAsync(c => c.Id == client.Client.Id));
        (stored.OrganizationId, stored.Status).ShouldBe((null, ApiClientStatus.Approved));
        await ShouldBeRefusedAsync(client, ways, "after the organization is deleted", "organization-required", FakeIssuingCa.SoftwareTrust);
        await FollowsTefcaAsync(false);
        await ShouldBeIssuedAsync(ways, "where TEFCA is not followed", null);
    }

    // ---- sent again ----

    [Fact]
    public async Task ARefusedOrder_CanBeSentAgainUnderItsKey_AndOneThatWasIssuedIsStillAnsweredAfterwards()
    {
        var clinic = await _host.OrganizationAsync(SoftwareId);
        var client = await _host.ClientAsync(clinic, (SoftwareId, FakeIssuingCa.ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var order = new
        {
            trustDomainId = SoftwareId, profileId = FakeIssuingCa.ClientProfileId, subjectAltNames = new[] { new { type = "uri", value = Name } },
            csr = new CertificateRequest("CN=An app", key, HashAlgorithmName.SHA256).CreateSigningRequestPem(),
        };

        await _host.EnableAsync(clinic, false);
        (await client.OrderAsync(order, "order-1")).ShouldBeProblem(HttpStatusCode.Forbidden, "organization-disabled");
        await _host.EnableAsync(clinic, true);
        var issued = await client.OrderAsync(order, "order-1");
        issued.Status.ShouldBe(HttpStatusCode.Created, issued.Body);

        // What was issued stays issued: the repeat is answered from its record, and a new order is refused.
        await _host.EnableAsync(clinic, false);
        var again = await client.OrderAsync(order, "order-1");
        again.Status.ShouldBe(HttpStatusCode.OK, again.Body);
        again.Text("serialNumber").ShouldBe(issued.Text("serialNumber"));
        (await client.OrderAsync(order, "order-2")).ShouldBeProblem(HttpStatusCode.Forbidden, "organization-disabled");
    }

    [Fact]
    public async Task ARunTheCaRefused_IsOnRecordAsFailed_WithNoCertificate_AndCanBeSentAgain()
    {
        await FollowsTefcaAsync();
        var clinic = await _host.OrganizationAsync(SoftwareId);
        var client = await _host.ClientAsync(clinic);
        await _host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, TestSetId));
        var key = Guid.NewGuid().ToString("N");

        var problem = (await client.PostAsync("/api/v1/recipes/run", RunOrder(), key)).ShouldBeProblem(HttpStatusCode.BadRequest, "issuance-refused");
        problem.Text("title").ShouldBe("The CA did not issue the certificates.");

        var run = await _host.WithAsync<PortalDbContext, ApiRecipeRun>(db => db.ApiRecipeRuns.AsNoTracking().Include(r => r.Certificates)
            .SingleAsync(r => r.ApiClientId == client.Client.Id));
        (run.Status, run.Error, run.Certificates.Count).ShouldBe((ApiRecipeRunStatus.Failed, FakePurposeRule.NotAuthorized(Purpose), 0));

        await _host.WithAsync<ExchangePurposeService>(s => s.AuthorizeAsync(ApiIssuanceHost.Staff, clinic.Id, Purpose));
        (await client.PostAsync("/api/v1/recipes/run", RunOrder(), key)).Status.ShouldBe(HttpStatusCode.OK);
    }

    // ---- all of it, in the order people do it ----

    [Fact]
    public async Task FromAnOrganizationToACertificateWithItsPurpose_EachStepInTurn_AndEachMissingLinkSaysWhichItIs()
    {
        await FollowsTefcaAsync();
        var staff = ApiIssuanceHost.Staff;
        var (person, email) = await _host.PersonAsync();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Task<ApiClient> RegisterAsync(string name, int? organizationId) =>
            _host.WithAsync<ApiClientService, ApiClient>(s => s.RegisterAsync(person, name, TestKeys.Certificate(key), organizationId));
        async Task ApproveAndGrantAsync(ApiClient registered)
        {
            await _host.WithAsync<ApiClientService>(s => s.ApproveAsync(staff, registered.Id));
            await _host.WithAsync<ApiClientService>(s => s.GrantAsync(staff, registered.Id, SoftwareId, FakeIssuingCa.ClientProfileId));
        }

        // Staff make the organization, put the person in it, and say where it may request and for which purpose.
        var clinic = await _host.OrganizationAsync(null);
        await Should.ThrowAsync<ApiClientException>(() => RegisterAsync("Too early", clinic.Id));
        await _host.AddMemberAsync(clinic, email);
        await _host.AuthorizeAsync(clinic, SoftwareId);
        await AuthorizePurposeAsync();
        // The person registers the app for it, and staff let the app in.
        var registered = await RegisterAsync("Clinic app", clinic.Id);
        await ApproveAndGrantAsync(registered);
        var client = await _host.TokenAsync(registered, email, key);

        // The app asks, and has its certificate with the name that carries the purpose.
        var reply = await client.OrderAsync(Order());
        reply.Status.ShouldBe(HttpStatusCode.Created, reply.Body);
        using (var certificate = X509Certificate2.CreateFromPem(reply.Text("certificate")!))
        {
            var san = certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().ShouldHaveSingleItem();
            System.Text.Encoding.ASCII.GetString(san.RawData).ShouldContain(Name);
        }
        var asked = _host.Ca.Requests.ShouldHaveSingleItem();
        (asked.OrganizationId, asked.ClientId).ShouldBe((clinic.PublicId, registered.ClientId));
        asked.AuthorizedExchangePurposes.ShouldBe([Purpose]);
        var stored = await _host.WithAsync<PortalDbContext, ApiCertificate>(db => db.ApiCertificates.AsNoTracking().SingleAsync(c => c.ApiClientId == registered.Id));
        (stored.OrganizationId, stored.Status, stored.SerialNumber).ShouldBe((clinic.Id, ApiCertificateStatus.Issued, reply.Text("serialNumber")));

        // Each link taken away and given back: the same order says which one is missing, then is issued again.
        (HttpStatusCode Status, string Code, Func<Task> Break, Func<Task> Mend)[] links =
        [
            (HttpStatusCode.Forbidden, "organization-disabled", () => _host.EnableAsync(clinic, false), () => _host.EnableAsync(clinic, true)),
            (HttpStatusCode.Forbidden, "owner-not-member", () => _host.RemoveMemberAsync(clinic, email), () => _host.AddMemberAsync(clinic, email)),
            (HttpStatusCode.Forbidden, "organization-not-authorized", () => _host.WithdrawAsync(clinic, SoftwareId), () => _host.AuthorizeAsync(clinic, SoftwareId)),
            (HttpStatusCode.BadRequest, "issuance-refused",
                () => _host.WithAsync<ExchangePurposeService>(s => s.WithdrawAsync(staff, clinic.Id, Purpose)), AuthorizePurposeAsync),
            (HttpStatusCode.Forbidden, "not-granted", RemoveGrantAsync,
                () => _host.WithAsync<ApiClientService>(s => s.GrantAsync(staff, registered.Id, SoftwareId, FakeIssuingCa.ClientProfileId))),
            (HttpStatusCode.Forbidden, "client-not-approved",
                () => _host.WithAsync<ApiClientService>(s => s.SuspendAsync(staff, registered.Id)),
                () => _host.WithAsync<ApiClientService>(s => s.ApproveAsync(staff, registered.Id))),
        ];
        foreach (var (status, code, breakAsync, mendAsync) in links)
        {
            await breakAsync();
            (await client.OrderAsync(Order())).ShouldBeProblem(status, code);
            await mendAsync();
            var mended = await client.OrderAsync(Order());
            mended.Status.ShouldBe(HttpStatusCode.Created, $"after {code} is put right: {mended.Body}");
        }

        // The organization itself cannot be taken off the app, so that link is missing only in an app registered without one.
        var without = await RegisterAsync("Acts for none", null);
        await ApproveAndGrantAsync(without);
        (await (await _host.TokenAsync(without, email, key)).OrderAsync(Order())).ShouldBeProblem(HttpStatusCode.Forbidden, "organization-required");
        links.Select(l => l.Code).Append("organization-required").ShouldBeUnique();

        Task AuthorizePurposeAsync() => _host.WithAsync<ExchangePurposeService>(s => s.AuthorizeAsync(staff, clinic.Id, Purpose));
        async Task RemoveGrantAsync()
        {
            var grant = await _host.WithAsync<PortalDbContext, int>(db => db.ApiClientGrants.Where(g => g.ApiClientId == registered.Id).Select(g => g.Id).SingleAsync());
            await _host.WithAsync<ApiClientService>(s => s.RemoveGrantAsync(staff, registered.Id, grant));
        }
    }
}
