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
using CertificateRequest = Sigyll.Portal.Data.Entities.CertificateRequest;

namespace Sigyll.Portal.Integration.Tests.ApiAccess;

/// <summary>
/// An exchange purpose withdrawn from an organization takes with it every certificate issued for that organization
/// that carries it: the ones people asked for, and the ones its apps were given by order, renewal and recipe.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class WithdrawnExchangePurposeTests(PortalApp app) : IAsyncLifetime
{
    private const string Password = "a-password-the-app-chose";
    private const string SoftwareId = FakeIssuingCa.SoftwareTrustId;
    private const string Purpose = "T-TRTMNT";
    private const string Name = "https://fhir.example.test/client/T-TRTMNT";
    private const string Actor = "ra@example.test";

    private readonly List<int> _organizations = [];
    private ApiIssuanceHost _host = null!;
    private Organization _clinic = null!;
    private TestApiClient _client = null!;

    public async Task InitializeAsync()
    {
        _host = new ApiIssuanceHost(app);
        _host.Ca.Recipes.Add(FakeIssuingCa.UntrustedRecipe());
        _host.Ca.TrustDomains.Single(t => t.Id == SoftwareId).AdoptTefca();
        await _host.CaOffersRecipesAsync(SoftwareId, FakeIssuingCa.TestSetId, FakeIssuingCa.UntrustedSetId);
        _clinic = await OrganizationAsync();
        _client = await AppOfAsync(_clinic);
    }

    public async Task DisposeAsync()
    {
        await _host.WithAsync<PortalDbContext>(db => db.CertificateRequests.Where(r => _organizations.Contains(r.OrganizationId!.Value)).ExecuteDeleteAsync());
        await _host.WithAsync<PortalDbContext>(db => db.Organizations.Where(o => _organizations.Contains(o.Id)).ExecuteDeleteAsync());
        await _host.DisposeAsync();
    }

    private async Task<Organization> OrganizationAsync()
    {
        var organization = await _host.WithAsync<OrganizationService, Organization>(s => s.CreateAsync(ApiIssuanceHost.Staff, $"Clinic {Guid.NewGuid():N}"));
        _organizations.Add(organization.Id);
        await _host.WithAsync<ExchangePurposeService>(s => s.AuthorizeAsync(ApiIssuanceHost.Staff, organization.Id, Purpose));
        await _host.WithAsync<ExchangePurposeService>(s => s.AuthorizeAsync(ApiIssuanceHost.Staff, organization.Id, "T-PYMNT"));
        return organization;
    }

    private async Task<TestApiClient> AppOfAsync(Organization organization)
    {
        var client = await _host.ClientAsync((SoftwareId, FakeIssuingCa.ClientProfileId));
        foreach (var recipe in new[] { FakeIssuingCa.TestSetId, FakeIssuingCa.UntrustedSetId })
            await _host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, recipe));
        await ActForAsync(client, organization);
        return client;
    }

    private Task ActForAsync(TestApiClient client, Organization organization) =>
        _host.WithAsync<ApiClientService>(s => s.SetOrganizationAsync(ApiIssuanceHost.Staff, client.Client.Id, organization.Id));

    private static async Task<string> OrderAsync(TestApiClient client, string name = Name)
    {
        var reply = await client.OrderAsync(new
        {
            trustDomainId = SoftwareId, profileId = FakeIssuingCa.ClientProfileId, keyAlgorithm = "ECDSA-P256", p12Password = Password,
            subjectAltNames = new[] { new { type = "uri", value = name } },
        });
        reply.Status.ShouldBe(HttpStatusCode.Created, reply.Body);
        return reply.Text("serialNumber")!;
    }

    private static async Task<string> RenewAsync(TestApiClient client, string serial)
    {
        var reply = await client.PostAsync($"/api/v1/certificates/{serial}/renew", new { p12Password = Password });
        reply.Status.ShouldBe(HttpStatusCode.Created, reply.Body);
        return reply.Text("serialNumber")!;
    }

    /// <summary>Runs the recipe and answers with the serial number each entry got, by its label.</summary>
    private async Task<Dictionary<string, string>> RunAsync(TestApiClient client, string recipeId)
    {
        var before = await _host.WithAsync<PortalDbContext, long>(async db => await db.ApiRecipeRuns.MaxAsync(r => (long?)r.Id) ?? 0);
        var reply = await client.PostAsync("/api/v1/recipes/run", new
        {
            trustDomainId = SoftwareId, recipeId, p12Password = Password, subjectAltNames = new[] { new { type = "uri", value = Name } },
        });
        reply.Status.ShouldBe(HttpStatusCode.OK, reply.Body);
        return await _host.WithAsync<PortalDbContext, Dictionary<string, string>>(db => db.ApiCertificates
            .Where(c => c.ApiClientId == client.Client.Id && c.RecipeRunId > before).ToDictionaryAsync(c => c.RecipeLabel!, c => c.SerialNumber!));
    }

    /// <summary>What a person asked for on the web pages and was issued for the organization.</summary>
    private async Task<string> RequestedAsync(Organization organization, string name = Name)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=by a person", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri(name));
        csr.CertificateExtensions.Add(san.Build());
        using var certificate = csr.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
        await _host.WithAsync<PortalDbContext>(db =>
        {
            db.CertificateRequests.Add(new CertificateRequest
            {
                RequesterId = "someone", OrganizationId = organization.Id, TrustDomainId = SoftwareId, TrustDomainName = FakeIssuingCa.SoftwareTrust,
                ProfileName = FakeIssuingCa.ClientProfile, SubjectDn = certificate.Subject, Status = RequestStatus.Issued,
                SerialNumber = certificate.SerialNumber, CertificatePem = certificate.ExportCertificatePem(),
            });
            return db.SaveChangesAsync();
        });
        return certificate.SerialNumber;
    }

    private Task<BulkRevocationOutcome> RevokeAsync(Organization organization, string code = Purpose) =>
        _host.WithAsync<ExchangePurposeService, BulkRevocationOutcome>(s => s.RevokeByExchangePurposeAsync(ApiIssuanceHost.Staff, organization.Id, code));

    // ---- each route ----

    public enum Way { WebRequest, ApiOrder, ApiRenewal, Recipe, RecipeRenewal }

    [Theory]
    [InlineData(Way.WebRequest, "1 by web request")]
    [InlineData(Way.ApiOrder, "1 by API app")]
    [InlineData(Way.ApiRenewal, "2 by API app")]
    [InlineData(Way.Recipe, "3 by recipe")]
    [InlineData(Way.RecipeRenewal, "4 by recipe")]
    public async Task ACertificate_IsRevoked_WhicheverWayItWasAskedFor(Way way, string byRoute)
    {
        // The recipe's fourth certificate comes back revoked; it is not there to revoke again.
        async Task<List<string>> RunSetAsync() => [.. (await RunAsync(_client, FakeIssuingCa.TestSetId)).Where(c => c.Key != "revoked").Select(c => c.Value)];
        List<string> serials = [];
        switch (way)
        {
            case Way.WebRequest: serials = [await RequestedAsync(_clinic)]; break;
            case Way.ApiOrder: serials = [await OrderAsync(_client)]; break;
            case Way.ApiRenewal:
                serials = [await OrderAsync(_client)];
                serials.Add(await RenewAsync(_client, serials[0]));
                break;
            case Way.Recipe: serials = await RunSetAsync(); break;
            case Way.RecipeRenewal:
                serials = await RunSetAsync();
                serials.Add(await RenewAsync(_client, serials[0]));
                break;
        }

        var found = await _host.WithAsync<ExchangePurposeService, List<OrganizationCertificate>>(s => s.FindIssuedCarryingAsync(_clinic.Id, Purpose));
        found.Select(c => c.SerialNumber).ShouldBe(serials, ignoreOrder: true);
        var outcome = await RevokeAsync(_clinic);

        outcome.Success.ShouldBeTrue(outcome.Error);
        outcome.Revoked.ShouldBe(serials, ignoreOrder: true);
        outcome.ByRoute.ShouldBe(byRoute);
        var asked = _host.Ca.Withdrawals.ShouldHaveSingleItem();
        (asked.OrganizationId, asked.ExchangePurpose, asked.RequestedBy).ShouldBe((_clinic.PublicId, Purpose, Actor));
        // Once revoked it is not found again.
        (await RevokeAsync(_clinic)).Revoked.ShouldBeEmpty();
        _host.Ca.Withdrawals.Count.ShouldBe(1);
    }

    [Fact]
    public async Task EveryRouteTogether_IsCounted_Recorded_AndTheAppIsToldItsCertificateIsRevoked()
    {
        var requested = await RequestedAsync(_clinic);
        var ordered = await OrderAsync(_client);
        var made = await RunAsync(_client, FakeIssuingCa.TestSetId);
        var otherPurpose = await OrderAsync(_client, "https://fhir.example.test/client/T-PYMNT");

        var outcome = await RevokeAsync(_clinic);

        (outcome.Revoked.Count, outcome.ByRoute).ShouldBe((5, "1 by web request, 1 by API app, 3 by recipe"));
        outcome.Revoked.ShouldNotContain(otherPurpose);
        var stored = await _host.WithAsync<PortalDbContext, ApiCertificate>(db => db.ApiCertificates.AsNoTracking().SingleAsync(c => c.SerialNumber == ordered));
        (stored.Status, stored.RevokedBy, stored.RevocationReason).ShouldBe((ApiCertificateStatus.Revoked, Actor, 9));
        stored.RevokedAt.ShouldNotBeNull();
        var told = (await _client.GetAsync($"/api/v1/certificates/{ordered}")).Json;
        (told.GetProperty("status").GetString(), told.GetProperty("revokedAt").ValueKind).ShouldBe(("revoked", System.Text.Json.JsonValueKind.String));
        (await _client.GetAsync($"/api/v1/certificates/{otherPurpose}")).Text("status").ShouldBe("issued");

        var audited = await _host.WithAsync<PortalDbContext, List<AuditEvent>>(db => db.AuditEvents.AsNoTracking()
            .Where(e => e.Detail!.Contains(ordered) || e.Detail.Contains(requested)).ToListAsync());
        audited.Single(e => e.Action == PortalAuditActions.CertificatesRevokedByExchangePurpose).Detail!
            .ShouldContain("(1 by web request, 1 by API app, 3 by recipe)");
        // And with the app's other history, under its owner.
        var own = audited.Single(e => e.Action == PortalAuditActions.ApiCertificateRevoked);
        (own.Actor, own.Account).ShouldBe((Actor, _client.OwnerEmail));
        own.Detail!.ShouldContain($"exchange purpose {Purpose} withdrawn");
        made.Count.ShouldBe(4);
    }

    // ---- whose they are ----

    [Fact]
    public async Task ACertificate_IsOfTheOrganizationTheAppActedForWhenItAsked_NotTheOneItActsForNow()
    {
        var other = await OrganizationAsync();
        var forClinic = await OrderAsync(_client);
        await ActForAsync(_client, other);
        var forOther = await OrderAsync(_client);
        var ofOthersApp = await OrderAsync(await AppOfAsync(other));

        (await RevokeAsync(_clinic)).Revoked.ShouldBe([forClinic]);
        (await RevokeAsync(other)).Revoked.ShouldBe([forOther, ofOthersApp], ignoreOrder: true);
    }

    [Fact]
    public async Task ACertificateFromBeforeTheOrganizationWasKept_IsOfTheOneItsAppActsFor()
    {
        var older = await OrderAsync(_client);
        await _host.WithAsync<PortalDbContext>(db => db.ApiCertificates.Where(c => c.SerialNumber == older)
            .ExecuteUpdateAsync(set => set.SetProperty(c => c.OrganizationId, (int?)null)));

        (await RevokeAsync(await OrganizationAsync())).Revoked.ShouldBeEmpty();
        (await RevokeAsync(_clinic)).Revoked.ShouldBe([older]);
    }

    [Fact]
    public async Task ATestCertificateNoCaCanRevoke_IsLeftOut()
    {
        var made = await RunAsync(_client, FakeIssuingCa.UntrustedSetId);

        (await RevokeAsync(_clinic)).Revoked.ShouldBe([made["good"]]);
        _host.Ca.Withdrawals.Single().SerialNumbers.ShouldNotContain(made["untrusted"]);
    }
}
