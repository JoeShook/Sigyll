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
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.Staff;
using Xunit;
using CertificateRequest = Sigyll.Portal.Data.Entities.CertificateRequest;

namespace Sigyll.Signing.Tests;

public class ExchangePurposeServiceTests
{
    private readonly DbContextOptions<PortalDbContext> _options = new DbContextOptionsBuilder<PortalDbContext>()
        .UseInMemoryDatabase(Guid.NewGuid().ToString())
        .Options;

    private readonly StubCaHandler _ca = new();

    private (ExchangePurposeService Service, PortalDbContext Db) Create()
    {
        var db = new PortalDbContext(_options);
        var client = new CaApiClient(new HttpClient(_ca) { BaseAddress = new Uri("https://ca.test") },
            Options.Create(new PortalOptions()));
        var catalog = new CatalogService(client, new Microsoft.Extensions.Caching.Memory.MemoryCache(
            new Microsoft.Extensions.Caching.Memory.MemoryCacheOptions()), NullLogger<CatalogService>.Instance);
        return (new ExchangePurposeService(db, client, new PortalAuditTrail(_options),
            catalog, new StaffAuthority(_options), NullLogger<ExchangePurposeService>.Instance), db);
    }

    /// <summary>Someone called <paramref name="name"/> with the RA role, in the session and in the database.</summary>
    private ClaimsPrincipal Staff(string name)
    {
        using var db = new PortalDbContext(_options);
        if (!db.Roles.Any())
            db.Roles.Add(new IdentityRole("RA") { Id = "ra-role" });
        if (!db.Users.Any(u => u.Id == name))
        {
            db.Users.Add(new PortalUser { Id = name, UserName = name });
            db.UserRoles.Add(new IdentityUserRole<string> { UserId = name, RoleId = "ra-role" });
        }
        db.SaveChanges();
        return new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, name), new Claim(ClaimTypes.Name, name), new Claim(ClaimTypes.Role, "RA")], "test"));
    }

    /// <summary>A trust domain that adopted TEFCA, and one that adopted nothing.</summary>
    private const string TefcaDomain = "td_tefca";
    private const string PlainDomain = "td_plain";
    private static readonly TefcaFrameworkSettings Tefca = new();

    private static CatalogFramework TefcaWith(string? queryParameter) => new()
    {
        Id = TefcaFrameworkSettings.FrameworkId,
        Settings = JsonSerializer.SerializeToElement(
            new TefcaFrameworkSettings { ExchangePurposeQueryParameter = queryParameter }, TefcaFrameworkSettings.Json),
    };

    private async Task<int> SeedOrgAsync(string name = "Example Clinic")
    {
        await using var db = new PortalDbContext(_options);
        var org = new Organization { Name = name };
        db.Organizations.Add(org);
        await db.SaveChangesAsync();
        return org.Id;
    }

    [Fact]
    public async Task Authorize_RecordsWhoAndWhen_AndIsAudited()
    {
        var orgId = await SeedOrgAsync();
        var (service, db) = Create();

        var row = await service.AuthorizeAsync(Staff("ra@example.test"), orgId, " T-TRTMNT ");
        await service.AuthorizeAsync(Staff("someone-else@example.test"), orgId, "T-TRTMNT");

        row.Code.ShouldBe("T-TRTMNT");
        row.ApprovedBy.ShouldBe("ra@example.test");
        (await db.OrganizationExchangePurposes.CountAsync()).ShouldBe(1);
        (await service.AuthorizedCodesAsync(orgId)).ShouldBe(["T-TRTMNT"]);
        (await db.AuditEvents.SingleAsync()).Action.ShouldBe(PortalAuditActions.ExchangePurposeAuthorized);
    }

    [Fact]
    public async Task Authorize_RefusesSomethingThatIsNotACode()
    {
        var orgId = await SeedOrgAsync();
        var (service, _) = Create();

        await Should.ThrowAsync<ArgumentException>(() => service.AuthorizeAsync(Staff("ra"), orgId, "treatment"));
        await Should.ThrowAsync<ArgumentException>(() => service.AuthorizeAsync(Staff("ra"), orgId, "t-trtmnt"));
        // Shaped like a code, and not one TEFCA lists: the CA would never issue for it.
        (await Should.ThrowAsync<ArgumentException>(() => service.AuthorizeAsync(Staff("ra"), orgId, "T-NOTONE"))).Message.ShouldStartWith("'T-NOTONE' is not one of TEFCA's exchange purposes.");
    }

    [Fact]
    public async Task Withdraw_RemovesTheAuthorization_AndIsAudited()
    {
        var orgId = await SeedOrgAsync();
        var (service, db) = Create();
        await service.AuthorizeAsync(Staff("ra"), orgId, "T-TRTMNT");

        (await service.WithdrawAsync(Staff("ra2"), orgId, "T-TRTMNT")).ShouldBeTrue();
        (await service.WithdrawAsync(Staff("ra2"), orgId, "T-TRTMNT")).ShouldBeFalse();

        (await service.AuthorizedCodesAsync(orgId)).ShouldBeEmpty();
        (await db.AuditEvents.CountAsync(e => e.Action == PortalAuditActions.ExchangePurposeWithdrawn)).ShouldBe(1);
    }

    [Fact]
    public void Check_ListsUnauthorizedExchangePurposes_AndFlagsAmbiguousSans()
    {
        var sans = new List<ApiSanEntry>
        {
            new() { Type = "Uri", Value = "urn:oid:1.2.3#T-TRTMNT" },
            new() { Type = "Uri", Value = "urn:oid:1.2.3#T-PYMNT" },
            new() { Type = "Uri", Value = "https://fhir.example.org/r4" },
        };
        var check = ExchangePurposeService.Check(sans, new HashSet<string> { "T-TRTMNT" }, Tefca);
        check.Unauthorized.ShouldBe(["T-PYMNT"]);
        check.Passes.ShouldBeFalse();

        var ambiguous = ExchangePurposeService.Check(
            [new ApiSanEntry { Type = "Uri", Value = "https://fhir.example.org/T-PYMNT#T-TRTMNT" }],
            new HashSet<string> { "T-TRTMNT", "T-PYMNT" }, Tefca);
        ambiguous.Unauthorized.ShouldBeEmpty();
        ambiguous.AmbiguousSans.ShouldBe(["https://fhir.example.org/T-PYMNT#T-TRTMNT"]);
        ambiguous.Passes.ShouldBeFalse();
        ambiguous.Describe().ShouldContain("conflicting");
    }

    [Fact]
    public void Check_ReadsASanAsTheCertificateWillCarryIt()
    {
        var check = ExchangePurposeService.Check(
            [new ApiSanEntry { Type = "Uri", Value = "https://fhir.example.org/r4/T-PYMNT " }],
            new HashSet<string> { "T-TRTMNT" }, Tefca);

        check.Passes.ShouldBeFalse();
        check.Unauthorized.ShouldBe(["T-PYMNT"]);
    }

    [Fact]
    public void Check_ChecksNothing_WhereTheTrustDomainHasNotAdoptedTefca()
    {
        var check = ExchangePurposeService.Check(
            [
                new ApiSanEntry { Type = "Uri", Value = "urn:oid:1.2.3#T-PYMNT" },
                new ApiSanEntry { Type = "Uri", Value = "https://fhir.example.org/T-PYMNT#T-TRTMNT" },
            ],
            new HashSet<string>(), tefca: null);

        check.Passes.ShouldBeTrue();
        check.Describe().ShouldBeEmpty();
    }

    [Fact]
    public async Task CheckAsync_ReadsTheQueryParameter_OnlyWhereTheTrustDomainsSettingsNameIt()
    {
        var orgId = await SeedOrgAsync();
        _ca.Catalog.TrustDomains.Add(new CatalogTrustDomain { Id = "td_query", Name = "Query", Enabled = true, Frameworks = [TefcaWith("purpose")] });
        var (service, _) = Create();
        List<ApiSanEntry> sans = [new() { Type = "Uri", Value = "https://fhir.example.org/r4?purpose=T-PYMNT" }];

        (await service.CheckAsync(sans, orgId, "td_query")).Unauthorized.ShouldBe(["T-PYMNT"]);
        (await service.CheckAsync(sans, orgId, TefcaDomain)).Passes.ShouldBeTrue();
        (await service.CheckAsync(sans, orgId, PlainDomain)).Passes.ShouldBeTrue();
    }

    [Fact]
    public async Task CheckAsync_ChecksNothing_InATrustDomainThatHasNotAdoptedTefca()
    {
        var orgId = await SeedOrgAsync();
        var (service, _) = Create();
        List<ApiSanEntry> sans = [new() { Type = "Uri", Value = "urn:oid:1.2.3#T-PYMNT" }];

        (await service.CheckAsync(sans, orgId, TefcaDomain)).Unauthorized.ShouldBe(["T-PYMNT"]);
        (await service.CheckAsync(sans, orgId, PlainDomain)).Passes.ShouldBeTrue();
    }

    [Fact]
    public async Task FindIssuedCarrying_LeavesOutACertificateFromATrustDomainThatHasNotAdoptedTefca()
    {
        var orgId = await SeedOrgAsync();
        var inTefca = await SeedIssuedAsync(orgId, "urn:oid:1.2.3#T-TRTMNT");
        await SeedIssuedAsync(orgId, "urn:oid:1.2.3#T-TRTMNT", PlainDomain);
        // One whose trust domain the catalogue no longer lists is still found; the CA has the last word on it.
        var unlisted = await SeedIssuedAsync(orgId, "urn:oid:1.2.3#T-TRTMNT", "td_gone");

        var (service, _) = Create();
        var found = await service.FindIssuedCarryingAsync(orgId, "T-TRTMNT");

        found.Select(c => c.Request!.Id).ShouldBe([inTefca.Id, unlisted.Id]);
    }

    [Fact]
    public async Task RevokeByExchangePurpose_SendsMatchingSerials_MarksRequestsRevoked_AndAudits()
    {
        var orgId = await SeedOrgAsync();
        var otherOrgId = await SeedOrgAsync("Other");
        var treatment = await SeedIssuedAsync(orgId, "urn:oid:1.2.3#T-TRTMNT");
        var payment = await SeedIssuedAsync(orgId, "urn:oid:1.2.3#T-PYMNT");
        var otherOrg = await SeedIssuedAsync(otherOrgId, "urn:oid:1.2.3#T-TRTMNT");
        _ca.Respond = req => new RevocationApiResult { Success = true, Revoked = [.. req.SerialNumbers] };

        var (service, db) = Create();
        var outcome = await service.RevokeByExchangePurposeAsync(Staff("ra@example.test"), orgId, "T-TRTMNT");

        outcome.Success.ShouldBeTrue();
        _ca.Received!.SerialNumbers.ShouldBe([treatment.Serial]);
        _ca.Received.ExchangePurpose.ShouldBe("T-TRTMNT");
        await using (var stored = new PortalDbContext(_options))
            _ca.Received.OrganizationId.ShouldBe((await stored.Organizations.SingleAsync(o => o.Id == orgId)).PublicId);
        _ca.Received.RequestedBy.ShouldBe("ra@example.test");
        _ca.Received.SubscriberRef.ShouldContain("Example Clinic");

        await using var check = new PortalDbContext(_options);
        (await check.CertificateRequests.FindAsync(treatment.Id))!.Status.ShouldBe(RequestStatus.Revoked);
        (await check.CertificateRequests.FindAsync(payment.Id))!.Status.ShouldBe(RequestStatus.Issued);
        (await check.CertificateRequests.FindAsync(otherOrg.Id))!.Status.ShouldBe(RequestStatus.Issued);
        (await check.RequestEvents.SingleAsync(e => e.RequestId == treatment.Id && e.EventType == "Revoked"))
            .Detail!.ShouldContain("privilegeWithdrawn");
        var audit = await check.AuditEvents.SingleAsync(e => e.Action == PortalAuditActions.CertificatesRevokedByExchangePurpose);
        audit.Succeeded.ShouldBeTrue();
        audit.Detail!.ShouldContain(treatment.Serial);
    }

    [Fact]
    public async Task RevokeByExchangePurpose_RecordsAFailedCaCall()
    {
        var orgId = await SeedOrgAsync();
        var issued = await SeedIssuedAsync(orgId, "urn:oid:1.2.3#T-TRTMNT");
        _ca.Respond = _ => RevocationApiResult.Failure("boom");

        var (service, _) = Create();
        var outcome = await service.RevokeByExchangePurposeAsync(Staff("ra"), orgId, "T-TRTMNT");

        outcome.Success.ShouldBeFalse();
        await using var check = new PortalDbContext(_options);
        (await check.CertificateRequests.FindAsync(issued.Id))!.Status.ShouldBe(RequestStatus.Issued);
        (await check.AuditEvents.SingleAsync()).Succeeded.ShouldBeFalse();
    }

    private async Task<(int Id, string Serial)> SeedIssuedAsync(int orgId, string sanUri, string trustDomainId = TefcaDomain)
    {
        using var rsa = RSA.Create(2048);
        var req = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=client", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri(sanUri));
        req.CertificateExtensions.Add(san.Build());
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(1));

        await using var db = new PortalDbContext(_options);
        var request = new CertificateRequest
        {
            RequesterId = "user",
            OrganizationId = orgId,
            TrustDomainId = trustDomainId,
            TrustDomainName = "TEFCA",
            ProfileName = "Client",
            SubjectDn = "CN=client",
            RequestedSansJson = JsonSerializer.Serialize(new[] { new ApiSanEntry { Type = "Uri", Value = sanUri } }),
            Status = RequestStatus.Issued,
            SerialNumber = cert.SerialNumber,
            CertificatePem = cert.ExportCertificatePem(),
        };
        db.CertificateRequests.Add(request);
        await db.SaveChangesAsync();
        return (request.Id, cert.SerialNumber);
    }

    private sealed class StubCaHandler : HttpMessageHandler
    {
        public Func<RevocationApiRequest, RevocationApiResult> Respond { get; set; } =
            _ => new RevocationApiResult { Success = true };

        public RevocationApiRequest? Received { get; private set; }

        /// <summary>What the CA's catalogue says: one trust domain that adopted TEFCA with no settings, and one that adopted nothing.</summary>
        public CatalogResponse Catalog { get; } = new()
        {
            TrustDomains =
            [
                new CatalogTrustDomain { Id = TefcaDomain, Name = "TEFCA", Enabled = true, Frameworks = [TefcaWith(null)] },
                new CatalogTrustDomain { Id = PlainDomain, Name = "Plain", Enabled = true },
            ],
        };

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Method == HttpMethod.Get)
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(Catalog) };
            Received = await request.Content!.ReadFromJsonAsync<RevocationApiRequest>(ct);
            var result = Respond(Received!);
            return new HttpResponseMessage(result.Success ? HttpStatusCode.OK : HttpStatusCode.BadRequest)
            {
                Content = JsonContent.Create(result),
            };
        }
    }
}
