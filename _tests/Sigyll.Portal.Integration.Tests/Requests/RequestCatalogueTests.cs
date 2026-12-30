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
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Integration.Tests.Acme;
using Sigyll.Portal.Services;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests.Requests;

/// <summary>A CA that answers the catalog and nothing else: what a portal's request pages have to choose from.</summary>
public sealed class CatalogueCa(CatalogResponse? catalog = null) : HttpMessageHandler
{
    public const string Partner = "Partner Trust";
    public const string Retired = "Retired Trust";

    public const string TrustDomain = "Test Trust";
    public const string Server = "TLS Server";
    public const string ReviewedServer = "Internal Server";
    public const string UdapClient = "UDAP Client";
    public const string MtlsClient = "mTLS Client";

    public const string TrustDomainId = "td_test-trust";
    public const string PartnerId = "td_partner-trust";
    public const string RetiredId = "td_retired-trust";
    public const string ServerId = "prof_tls-server";
    public const string ReviewedServerId = "prof_internal-server";
    public const string UdapClientId = "prof_udap-client";
    public const string MtlsClientId = "prof_mtls-client";

    public static CatalogResponse Catalog => new()
    {
        TrustDomains =
        [
            new CatalogTrustDomain
            {
                Id = TrustDomainId, Name = TrustDomain, Enabled = true, ProfileIds = [UdapClientId, ServerId, ReviewedServerId, MtlsClientId],
            },
        ],
        Profiles =
        [
            new CatalogProfile
            {
                Id = UdapClientId, Name = UdapClient, Description = "For an app that registers with a FHIR server through UDAP.",
                CertificateType = "EndEntityClient", AllowedSanTypes = "URI", RequiresRaApproval = true, ValidityDays = 365,
            },
            new CatalogProfile
            {
                Id = ServerId, Name = Server, Description = "A server certificate for HTTPS.",
                CertificateType = "EndEntityServer", AllowedSanTypes = "DNS", AllowAutoIssue = true, ValidityDays = 90,
            },
            new CatalogProfile
            {
                Id = ReviewedServerId, Name = ReviewedServer, CertificateType = "EndEntityServer", AllowedSanTypes = "DNS;IPAddress",
                AllowAutoIssue = true, RequiresRaApproval = true, ValidityDays = 730,
            },
            new CatalogProfile { Id = MtlsClientId, Name = MtlsClient, CertificateType = "EndEntityClient", AllowedSanTypes = "DNS;URI" },
        ],
    };

    /// <summary>
    /// The same profiles, in trust domains with lists of their own: <see cref="TrustDomain"/> offers the two
    /// reviewed kinds, <see cref="Partner"/> the plain server kind too, and "mTLS Client" is left only to a
    /// trust domain that is switched off. In <see cref="Catalog"/> the one trust domain offers all four.
    /// </summary>
    public static CatalogResponse CatalogWithLists
    {
        get
        {
            var catalog = Catalog;
            catalog.TrustDomains =
            [
                new CatalogTrustDomain
                {
                    Id = TrustDomainId, Name = TrustDomain, Enabled = true,
                    ProfileIds = [UdapClientId, ReviewedServerId],
                },
                new CatalogTrustDomain
                {
                    Id = PartnerId, Name = Partner, Enabled = true,
                    ProfileIds = [ServerId, ReviewedServerId],
                },
                new CatalogTrustDomain
                {
                    Id = RetiredId, Name = Retired, Enabled = false,
                    ProfileIds = [MtlsClientId, ServerId],
                },
            ];
            return catalog;
        }
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
        Task.FromResult(request.RequestUri!.AbsolutePath == "/api/ra/catalog"
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(catalog ?? Catalog) }
            : new HttpResponseMessage(HttpStatusCode.NotFound));

    /// <summary>The portal, with this CA behind it.</summary>
    public static void Use(IServiceCollection services) => Using(null)(services);

    /// <summary>The portal, with a CA behind it that answers <paramref name="catalog"/>.</summary>
    public static Action<IServiceCollection> Using(CatalogResponse? catalog) => services =>
        services.AddHttpClient<CaApiClient>(client => client.BaseAddress = new Uri("https://ca.example.test"))
            .ConfigurePrimaryHttpMessageHandler(() => new CatalogueCa(catalog));
}

/// <summary>
/// Asking for a certificate starts from what the portal offers: each kind with how it is issued, then the request
/// for the one chosen.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class RequestCatalogueTests(PortalApp app)
{
    [Fact]
    public async Task ThePage_ListsEveryKindOnOffer_ByWhoItIsFor_WithHowEachIsIssued()
    {
        await using var portal = Portal();
        using var browser = await SignedInAsync(portal);

        var page = await Browser.GetAsync(browser, "/requests/new");

        page.Status.ShouldBe(HttpStatusCode.OK);
        var groups = page.Html.Split("data-testid=\"catalogue-group\"");
        groups.Length.ShouldBe(3);
        groups[1].ShouldContain("For a server");
        groups[1].ShouldContain(CatalogueCa.Server);
        groups[1].ShouldContain("A server certificate for HTTPS.");
        groups[1].ShouldContain($"requests/new?profile={CatalogueCa.ServerId}\"");
        groups[1].ShouldContain("Issued on domain proof");
        groups[1].ShouldContain("Valid 90 days. Names: DNS.");
        groups[1].ShouldContain(CatalogueCa.ReviewedServer);
        groups[1].ShouldContain("Valid 2 years");
        groups[1].ShouldNotContain(CatalogueCa.UdapClient);
        groups[2].ShouldContain("For a client or an app");
        groups[2].ShouldContain(CatalogueCa.UdapClient);
        groups[2].ShouldContain("A reviewer approves");
        groups[2].ShouldNotContain("Issued on domain proof");

        // Nothing to fill in until a kind is chosen.
        page.Html.ShouldNotContain("BEGIN CERTIFICATE REQUEST");
        page.Html.ShouldNotContain("data-testid=\"request-chosen\"");
    }

    [Fact]
    public async Task AChosenKind_OpensItsRequest_SayingWhatWasChosen_AndTheWayBack()
    {
        await using var portal = Portal();
        using var browser = await SignedInAsync(portal);

        var page = await Browser.GetAsync(browser, "/requests/new?profile=" + CatalogueCa.UdapClientId);

        page.Status.ShouldBe(HttpStatusCode.OK);
        var start = page.Html.IndexOf("data-testid=\"request-chosen\"", StringComparison.Ordinal);
        start.ShouldBeGreaterThan(0);
        var chosen = page.Html[start..page.Html.IndexOf("</section>", start, StringComparison.Ordinal)];
        chosen.ShouldContain(CatalogueCa.UdapClient);
        chosen.ShouldContain("A reviewer looks at each request");
        chosen.ShouldContain("Valid 1 year. Names: URI.");
        page.Html.ShouldContain("BEGIN CERTIFICATE REQUEST");
        page.Html.ShouldContain("href=\"requests/new\"");
        // One trust domain: it is stated, not asked for.
        page.Html.ShouldContain(CatalogueCa.TrustDomain);
        page.Html.ShouldNotContain("data-testid=\"catalogue-group\"");
    }

    [Fact]
    public async Task AChosenKind_NamesItsCertificatePolicies_AndSaysNothingWhenItHasNone()
    {
        var catalog = CatalogueCa.Catalog;
        catalog.Profiles.Single(p => p.Id == CatalogueCa.UdapClientId).PolicyOids = ["2.16.840.1.113883.3.7204.1.5.1", "1.3.6.1.4.1.41179.0.2"];
        catalog.Profiles.Single(p => p.Id == CatalogueCa.ServerId).PolicyOids = ["1.3.6.1.4.1.41179.0.1"];
        // Sent as null, which reads as none.
        catalog.Profiles.Single(p => p.Id == CatalogueCa.MtlsClientId).PolicyOids = null!;
        await using var portal = Portal(catalog);
        using var browser = await SignedInAsync(portal);

        // The line as a reader sees it: a space between the OIDs, so that they do not run together.
        async Task<string?> PoliciesAsync(string profileId)
        {
            var page = await Browser.GetAsync(browser, "/requests/new?profile=" + profileId);
            page.Status.ShouldBe(HttpStatusCode.OK);
            page.Html.ShouldContain("data-testid=\"request-chosen\"");
            var line = Regex.Match(page.Html, "<p[^>]*data-testid=\"request-policies\"[^>]*>(.*?)</p>", RegexOptions.Singleline);
            return line.Success ? Regex.Replace(line.Groups[1].Value, @"\s+", " ").Trim() : null;
        }

        (await PoliciesAsync(CatalogueCa.UdapClientId)).ShouldBe(
            "Certificate policies: <code>2.16.840.1.113883.3.7204.1.5.1</code> <code>1.3.6.1.4.1.41179.0.2</code>");
        (await PoliciesAsync(CatalogueCa.ServerId)).ShouldBe("Certificate policy: <code>1.3.6.1.4.1.41179.0.1</code>");
        (await PoliciesAsync(CatalogueCa.ReviewedServerId)).ShouldBeNull();
        (await PoliciesAsync(CatalogueCa.MtlsClientId)).ShouldBeNull();
    }

    [Theory]
    [InlineData("")]
    [InlineData(""","policyOids":null""")]
    [InlineData(""","policyOids":[]""")]
    public void ACatalogWithoutPolicies_ReadsAsNone(string policies)
    {
        // The first is as a CA from before the list sends it.
        var catalog = System.Text.Json.JsonSerializer.Deserialize<CatalogResponse>(
            $$"""
            {"trustDomains":[{"id":"td_a","name":"A","enabled":true,"profileIds":["prof_a"]}],
             "profiles":[{"id":"prof_a","name":"TLS Server","certificateType":"EndEntityServer"{{policies}}}]}
            """, System.Text.Json.JsonSerializerOptions.Web)!;

        Offering.From(catalog).ShouldHaveSingleItem().PolicyOids.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("prof_no-such-profile")]
    // The name of a kind that is on offer: the address goes by the id, so a name finds nothing.
    [InlineData(CatalogueCa.UdapClient)]
    public async Task AKindThePortalDoesNotOffer_GetsTheListAgain_AndIsToldSo(string profile)
    {
        await using var portal = Portal();
        using var browser = await SignedInAsync(portal);

        var page = await Browser.GetAsync(browser, "/requests/new?profile=" + Uri.EscapeDataString(profile));

        page.Html.ShouldContain("data-testid=\"catalogue-unknown\"");
        page.Html.ShouldContain("This portal does not offer that kind of certificate.");
        page.Html.ShouldNotContain("data-testid=\"request-chosen\"");
        page.Html.ShouldContain("data-testid=\"catalogue-group\"");
        page.Html.ShouldNotContain("BEGIN CERTIFICATE REQUEST");
    }

    [Fact]
    public async Task ThePage_ListsOnlyWhatSomeTrustDomainOffers_AndAChosenKind_OnlyItsTrustDomains()
    {
        await using var portal = Portal(CatalogueCa.CatalogWithLists);
        using var browser = await SignedInAsync(portal);

        var list = await Browser.GetAsync(browser, "/requests/new");

        list.Html.Split("data-testid=\"catalogue-offering\"").Length.ShouldBe(4);
        list.Html.ShouldContain(CatalogueCa.UdapClient);
        list.Html.ShouldContain(CatalogueCa.ReviewedServer);
        list.Html.ShouldContain($"requests/new?profile={CatalogueCa.ServerId}\"");
        // Only a trust domain that is switched off still has it.
        list.Html.ShouldNotContain(CatalogueCa.MtlsClient);

        // One trust domain offers it: stated, not asked for, and the other is not named.
        var one = await Browser.GetAsync(browser, "/requests/new?profile=" + CatalogueCa.UdapClientId);
        one.Html.ShouldContain($"Trust domain: <strong>{CatalogueCa.TrustDomain}</strong>");
        one.Html.ShouldNotContain(CatalogueCa.Partner);

        var other = await Browser.GetAsync(browser, "/requests/new?profile=" + CatalogueCa.ServerId);
        other.Html.ShouldContain($"Trust domain: <strong>{CatalogueCa.Partner}</strong>");
        other.Html.ShouldNotContain(CatalogueCa.TrustDomain);

        // Two offer it: both to choose from, and never the one that is switched off.
        var two = await Browser.GetAsync(browser, "/requests/new?profile=" + CatalogueCa.ReviewedServerId);
        two.Html.ShouldNotContain("Trust domain: <strong>");
        two.Html.ShouldContain(CatalogueCa.TrustDomain);
        two.Html.ShouldContain(CatalogueCa.Partner);
        two.Html.ShouldNotContain(CatalogueCa.Retired);

        var none = await Browser.GetAsync(browser, "/requests/new?profile=" + CatalogueCa.MtlsClientId);
        none.Html.ShouldContain("data-testid=\"catalogue-unknown\"");
        none.Html.ShouldNotContain("BEGIN CERTIFICATE REQUEST");
    }

    private static string AppCsr => PemEncoding.WriteString("CERTIFICATE REQUEST", TestAcmeClient.Csr(["app.example.test"], "CN=app"));

    [Fact]
    public async Task ARequest_ForAKindItsTrustDomainDoesNotOffer_IsNotTaken()
    {
        await using var portal = Portal(CatalogueCa.CatalogWithLists);
        var email = $"user-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        var userId = (await app.FindUserAsync(email))!.Id;
        List<ApiSanEntry> sans = [new() { Type = "Uri", Value = "https://fhir.example.test/r4" }];
        using var scope = portal.Services.CreateScope();
        var workflow = scope.ServiceProvider.GetRequiredService<RequestWorkflowService>();

        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();

        foreach (var (trustDomain, profile) in new[]
        {
            (CatalogueCa.PartnerId, CatalogueCa.UdapClientId),        // both there, not offered together
            (CatalogueCa.RetiredId, CatalogueCa.ServerId),            // offered in a trust domain that is switched off
            (CatalogueCa.TrustDomainId, "prof_no-such-profile"),
            ("td_no-such-trust-domain", CatalogueCa.UdapClientId),
            (CatalogueCa.TrustDomain, CatalogueCa.UdapClientId),      // a name is not an id
            (CatalogueCa.TrustDomainId, CatalogueCa.UdapClient),
            ("", ""),
        })
        {
            var refused = await Should.ThrowAsync<InvalidOperationException>(() => workflow.SubmitAsync(
                userId, null, trustDomain, profile, sans, AppCsr), $"{trustDomain} and {profile}");
            refused.Message.ShouldBe("That kind of certificate is not offered in that trust domain.");
        }
        (await db.CertificateRequests.AnyAsync(r => r.RequesterId == userId)).ShouldBeFalse();

        var taken = await workflow.SubmitAsync(
            userId, null, CatalogueCa.TrustDomainId, CatalogueCa.UdapClientId, sans, AppCsr);
        var stored = await db.CertificateRequests.AsNoTracking().SingleAsync(r => r.Id == taken.Id);
        (stored.TrustDomainId, stored.ProfileId).ShouldBe((CatalogueCa.TrustDomainId, CatalogueCa.UdapClientId));
        (stored.TrustDomainName, stored.ProfileName).ShouldBe((CatalogueCa.TrustDomain, CatalogueCa.UdapClient));

        // The staff queue is shared with the other tests: leave nothing waiting in it.
        await db.CertificateRequests.Where(r => r.Id == taken.Id).ExecuteDeleteAsync();
    }

    [Fact]
    public async Task ARequest_KeepsItsNamesAsTheCertificateWillCarryThem()
    {
        // A purpose code is read only where the trust domain follows TEFCA.
        var catalog = CatalogueCa.CatalogWithLists;
        catalog.TrustDomains.Single(t => t.Id == CatalogueCa.TrustDomainId).AdoptTefca();
        await using var portal = Portal(catalog);
        var email = $"user-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        var userId = (await app.FindUserAsync(email))!.Id;
        using var scope = portal.Services.CreateScope();
        var workflow = scope.ServiceProvider.GetRequiredService<RequestWorkflowService>();

        // White space around a name is not part of it: with it left on, a purpose code at the end would go unread.
        var taken = await workflow.SubmitAsync(
            userId, null, CatalogueCa.TrustDomainId, CatalogueCa.UdapClientId,
            [new() { Type = "Uri", Value = " https://fhir.example.test/r4/T-TRTMNT \t" }], AppCsr);

        taken.RequestedSansJson.ShouldContain("\"https://fhir.example.test/r4/T-TRTMNT\"");
        taken.PolicyReason!.ShouldContain("T-TRTMNT");

        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        await db.CertificateRequests.Where(r => r.Id == taken.Id).ExecuteDeleteAsync();
    }

    [Fact]
    public async Task WhereTefcaIsFollowed_ARequestTheCaWouldRefuseForItsNames_IsRefusedWhenItIsSent()
    {
        var catalog = CatalogueCa.CatalogWithLists;
        catalog.TrustDomains.Single(t => t.Id == CatalogueCa.TrustDomainId).AdoptTefca();
        await using var portal = Portal(catalog);
        var email = $"user-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        var userId = (await app.FindUserAsync(email))!.Id;
        using var scope = portal.Services.CreateScope();
        var workflow = scope.ServiceProvider.GetRequiredService<RequestWorkflowService>();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        Task<Sigyll.Portal.Data.Entities.CertificateRequest> Ask(string profile, string type, string name) => workflow.SubmitAsync(
            userId, null, CatalogueCa.TrustDomainId, profile, [new() { Type = type, Value = name }], AppCsr);

        // A client's certificate with no purpose, and a code TEFCA does not list: no reviewer could make either issue.
        (await Should.ThrowAsync<InvalidOperationException>(() => Ask(CatalogueCa.UdapClientId, "Uri", "https://fhir.example.test/r4")))
            .Message.ShouldBe("A client certificate in a trust domain that follows TEFCA carries an exchange purpose, and none of its URI names does. " +
                "Add a code such as T-TRTMNT as the fragment or the last path segment of a URI name.");
        (await Should.ThrowAsync<InvalidOperationException>(() => Ask(CatalogueCa.UdapClientId, "Uri", "https://fhir.example.test/r4/T-NOTONE")))
            .Message.ShouldBe("Not a TEFCA exchange purpose: T-NOTONE. A name may carry only a code on TEFCA's list.");
        (await db.CertificateRequests.CountAsync(r => r.RequesterId == userId)).ShouldBe(0);

        // A purpose the organization is not authorized for yet is taken and flagged: staff can authorize it.
        var flagged = await Ask(CatalogueCa.UdapClientId, "Uri", "https://fhir.example.test/r4/T-TRTMNT");
        flagged.PolicyReason!.ShouldContain("not authorized for exchange purpose(s): T-TRTMNT");
        // A server's name is its address and needs no purpose.
        await Ask(CatalogueCa.ReviewedServerId, "Dns", "fhir.example.test");

        await db.CertificateRequests.Where(r => r.RequesterId == userId).ExecuteDeleteAsync();
    }

    [Fact]
    public async Task TheRequestPage_SaysAPurposeIsNeeded_OnlyForAClientCertificateWhereTefcaIsFollowed()
    {
        const string note = "data-testid=\"purpose-note\"";
        var tefca = CatalogueCa.CatalogWithLists;
        tefca.TrustDomains.Single(t => t.Id == CatalogueCa.TrustDomainId).AdoptTefca();

        await using (var portal = Portal(tefca))
        {
            using var browser = await SignedInAsync(portal);
            var client = (await Browser.GetAsync(browser, "/requests/new?profile=" + CatalogueCa.UdapClientId)).Html;
            client.ShouldContain(note);
            client.ShouldContain("At least one URI name must carry an exchange purpose your organization is authorized for, as the fragment or the last path segment");
            (await Browser.GetAsync(browser, "/requests/new?profile=" + CatalogueCa.ReviewedServerId)).Html.ShouldNotContain(note);
        }

        await using (var portal = Portal(CatalogueCa.CatalogWithLists))
        {
            using var browser = await SignedInAsync(portal);
            (await Browser.GetAsync(browser, "/requests/new?profile=" + CatalogueCa.UdapClientId)).Html.ShouldNotContain(note);
        }
    }

    [Fact]
    public void ATrustDomain_OffersOnlyTheProfilesItListsById()
    {
        // As a CA from before ids sends it: what a trust domain offers is said by name, which is not read.
        var older = System.Text.Json.JsonSerializer.Deserialize<CatalogResponse>(
            """
            {"trustDomains":[{"name":"Old Trust","enabled":true,"profileNames":["TLS Server"],"formerNames":["Older Trust"]}],
             "profiles":[{"name":"TLS Server","certificateType":"EndEntityServer"},{"name":"UDAP Client","certificateType":"EndEntityClient"}]}
            """, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web))!;

        older.TrustDomains[0].ProfileIds.ShouldBeEmpty();
        Offering.From(older).ShouldBeEmpty();
        (older.Profiles[0].Id, older.TrustDomains[0].Id) = (CatalogueCa.ServerId, "td_old-trust");
        older.FindById("td_old-trust", CatalogueCa.ServerId).ShouldBeNull();
        Offering.From(older).ShouldBeEmpty();
        older.TrustDomains[0].ProfileIds.Add(CatalogueCa.ServerId);
        older.FindById("td_old-trust", CatalogueCa.ServerId).ShouldNotBeNull();
        var only = Offering.From(older).ShouldHaveSingleItem();
        (only.Id, only.Name).ShouldBe((CatalogueCa.ServerId, "TLS Server"));
        only.TrustDomains.Select(t => (t.Id, t.Name)).ShouldBe([("td_old-trust", "Old Trust")]);

        // A pair is offered only where the trust domain lists the profile, and only by id.
        var lists = CatalogueCa.CatalogWithLists;
        lists.FindById(CatalogueCa.TrustDomainId, CatalogueCa.UdapClientId).ShouldNotBeNull();
        lists.FindById(CatalogueCa.PartnerId, CatalogueCa.UdapClientId).ShouldBeNull();
        lists.FindById(CatalogueCa.RetiredId, CatalogueCa.ServerId).ShouldBeNull("the trust domain is switched off");
        lists.FindById(CatalogueCa.TrustDomain, CatalogueCa.UdapClient).ShouldBeNull("a name is not an id");
        lists.FindById(null, null).ShouldBeNull();
        lists.ProfilesOfferedIn(lists.TrustDomains[1]).Select(p => p.Name).ShouldBe([CatalogueCa.ReviewedServer, CatalogueCa.Server]);
        Offering.From(lists).Single(o => o.Name == CatalogueCa.ReviewedServer).TrustDomains.Select(t => t.Id)
            .ShouldBe([CatalogueCa.PartnerId, CatalogueCa.TrustDomainId]);
        // The CA's own answer does not carry the helper that says whether it is empty.
        System.Text.Json.JsonSerializer.Serialize(lists).ShouldNotContain("IsEmpty", Case.Insensitive);
    }

    [Fact]
    public async Task WithNoCatalog_ThePageSaysNothingCanBeRequested()
    {
        // The shared portal has no CA behind it.
        var email = $"user-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        using var browser = app.Browser();
        await SignInAsync(browser, email);

        var page = await Browser.GetAsync(browser, "/requests/new");

        page.Html.ShouldContain("data-testid=\"catalogue-empty\"");
        page.Html.ShouldContain("Nothing can be requested right now");
        page.Html.ShouldNotContain("BEGIN CERTIFICATE REQUEST");
    }

    [Fact]
    public void AnOffering_SaysHowItIsIssued_HowLongItLasts_AndTheNamesItTakes()
    {
        var offerings = Offering.From(CatalogueCa.Catalog).ToDictionary(o => o.Name);

        var server = offerings[CatalogueCa.Server];
        server.ForServer.ShouldBeTrue();
        server.IssuedOnDomainProof.ShouldBeTrue();
        server.SanTypes.ShouldBe(["Dns"]);
        server.Facts.ShouldBe("Valid 90 days. Names: DNS.");

        // Marked for review wins over the automatic path, as it does when a request is decided.
        var reviewed = offerings[CatalogueCa.ReviewedServer];
        reviewed.IssuedOnDomainProof.ShouldBeFalse();
        reviewed.SanTypes.ShouldBe(["Dns", "IpAddress"]);
        reviewed.Validity.ShouldBe("Valid 2 years");

        offerings[CatalogueCa.UdapClient].IssuedOnDomainProof.ShouldBeFalse();
        offerings[CatalogueCa.UdapClient].Validity.ShouldBe("Valid 1 year");

        var bare = offerings["mTLS Client"];
        bare.Description.ShouldBeNull();
        bare.Validity.ShouldBeNull();
        bare.Facts.ShouldBe("Names: DNS, URI.");

        Offering.From(CatalogueCa.Catalog).Select(o => o.Name).ShouldBe(
            [CatalogueCa.ReviewedServer, "mTLS Client", CatalogueCa.Server, CatalogueCa.UdapClient]);
    }

    private WebApplicationFactory<Program> Portal(CatalogResponse? catalog = null)
    {
        var portal = app.Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(CatalogueCa.Using(catalog)));
        _ = portal.Server;
        return portal;
    }

    private async Task<HttpClient> SignedInAsync(WebApplicationFactory<Program> portal)
    {
        var email = $"user-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        var browser = portal.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = true,
            HandleCookies = true,
        });
        (await SignInAsync(browser, email)).Url.AbsolutePath.ShouldBe("/");
        return browser;
    }

    private static Task<Page> SignInAsync(HttpClient browser, string email) =>
        Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });
}
