#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.ViewModels;
using Xunit;

namespace Sigyll.Signing.Tests;

/// <summary>
/// The search for certificates across every trust domain, by what they are and by who asked for them, and who
/// stood behind one certificate.
/// </summary>
public class CertificateSearchServiceTests
{
    private const string Clinic = "org_clinic";
    private const string NamelessOrganization = "org_nameless";
    private const string AdasApp = "api-ada";
    private const string NamelessApp = "api-nameless";
    private const string Ada = "user-ada";
    private const string Ben = "user-ben";
    private const string NamelessPerson = "user-nameless";

    private readonly TestDbContextFactory _dbFactory = new();

    private CertificateSearchService Search(IOperatorContext? operatorContext = null) =>
        new(_dbFactory, operatorContext ?? TestOperators.With(Permission.View));

    private async Task<string[]> NamesAsync(CertificateSearchQuery query) =>
        [.. (await Search().SearchAsync(query)).Rows.Select(r => r.Name)];

    /// <summary>
    /// Two trust domains. In the first: one certificate Ada asked for on the portal, one Ben asked for through Ada's
    /// app, one issued to Ada's app before people were kept, one from the portal that names nobody, one that names
    /// ids the portal has given no names for, and one an operator issued. In the second: one of each other state.
    /// </summary>
    private async Task<(int First, int Second)> SeedAsync()
    {
        await using var db = _dbFactory.CreateDbContext();
        var (first, second) = (new TrustDomain { Name = "First Trust" }, new TrustDomain { Name = "Second Trust" });
        var ca = Ca(first, "First CA");
        var otherCa = Ca(second, "Second CA");
        var archivedCa = Ca(second, "Archived CA");
        archivedCa.IsArchived = true;
        var profile = new CertificateProfile { Name = "Client profile", CertificateType = CertificateType.EndEntityClient };
        db.RaParties.AddRange(
            Party(RaPartyKind.Organization, Clinic, "Lakeside Clinic"),
            Party(RaPartyKind.ApiClient, AdasApp, "Scheduling App", owner: Ada),
            Party(RaPartyKind.Person, Ada, "ada@example.test"),
            Party(RaPartyKind.Person, Ben, "ben@example.test"));
        db.IssuedCertificates.AddRange(
            Certificate(ca, "by-ada", 1, c => { c.IssuedThroughRa = true; c.RaRequesterId = Ada; c.RaOrganizationId = Clinic; c.Profile = profile; }),
            Certificate(ca, "by-ben-app", 2, c =>
            {
                (c.IssuedThroughRa, c.RaRequesterId, c.ApiClientId, c.RaOrganizationId, c.RaRequestedFor) = (true, Ben, AdasApp, Clinic, "Patient Portal Team");
                c.SubjectAltNames = "URI:https://Fhir.Example.test/r4";
            }),
            Certificate(ca, "app-from-before", 3, c => { c.IssuedThroughRa = true; c.ApiClientId = AdasApp; }),
            Certificate(ca, "nobody-on-record", 4, c => c.IssuedThroughRa = true),
            Certificate(ca, "without-names", 5, c =>
                (c.IssuedThroughRa, c.RaRequesterId, c.ApiClientId, c.RaOrganizationId) = (true, NamelessPerson, NamelessApp, NamelessOrganization)),
            Certificate(ca, "by-operator", 6, c => { c.Subject = "CN=by-operator, O=Harbor Labs"; (c.SerialNumber, c.Thumbprint) = ("0A1B2C3D", "FEEDFACE"); }),
            Certificate(otherCa, "expiring", 7, c => c.NotAfter = DateTime.UtcNow.AddDays(29)),
            Certificate(otherCa, "expired", 8, c => c.NotAfter = DateTime.UtcNow.AddDays(-1)),
            Certificate(otherCa, "revoked", 9, c => c.IsRevoked = true),
            Certificate(otherCa, "revoked-and-expired", 10, c => (c.IsRevoked, c.NotAfter) = (true, DateTime.UtcNow.AddDays(-1))),
            Certificate(otherCa, "archived", 11, c => c.IsArchived = true),
            Certificate(archivedCa, "of-an-archived-ca", 12));
        await db.SaveChangesAsync();
        return (first.Id, second.Id);
    }

    /// <summary>A certificate issued <paramref name="order"/> days into last year; the higher, the newer.</summary>
    private static IssuedCertificate Certificate(CaCertificate ca, string name, int order, Action<IssuedCertificate>? change = null)
    {
        var certificate = new IssuedCertificate
        {
            IssuingCaCertificate = ca, Name = name, Subject = $"CN={name}", X509CertificatePem = "pem", Thumbprint = $"THUMB{order:D2}", SerialNumber = $"SERIAL{order:D2}",
            NotBefore = DateTime.UtcNow.AddDays(-30), NotAfter = DateTime.UtcNow.AddDays(200), CreatedAt = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddDays(order),
        };
        change?.Invoke(certificate);
        return certificate;
    }

    private static CaCertificate Ca(TrustDomain trustDomain, string name) => new()
    {
        TrustDomain = trustDomain, Name = name, Subject = $"CN={name}", X509CertificatePem = "pem", Thumbprint = name, SerialNumber = name,
        NotBefore = DateTime.UtcNow.AddDays(-30), NotAfter = DateTime.UtcNow.AddDays(900),
    };

    private static RaParty Party(RaPartyKind kind, string id, string name, string? owner = null) =>
        new() { Kind = kind, PartyId = id, Name = name, OwnerPartyId = owner, UpdatedAt = DateTime.UtcNow };

    [Fact]
    public async Task WithNothingAsked_EveryCertificateIsListed_NewestFirst_ButArchivedOnesAndThoseOfAnArchivedCa()
    {
        await SeedAsync();

        var all = await Search().SearchAsync(new CertificateSearchQuery());

        all.Rows.Select(r => r.Name).ShouldBe(
            ["revoked-and-expired", "revoked", "expired", "expiring", "by-operator", "without-names", "nobody-on-record", "app-from-before", "by-ben-app", "by-ada"]);
        all.Total.ShouldBe(10);
    }

    [Fact]
    public async Task ARow_SaysWhatTheCertificateIs_WhereItIs_AndHowItStands()
    {
        var (first, second) = await SeedAsync();

        var rows = (await Search().SearchAsync(new CertificateSearchQuery())).Rows.ToDictionary(r => r.Name);

        var row = rows["by-ada"];
        (row.Subject, row.Thumbprint, row.SerialNumber).ShouldBe(("CN=by-ada", "THUMB01", "SERIAL01"));
        (row.TrustDomainId, row.TrustDomainName, row.IssuerName, row.ProfileName).ShouldBe((first, "First Trust", "First CA", "Client profile"));
        rows["by-ben-app"].SubjectAltNames.ShouldBe("URI:https://Fhir.Example.test/r4");
        rows["by-operator"].ProfileName.ShouldBeNull();
        rows["expired"].TrustDomainId.ShouldBe(second);

        row.Status.ShouldBe(CertificateStatus.Valid);
        rows["expiring"].Status.ShouldBe(CertificateStatus.Expiring);
        rows["expired"].Status.ShouldBe(CertificateStatus.Expired);
        rows["revoked"].Status.ShouldBe(CertificateStatus.Revoked);
        rows["revoked-and-expired"].Status.ShouldBe(CertificateStatus.Revoked);
    }

    [Theory]
    [InlineData("BY-OPER", "by-operator")]                                  // the name
    [InlineData("harbor labs", "by-operator")]                              // the subject
    [InlineData("fhir.example.TEST", "by-ben-app")]                         // an alternative name
    [InlineData("0a1b2c", "by-operator")]                                   // the serial number
    [InlineData("feedf", "by-operator")]                                    // the thumbprint
    [InlineData("patient portal", "by-ben-app")]                            // whom the app said it asked for
    [InlineData("lakeside", "by-ben-app", "by-ada")]                        // what the organization is called
    [InlineData("scheduling", "app-from-before", "by-ben-app")]             // what the app is called
    [InlineData("ben@example", "by-ben-app")]                               // what a person is called
    [InlineData("ADA@example.test", "app-from-before", "by-ben-app", "by-ada")] // and the certificates of the apps they own
    [InlineData("api-nameless", "without-names")]                           // the app's id
    [InlineData("org_nameless", "without-names")]                           // the organization's id
    [InlineData("  by-operator  ", "by-operator")]
    [InlineData("no such thing")]
    public async Task Text_FindsPartOfWhatACertificateIs_OrOfWhatWhoAskedIsCalled_InAnyCase(string text, params string[] expected)
    {
        await SeedAsync();

        (await NamesAsync(new CertificateSearchQuery { Text = text })).ShouldBe(expected);
    }

    [Fact]
    public async Task ATrustDomain_AnOrganization_AndAnApp_EachNarrowTheSearch()
    {
        var (first, second) = await SeedAsync();

        (await NamesAsync(new CertificateSearchQuery { TrustDomainId = first })).Length.ShouldBe(6);
        (await NamesAsync(new CertificateSearchQuery { TrustDomainId = second })).ShouldBe(["revoked-and-expired", "revoked", "expired", "expiring"]);
        (await NamesAsync(new CertificateSearchQuery { OrganizationId = Clinic })).ShouldBe(["by-ben-app", "by-ada"]);
        (await NamesAsync(new CertificateSearchQuery { ClientId = AdasApp })).ShouldBe(["app-from-before", "by-ben-app"]);
        // A whole id, not a part of one.
        (await NamesAsync(new CertificateSearchQuery { ClientId = "api" })).ShouldBeEmpty();
    }

    [Fact]
    public async Task APerson_FindsTheCertificatesThatNameThem_AndThoseThatNameNobody_IssuedToAnAppTheyOwn()
    {
        await SeedAsync();

        // Ben's order through Ada's app names Ben, so it is Ben's and not hers.
        (await NamesAsync(new CertificateSearchQuery { PersonId = Ada })).ShouldBe(["app-from-before", "by-ada"]);
        (await NamesAsync(new CertificateSearchQuery { PersonId = Ben })).ShouldBe(["by-ben-app"]);
        (await NamesAsync(new CertificateSearchQuery { PersonId = NamelessPerson })).ShouldBe(["without-names"]);
        (await NamesAsync(new CertificateSearchQuery { PersonId = "user-other" })).ShouldBeEmpty();
    }

    [Fact]
    public async Task HowACertificateStands_AndWhoIssuedIt_EachNarrowTheSearch()
    {
        await SeedAsync();

        (await NamesAsync(new CertificateSearchQuery { Status = CertificateSearchStatus.Revoked })).ShouldBe(["revoked-and-expired", "revoked"]);
        (await NamesAsync(new CertificateSearchQuery { Status = CertificateSearchStatus.Expired })).ShouldBe(["expired"]);
        (await NamesAsync(new CertificateSearchQuery { Status = CertificateSearchStatus.Expiring })).ShouldBe(["expiring"]);
        // One that expires soon is still valid.
        (await NamesAsync(new CertificateSearchQuery { Status = CertificateSearchStatus.Valid })).ShouldBe(
            ["expiring", "by-operator", "without-names", "nobody-on-record", "app-from-before", "by-ben-app", "by-ada"]);

        (await NamesAsync(new CertificateSearchQuery { Source = CertificateSearchSource.Portal })).ShouldBe(
            ["without-names", "nobody-on-record", "app-from-before", "by-ben-app", "by-ada"]);
        (await NamesAsync(new CertificateSearchQuery { Source = CertificateSearchSource.Operator })).ShouldBe(
            ["revoked-and-expired", "revoked", "expired", "expiring", "by-operator"]);
    }

    [Fact]
    public async Task EveryPartThatIsSet_MustHold()
    {
        var (first, second) = await SeedAsync();

        CertificateSearchQuery All() => new()
        {
            Text = "fhir", TrustDomainId = first, OrganizationId = Clinic, ClientId = AdasApp, PersonId = Ben,
            Status = CertificateSearchStatus.Valid, Source = CertificateSearchSource.Portal,
        };
        (await NamesAsync(All())).ShouldBe(["by-ben-app"]);

        foreach (var change in new Action<CertificateSearchQuery>[]
                 {
                     q => q.Text = "by-ada", q => q.TrustDomainId = second, q => q.OrganizationId = NamelessOrganization, q => q.ClientId = NamelessApp,
                     q => q.PersonId = Ada, q => q.Status = CertificateSearchStatus.Revoked, q => q.Source = CertificateSearchSource.Operator,
                 })
        {
            var query = All();
            change(query);
            (await NamesAsync(query)).ShouldBeEmpty();
        }

        // Blank is not set.
        (await Search().SearchAsync(new CertificateSearchQuery { Text = " ", OrganizationId = "", ClientId = " ", PersonId = "" })).Total.ShouldBe(10);
    }

    [Fact]
    public async Task Take_LimitsTheRowsToTheNewest_AndTheTotalCountsEveryMatch()
    {
        await SeedAsync();

        var some = await Search().SearchAsync(new CertificateSearchQuery { Source = CertificateSearchSource.Portal, Take = 2 });
        some.Rows.Select(r => r.Name).ShouldBe(["without-names", "nobody-on-record"]);
        some.Total.ShouldBe(5);

        // Asked for none or fewer, it gives one.
        (await Search().SearchAsync(new CertificateSearchQuery { Take = 0 })).Rows.Count.ShouldBe(1);
        new CertificateSearchQuery().Take.ShouldBe(200);
    }

    [Fact]
    public async Task CertificatesOfTheSameMoment_ComeLastMadeFirst()
    {
        await using (var db = _dbFactory.CreateDbContext())
        {
            var ca = Ca(new TrustDomain { Name = "Same moment" }, "CA");
            foreach (var name in new[] { "one", "two", "three" })
            {
                db.IssuedCertificates.Add(Certificate(ca, name, 1, c => c.Thumbprint = name));
                await db.SaveChangesAsync();
            }
        }

        (await NamesAsync(new CertificateSearchQuery())).ShouldBe(["three", "two", "one"]);
    }

    [Fact]
    public async Task WhoAsked_IsShownByName_AndByIdWhereThePortalGaveNone()
    {
        await SeedAsync();
        Dictionary<string, int> ids;
        await using (var db = _dbFactory.CreateDbContext())
            ids = db.IssuedCertificates.ToDictionary(c => c.Name, c => c.Id);
        var rows = (await Search().SearchAsync(new CertificateSearchQuery())).Rows.ToDictionary(r => r.Name, r => r.Origin);

        var person = new OriginParty(Ada, "ada@example.test");
        var app = new OriginParty(AdasApp, "Scheduling App");
        var clinic = new OriginParty(Clinic, "Lakeside Clinic");
        var expected = new Dictionary<string, CertificateOrigin>
        {
            ["by-ada"] = new(true, person, false, null, clinic, null),
            ["by-ben-app"] = new(true, new OriginParty(Ben, "ben@example.test"), false, app, clinic, "Patient Portal Team"),
            // The certificate names no person: the app's owner answers, and it says so.
            ["app-from-before"] = new(true, person, true, app, null, null),
            ["nobody-on-record"] = new(true, null, false, null, null, null),
            ["without-names"] = new(true, new OriginParty(NamelessPerson, null), false, new OriginParty(NamelessApp, null), new OriginParty(NamelessOrganization, null), null),
            ["by-operator"] = CertificateOrigin.Operator,
        };
        foreach (var (name, origin) in expected)
        {
            rows[name].ShouldBe(origin, name);
            (await Search().OriginAsync(ids[name])).ShouldBe(origin, name);
        }
        rows["without-names"].Person!.Label.ShouldBe(NamelessPerson);
        rows["by-ada"].Person!.Label.ShouldBe("ada@example.test");

        (await Search().OriginAsync(int.MaxValue)).ShouldBeNull();
    }

    [Fact]
    public async Task AnIdOfOneKind_IsNotCalledWhatTheSameIdOfAnotherKindIs()
    {
        await using (var db = _dbFactory.CreateDbContext())
        {
            db.RaParties.AddRange(Party(RaPartyKind.Person, "same", "A person"), Party(RaPartyKind.Organization, "same", "An organization"));
            db.IssuedCertificates.Add(Certificate(Ca(new TrustDomain { Name = "T" }, "CA"), "c", 1,
                c => (c.IssuedThroughRa, c.RaRequesterId, c.ApiClientId, c.RaOrganizationId) = (true, "same", "same", "same")));
            await db.SaveChangesAsync();
        }

        var origin = (await Search().SearchAsync(new CertificateSearchQuery())).Rows.ShouldHaveSingleItem().Origin;
        (origin.Person!.Label, origin.App!.Label, origin.Organization!.Label).ShouldBe(("A person", "same", "An organization"));
    }

    [Fact]
    public async Task TheChoices_AreEveryTrustDomain_AndTheOrganizationsAppsAndPeopleACertificateNames()
    {
        var (first, second) = await SeedAsync();
        await using (var db = _dbFactory.CreateDbContext())
        {
            // Known to the CA and on no certificate: not offered.
            db.RaParties.AddRange(Party(RaPartyKind.Organization, "org_unused", "Unused"), Party(RaPartyKind.ApiClient, "api-unused", "Unused", owner: "user-unused"),
                Party(RaPartyKind.Person, "user-unused", "unused@example.test"));
            await db.SaveChangesAsync();
        }

        var choices = await Search().ChoicesAsync();

        choices.TrustDomains.ShouldBe([(first, "First Trust"), (second, "Second Trust")]);
        choices.Organizations.Select(p => p.Label).ShouldBe(["Lakeside Clinic", NamelessOrganization]);
        choices.Apps.Select(p => p.Label).ShouldBe([NamelessApp, "Scheduling App"]);
        choices.People.Select(p => p.Label).ShouldBe(["ada@example.test", "ben@example.test", NamelessPerson]);
    }

    [Fact]
    public async Task APersonWhoOnlyOwnsAnApp_IsAmongTheChoices()
    {
        await using (var db = _dbFactory.CreateDbContext())
        {
            db.RaParties.AddRange(Party(RaPartyKind.ApiClient, AdasApp, "Scheduling App", owner: Ada), Party(RaPartyKind.Person, Ada, "ada@example.test"));
            db.IssuedCertificates.Add(Certificate(Ca(new TrustDomain { Name = "T" }, "CA"), "c", 1, c => (c.IssuedThroughRa, c.ApiClientId) = (true, AdasApp)));
            await db.SaveChangesAsync();
        }

        (await Search().ChoicesAsync()).People.ShouldBe([new OriginParty(Ada, "ada@example.test")]);
    }

    [Fact]
    public async Task OnlySomeoneWhoMayView_CanSearch_OrSeeWhoAsked()
    {
        await SeedAsync();

        foreach (var without in new[] { TestOperators.Anonymous, TestOperators.With(Permission.IssueFromRa) })
        {
            await Should.ThrowAsync<OperatorAccessDeniedException>(() => Search(without).SearchAsync(new CertificateSearchQuery()));
            await Should.ThrowAsync<OperatorAccessDeniedException>(() => Search(without).ChoicesAsync());
            await Should.ThrowAsync<OperatorAccessDeniedException>(() => Search(without).OriginAsync(1));
        }
    }
}
