#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Publishing;
using Sigyll.Common.Services.Signing;
using Sigyll.Common.ViewModels;
using Xunit;

namespace Sigyll.Signing.Tests;

/// <summary>
/// The addresses a CA's CRL and certificate are published at belong to the CA: how a CA gets its first ones, how an
/// operator changes them, where the files are written, and how a certificate that names other addresses is found
/// and re-signed.
/// </summary>
public class CaAddressesTests
{
    private const string Site = "http://pki.example.test";
    private const string Bucket = "gs://ca-files";
    private const string StoredPassword = "the stored p12 password";
    private const string OldCrl = Site + "/CRL/old-intermediate.crl";
    private const string OldCertificate = Site + "/certs/intermediates/old-intermediate.cer";
    private const string RootCrl = Site + "/crls/Root.crl";
    private const string RootCertificate = Site + "/certs/Root.cer";
    private const string IntermediateCrl = Site + "/crls/Intermediate.crl";
    private const string IntermediateCertificate = Site + "/certs/Intermediate.cer";

    private readonly TestDbContextFactory _dbFactory = new();
    private readonly FakeBucketStore _store = new();
    private int _trustDomainId, _rootId, _intermediateId;

    private PublishedFiles Files => new(new PublishingPathPolicy([Bucket], requireAllowedRoot: true), _store);

    private CaAddressService Service(IOperatorContext? op = null) =>
        new(_dbFactory, op ?? TestOperators.Full, new AuditTrail(_dbFactory, op ?? TestOperators.Full),
            NullLogger<CaAddressService>.Instance, Files);

    private CertificateIssuanceService Core() =>
        new(_dbFactory, TestOperators.Full, NullLogger<CertificateIssuanceService>.Instance, publishedFiles: Files);

    // ---- the rules, without a database ----

    [Fact]
    public void TheDefaultLayout_IsCrlsAndCerts_UnderEveryBaseUrl()
    {
        CaAddresses.Defaults(["http://a.example.test/", "https://b.example.test/pki"], "Lab CA").ShouldBe(
        [
            new CaAddressEntry(CaAddressKind.Crl, "http://a.example.test/crls/Lab%20CA.crl", true),
            new CaAddressEntry(CaAddressKind.Crl, "https://b.example.test/pki/crls/Lab%20CA.crl", true),
            new CaAddressEntry(CaAddressKind.Certificate, "http://a.example.test/certs/Lab%20CA.cer", true),
            new CaAddressEntry(CaAddressKind.Certificate, "https://b.example.test/pki/certs/Lab%20CA.cer", true),
        ]);

        CaAddresses.Defaults([], "Lab CA").ShouldBeEmpty();
    }

    [Fact]
    public void ATemplate_IsWrittenOutOncePerBaseUrl()
    {
        CaAddresses.Expand("{baseurl}/CRL/{caname}.crl", ["http://a.example.test", "http://a.example.test/"], "CA")
            .ShouldBe(["http://a.example.test/CRL/CA.crl"]);
        // A full address needs no base URL and comes back once however many there are.
        CaAddresses.Expand("http://fixed.example.test/{CAName}.crl", ["http://a.example.test", "http://b.example.test"], "CA")
            .ShouldBe(["http://fixed.example.test/CA.crl"]);
        CaAddresses.Expand("{BaseUrl}/crls/{CAName}.crl", [], "CA").ShouldBeEmpty();
        CaAddresses.Expand(" ", ["http://a.example.test"], "CA").ShouldBeEmpty();
    }

    [Theory]
    [InlineData("", "The address is empty.")]
    [InlineData("{BaseUrl}/crls/x.crl", "still holds a placeholder")]
    [InlineData("http://pki.example.test/{CAName}.crl", "still holds a placeholder")]
    [InlineData("crls/x.crl", "is not a full address")]
    [InlineData("ldap://pki.example.test/cn=x", "is not a full address")]
    [InlineData("http://pki.example.test/crls/", "names a folder")]
    public void AnAddressThatCannotGoInACertificate_IsRefused(string typed, string why)
    {
        var (url, error) = CaAddresses.Normalize(typed);

        url.ShouldBeNull();
        error!.ShouldContain(why);
    }

    [Fact]
    public void AnAddress_IsKeptAsACertificateCarriesIt()
    {
        CaAddresses.Normalize("  http://pki.example.test/crls/Lab CA.crl ").ShouldBe(("http://pki.example.test/crls/Lab%20CA.crl", null));
        CaAddresses.Normalize("http://pki.example.test/" + new string('a', 500) + ".crl").Error.ShouldBe("The address is longer than 500 characters.");

        var (entries, error) = CaAddresses.Check(
        [
            new CaAddressEntry(CaAddressKind.Crl, "http://pki.example.test/a b.crl", true),
            new CaAddressEntry(CaAddressKind.Crl, "http://pki.example.test/a%20b.crl", false),
        ]);
        entries.ShouldBeNull();
        error.ShouldBe("'http://pki.example.test/a%20b.crl' is listed twice.");

        // The same address may serve the CRL and the certificate lists separately.
        CaAddresses.Check(
        [
            new CaAddressEntry(CaAddressKind.Crl, "http://pki.example.test/x", true),
            new CaAddressEntry(CaAddressKind.Certificate, "http://pki.example.test/x", true),
        ]).Error.ShouldBeNull();
    }

    // ---- a CA's first addresses ----

    [Fact]
    public async Task ACaThatNeverHadAddresses_GetsTheDefaultLayout_AndKeepsWhatItsCertificatesName()
    {
        await SeedAsync();

        await using var db = _dbFactory.CreateDbContext();
        (await CaAddresses.FillAllAsync(db)).ShouldBe(2);

        // The intermediate's certificate names the root's old addresses, so the root keeps publishing there.
        (await CaAddresses.OfAsync(db, _rootId)).Entries.ShouldBe(
        [
            new CaAddressEntry(CaAddressKind.Crl, RootCrl, true),
            new CaAddressEntry(CaAddressKind.Crl, OldCrl, false),
            new CaAddressEntry(CaAddressKind.Certificate, RootCertificate, true),
            new CaAddressEntry(CaAddressKind.Certificate, OldCertificate, false),
        ]);
        // The unexpired leaf names an old CRL address; the expired one is checked by nobody.
        (await CaAddresses.OfAsync(db, _intermediateId)).Entries.ShouldBe(
        [
            new CaAddressEntry(CaAddressKind.Crl, IntermediateCrl, true),
            new CaAddressEntry(CaAddressKind.Crl, Site + "/CRL/in-use.crl", false),
            new CaAddressEntry(CaAddressKind.Certificate, IntermediateCertificate, true),
        ]);

        var recorded = await db.AuditEvents.Where(e => e.Action == AuditActions.CaAddressesSet).OrderBy(e => e.EntityId).ToListAsync();
        recorded.Select(e => e.EntityId).ShouldBe([_rootId, _intermediateId]);
        recorded.ShouldAllBe(e => e.ActorIsSystem && e.Actor == CaAddresses.FillActor.Name && e.Succeeded);
        recorded[1].Detail.ShouldBe("Published addresses set for the first time. " +
            $"CRL written into certificates: {IntermediateCrl}; certificate written into certificates: {IntermediateCertificate}; " +
            $"CRL also published at: {Site}/CRL/in-use.crl; certificate also published at: none.");

        // Run again, it finds nothing to do and records nothing.
        (await CaAddresses.FillAllAsync(db)).ShouldBe(0);
        (await db.AuditEvents.CountAsync(e => e.Action == AuditActions.CaAddressesSet)).ShouldBe(2);
        (await db.CaPublishedAddresses.CountAsync()).ShouldBe(7);
    }

    [Fact]
    public async Task ALayoutEveryProfileSpelledOut_IsKept_AndOneTheyDisagreeOnIsNot()
    {
        await SeedAsync();
        await using (var db = _dbFactory.CreateDbContext())
        {
            db.CertificateProfiles.AddRange(
                Profile("Client", CertificateType.EndEntityClient, "{BaseUrl}/CRL/{CAName}.crl", "{BaseUrl}/issuers/{CAName}.cer"),
                Profile("Server", CertificateType.EndEntityServer, "{BaseUrl}/CRL/{CAName}.crl", "{BaseUrl}/elsewhere/{CAName}.cer"),
                // A root names no issuer, so what its profile says about addresses decides nothing.
                Profile("Root", CertificateType.RootCa, "{BaseUrl}/roots/{CAName}.crl", null),
                // A profile that writes no CRL address has no say in where the CRL is.
                Profile("No CRL", CertificateType.EndEntityClient, null, "{BaseUrl}/issuers/{CAName}.cer", includeCdp: false));
            await db.SaveChangesAsync();
        }

        await using var after = _dbFactory.CreateDbContext();
        var ca = await after.CaCertificates.SingleAsync(c => c.Id == _intermediateId);
        var proposed = new CaAddressSet(await CaAddresses.ProposeAsync(after, ca));

        proposed.Written(CaAddressKind.Crl).ShouldBe([Site + "/CRL/Intermediate.crl"]);
        proposed.Written(CaAddressKind.Certificate).ShouldBe([IntermediateCertificate]);
    }

    [Fact]
    public async Task ACaInATrustDomainWithNoBaseUrl_IsTriedAgainOnceThereIsOne()
    {
        await SeedAsync(baseUrl: false, oldAddresses: false);

        await using (var db = _dbFactory.CreateDbContext())
        {
            (await CaAddresses.FillAllAsync(db)).ShouldBe(0);
            (await db.CaCertificates.CountAsync(c => c.AddressesSetAt != null)).ShouldBe(0);
            db.AuditEvents.ShouldBeEmpty();

            db.TrustDomainBaseUrls.Add(new TrustDomainBaseUrl { TrustDomainId = _trustDomainId, Url = Site });
            await db.SaveChangesAsync();
        }

        await using var later = _dbFactory.CreateDbContext();
        (await CaAddresses.FillAllAsync(later)).ShouldBe(2);
        (await CaAddresses.OfAsync(later, _intermediateId)).Written(CaAddressKind.Crl).ShouldBe([IntermediateCrl]);
    }

    [Fact]
    public async Task ACaWhoseAddressesWereSetToNone_IsLeftWithNone()
    {
        await SeedAsync();
        (await Service().SaveAsync(_intermediateId, [])).Saved.ShouldBeTrue();

        await using var db = _dbFactory.CreateDbContext();
        (await CaAddresses.FillAllAsync(db)).ShouldBe(1);
        (await CaAddresses.OfAsync(db, _intermediateId)).Entries.ShouldBeEmpty();
    }

    // ---- changing them ----

    [Fact]
    public async Task AnAdministrator_ChangesACasAddresses_AndTheNextCertificateCarriesThem()
    {
        await SeedAsync();
        var profileId = await AddProfileAsync(Profile("Client", CertificateType.EndEntityClient, null, null));
        // Opening the CA's page gives a CA that never had addresses its first ones.
        (await Service().GetAsync(_intermediateId)).ShouldNotBeNull().Written(CaAddressKind.Crl).Single().Url.ShouldBe(IntermediateCrl);

        var saved = await Service().SaveAsync(_intermediateId,
        [
            new CaAddressEntry(CaAddressKind.Crl, Site + "/crls/New Name.crl", true),
            new CaAddressEntry(CaAddressKind.Crl, IntermediateCrl, false),
            new CaAddressEntry(CaAddressKind.Certificate, Site + "/certs/New Name.cer", true),
            new CaAddressEntry(CaAddressKind.Certificate, "http://mirror.example.test/Intermediate.cer", true),
        ]);

        saved.Saved.ShouldBeTrue(saved.Error);
        saved.PublishProblem.ShouldBeNull();
        // The certificate is at the new address under the publishing location at once; the mirror is someone else's to fill.
        _store.Objects.Keys.ShouldBe([$"{Bucket}/certs/New Name.cer"]);

        var issued = await Core().IssueCertificateAsync(new CertificateIssuanceRequest
        {
            IssuingCaCertificateId = _intermediateId, ProfileId = profileId, TrustDomainId = _trustDomainId,
            SubjectDn = "CN=after the change", PfxPassword = "a p12 password", SigningProviderOverride = "local",
        });
        issued.Success.ShouldBeTrue(issued.Error);

        await using var db = _dbFactory.CreateDbContext();
        using var certificate = X509Certificate2.CreateFromPem(
            (await db.IssuedCertificates.SingleAsync(c => c.Id == issued.EntityId)).X509CertificatePem);
        var named = PublishedLocations.Read(certificate);
        named.Crl.ShouldBe([Site + "/crls/New%20Name.crl"]);
        named.Certificate.ShouldBe([Site + "/certs/New%20Name.cer", "http://mirror.example.test/Intermediate.cer"]);

        var recorded = await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.CaAddressesChanged);
        recorded.EntityId.ShouldBe(_intermediateId);
        recorded.Detail!.ShouldStartWith($"Published addresses changed. Now: CRL written into certificates: {Site}/crls/New%20Name.crl; ");
        recorded.Detail.ShouldContain($"CRL also published at: {IntermediateCrl}; ");
        recorded.Detail.ShouldContain($"Before: CRL written into certificates: {IntermediateCrl}; ");

        var view = (await Service().GetAsync(_intermediateId)).ShouldNotBeNull();
        view.Written(CaAddressKind.Certificate).Select(a => (a.Url, a.SigyllPublishes, a.InUse)).ShouldBe(
        [
            (Site + "/certs/New%20Name.cer", true, true),
            ("http://mirror.example.test/Intermediate.cer", false, true),
        ]);
        view.Also(CaAddressKind.Crl).Select(a => (a.Url, a.SigyllPublishes, a.InUse)).ShouldBe([(IntermediateCrl, true, false)]);
        view.Defaults.Select(d => d.Url).ShouldBe([IntermediateCrl, IntermediateCertificate]);
    }

    [Fact]
    public async Task LookingAtACaWithoutAddresses_ShowsItsFirstOnes_AndStoresThemOnlyForAnOperator()
    {
        await SeedAsync();
        async Task<(int Addresses, int Recorded)> StoredAsync()
        {
            await using var db = _dbFactory.CreateDbContext();
            return (await db.CaPublishedAddresses.CountAsync(a => a.CaCertificateId == _intermediateId),
                await db.AuditEvents.CountAsync(e => e.Action == AuditActions.CaAddressesSet));
        }

        var looked = (await Service(TestOperators.With(Permission.View)).GetAsync(_intermediateId)).ShouldNotBeNull();
        looked.Written(CaAddressKind.Crl).Single().Url.ShouldBe(IntermediateCrl);
        (await StoredAsync()).ShouldBe((0, 0));

        var opened = (await Service(TestOperators.With(Permission.View, Permission.Operate)).GetAsync(_intermediateId)).ShouldNotBeNull();
        opened.Written(CaAddressKind.Crl).ShouldBe(looked.Written(CaAddressKind.Crl));
        opened.Also(CaAddressKind.Crl).ShouldBe(looked.Also(CaAddressKind.Crl));
        (await StoredAsync()).Recorded.ShouldBe(1);
    }

    [Fact]
    public async Task AddressesThatCannotBeUsed_ChangeNothing_AndOnlyAnAdministratorMayChangeThem()
    {
        await SeedAsync();
        await using (var db = _dbFactory.CreateDbContext())
            await CaAddresses.FillAllAsync(db);

        (await Service().SaveAsync(_intermediateId, [new CaAddressEntry(CaAddressKind.Crl, "crls/x.crl", true)]))
            .Error!.ShouldContain("is not a full address");
        (await Service().SaveAsync(9999, [])).Error.ShouldBe("The CA was not found.");
        await Should.ThrowAsync<OperatorAccessDeniedException>(() =>
            Service(TestOperators.With(Permission.View, Permission.Operate)).SaveAsync(_intermediateId, []));

        await using var after = _dbFactory.CreateDbContext();
        (await CaAddresses.OfAsync(after, _intermediateId)).Written(CaAddressKind.Crl).ShouldBe([IntermediateCrl]);
        after.AuditEvents.Where(e => e.Action == AuditActions.CaAddressesChanged).ShouldBeEmpty();

        // Reading them needs no more than the right to look.
        (await Service(TestOperators.With(Permission.View)).GetAsync(_intermediateId)).ShouldNotBeNull();
        await Should.ThrowAsync<OperatorAccessDeniedException>(() => Service(TestOperators.Anonymous).GetAsync(_intermediateId));
    }

    // ---- where the files go ----

    [Fact]
    public async Task TheCrlAndTheCertificate_AreWrittenAtEveryAddressUnderAPublishingLocation()
    {
        await SeedAsync();
        await Service().SaveAsync(_intermediateId,
        [
            new CaAddressEntry(CaAddressKind.Crl, IntermediateCrl, true),
            new CaAddressEntry(CaAddressKind.Crl, Site + "/CRL/in-use.crl", false),
            new CaAddressEntry(CaAddressKind.Crl, "http://mirror.example.test/Intermediate.crl", false),
            new CaAddressEntry(CaAddressKind.Certificate, IntermediateCertificate, true),
        ]);

        await using (var db = _dbFactory.CreateDbContext())
        {
            var ca = await db.CaCertificates.SingleAsync(c => c.Id == _intermediateId);
            (await CaAddresses.PublishTargetsAsync(db, ca, CaAddressKind.Crl)).ShouldBe(
            [
                new CaPublishTarget(Bucket, Site, new PublishLocation("crls", "Intermediate.crl")),
                new CaPublishTarget(Bucket, Site, new PublishLocation("CRL", "in-use.crl")),
            ]);
            (await CaAddresses.PublishTargetsAsync(db, ca, CaAddressKind.Certificate)).ShouldBe(
                [new CaPublishTarget(Bucket, Site, new PublishLocation("certs", "Intermediate.cer"))]);
        }

        var crls = new CrlGenerationService(_dbFactory, TestOperators.Full, NullLogger<CrlGenerationService>.Instance,
            new LocalSigningProvider(), publishedFiles: Files);
        (await crls.GenerateCrlAsync(_intermediateId)).IsSuccess.ShouldBeTrue();

        _store.Objects.Keys.OrderBy(k => k, StringComparer.Ordinal).ShouldBe(
        [
            $"{Bucket}/CRL/in-use.crl", $"{Bucket}/certs/Intermediate.cer", $"{Bucket}/crls/Intermediate.crl",
        ]);
        _store.Objects[$"{Bucket}/CRL/in-use.crl"].Bytes.ShouldBe(_store.Objects[$"{Bucket}/crls/Intermediate.crl"].Bytes);
    }

    [Fact]
    public async Task ACaWithNoAddressUnderAPublishingLocation_HasNothingWritten()
    {
        await SeedAsync();
        await Service().SaveAsync(_intermediateId,
        [
            new CaAddressEntry(CaAddressKind.Crl, "http://mirror.example.test/Intermediate.crl", true),
            new CaAddressEntry(CaAddressKind.Certificate, "http://mirror.example.test/Intermediate.cer", true),
        ]);

        var crls = new CrlGenerationService(_dbFactory, TestOperators.Full, NullLogger<CrlGenerationService>.Instance,
            new LocalSigningProvider(), publishedFiles: Files);
        (await crls.GenerateCrlAsync(_intermediateId)).IsSuccess.ShouldBeTrue();

        // Nothing is written at a guessed place.
        _store.Objects.ShouldBeEmpty();
    }

    // ---- a new CA ----

    [Fact]
    public async Task ANewCa_GetsTheDefaultLayout_OrTheAddressesTheOperatorChose()
    {
        await SeedAsync(oldAddresses: false);
        var profileId = await AddProfileAsync(CaProfile());

        var byDefault = await Core().IssueCertificateAsync(NewCa(profileId, "CN=Default Sub CA"));
        byDefault.Success.ShouldBeTrue(byDefault.Error);

        var chosen = NewCa(profileId, "CN=Chosen Sub CA");
        chosen.NewCaAddresses =
        [
            new CaAddressEntry(CaAddressKind.Crl, Site + "/lists/chosen list.crl", true),
            new CaAddressEntry(CaAddressKind.Certificate, Site + "/issuers/chosen.cer", true),
        ];
        var byChoice = await Core().IssueCertificateAsync(chosen);
        byChoice.Success.ShouldBeTrue(byChoice.Error);

        await using var db = _dbFactory.CreateDbContext();
        var defaultCa = await db.CaCertificates.SingleAsync(c => c.Id == byDefault.EntityId);
        (await CaAddresses.OfAsync(db, defaultCa.Id)).Entries.ShouldBe(CaAddresses.Defaults([Site], defaultCa.Name));
        defaultCa.AddressesSetAt.ShouldNotBeNull();
        (await CaAddresses.OfAsync(db, byChoice.EntityId!.Value)).Entries.ShouldBe(
        [
            new CaAddressEntry(CaAddressKind.Crl, Site + "/lists/chosen%20list.crl", true),
            new CaAddressEntry(CaAddressKind.Certificate, Site + "/issuers/chosen.cer", true),
        ]);

        // Each new CA's certificate is where its own certificates will say it is, and names its issuer's addresses.
        _store.Objects.Keys.ShouldContain($"{Bucket}/issuers/chosen.cer");
        _store.Objects.Keys.ShouldContain($"{Bucket}/certs/{defaultCa.Name}.cer");
        using var certificate = X509Certificate2.CreateFromPem(defaultCa.X509CertificatePem);
        // A new CA's certificate names its issuer's addresses, not its own.
        var named = PublishedLocations.Read(certificate);
        named.Crl.ShouldBe([IntermediateCrl]);
        named.Certificate.ShouldBe([IntermediateCertificate]);

        var recorded = await db.AuditEvents.Where(e => e.Action == AuditActions.CertificateIssued).OrderBy(e => e.Id).ToListAsync();
        recorded[0].Detail!.ShouldNotContain("published addresses");
        recorded[1].Detail!.ShouldContain($"published addresses chosen by the operator. CRL written into certificates: {Site}/lists/chosen%20list.crl; ");
    }

    [Fact]
    public async Task ANewCasAddresses_AreCheckedBeforeAnythingIsSigned()
    {
        await SeedAsync(oldAddresses: false);
        var caProfileId = await AddProfileAsync(CaProfile());
        var clientProfileId = await AddProfileAsync(Profile("Client", CertificateType.EndEntityClient, null, null));

        var bad = NewCa(caProfileId, "CN=Bad Sub CA");
        bad.NewCaAddresses = [new CaAddressEntry(CaAddressKind.Crl, "{BaseUrl}/crls/x.crl", true)];
        (await Core().IssueCertificateAsync(bad)).Error!.ShouldContain("still holds a placeholder");

        var notACa = NewCa(clientProfileId, "CN=a client");
        notACa.NewCaAddresses = [];
        (await Core().IssueCertificateAsync(notACa)).Error.ShouldBe("Published addresses are set for a CA, and this profile does not make one.");

        await using var db = _dbFactory.CreateDbContext();
        (await db.CaCertificates.CountAsync()).ShouldBe(2);
        db.IssuedCertificates.Where(c => c.Name != "in use" && c.Name != "expired").ShouldBeEmpty();
    }

    // ---- certificates that name other addresses ----

    [Fact]
    public async Task TheCheck_FindsCertificatesThatNameOtherAddresses_AndChangesNothing()
    {
        await SeedAsync();
        await using (var db = _dbFactory.CreateDbContext())
            await CaAddresses.FillAllAsync(db);
        string before;
        await using (var db = _dbFactory.CreateDbContext())
            before = (await db.CaCertificates.SingleAsync(c => c.Id == _intermediateId)).Thumbprint;

        var report = await Service(TestOperators.With(Permission.View)).FindMismatchesAsync();

        // The root is self-signed and the expired leaf is checked by nobody: the intermediate and one leaf are looked at.
        report.Checked.ShouldBe(2);
        report.Mismatches.Count.ShouldBe(2);
        var ca = report.Mismatches.Single(m => m.IsCa);
        (ca.Id, ca.IssuingCaId, ca.IssuingCa, ca.CanResign).ShouldBe((_intermediateId, _rootId, "Root", true));
        ca.NamesCrl.ShouldBe([OldCrl]);
        ca.NamesCertificate.ShouldBe([OldCertificate]);
        ca.CaWritesCrl.ShouldBe([RootCrl]);
        ca.CaWritesCertificate.ShouldBe([RootCertificate]);
        var leaf = report.Mismatches.Single(m => !m.IsCa);
        (leaf.Name, leaf.IssuingCaId, leaf.CanResign).ShouldBe(("in use", _intermediateId, false));
        leaf.NamesCrl.ShouldBe([Site + "/CRL/in-use.crl"]);
        // The leaf carries no issuer address, which is not a difference of address.
        leaf.NamesCertificate.ShouldBeEmpty();

        await using var after = _dbFactory.CreateDbContext();
        (await after.CaCertificates.SingleAsync(c => c.Id == _intermediateId)).Thumbprint.ShouldBe(before);
    }

    [Fact]
    public async Task ACaCertificate_IsReSignedWithItsIssuersAddresses_AndIsOtherwiseTheSame()
    {
        await SeedAsync();
        X509Certificate2 before;
        await using (var db = _dbFactory.CreateDbContext())
        {
            await CaAddresses.FillAllAsync(db);
            before = X509Certificate2.CreateFromPem((await db.CaCertificates.SingleAsync(c => c.Id == _intermediateId)).X509CertificatePem);
        }

        var result = await Core().ResignCertificateAsync(new CertificateResignRequest
        {
            ExistingCertificateId = _intermediateId, EntityType = "CaCertificate", UseIssuerAddresses = true,
        });

        result.Success.ShouldBeTrue(result.Error);
        await using var after = _dbFactory.CreateDbContext();
        var row = await after.CaCertificates.SingleAsync(c => c.Id == _intermediateId);
        using var now = X509Certificate2.CreateFromPem(row.X509CertificatePem);
        using (before)
        {
            var named = PublishedLocations.Read(now);
            named.Crl.ShouldBe([RootCrl]);
            named.Certificate.ShouldBe([RootCertificate]);
            // The OCSP address in the same extension is not an issuer address and stays.
            now.Extensions.OfType<X509AuthorityInformationAccessExtension>().Single().EnumerateOcspUris()
                .ShouldBe(["http://ocsp.example.test/"]);
            now.SubjectName.RawData.ShouldBe(before.SubjectName.RawData);
            now.PublicKey.ExportSubjectPublicKeyInfo().ShouldBe(before.PublicKey.ExportSubjectPublicKeyInfo());
            now.NotBefore.ShouldBe(before.NotBefore);
            now.NotAfter.ShouldBe(before.NotAfter);
            now.SerialNumber.ShouldNotBe(before.SerialNumber);
            ResignCheck.Differences(before, now, issuer: null, readdressed: true).ShouldBeEmpty();
            ResignCheck.Differences(before, now, issuer: null, readdressed: false)
                .ShouldBe(["changes extension 2.5.29.31", "changes extension 1.3.6.1.5.5.7.1.1"], ignoreOrder: true);
        }

        (row.Thumbprint, row.CrlDistributionPoint, row.AuthorityInfoAccessUri).ShouldBe((now.Thumbprint, RootCrl, RootCertificate));
        // The key is still stored under the password it had.
        row.PfxPassword.ShouldBe(StoredPassword);
        using (var opened = X509CertificateLoader.LoadPkcs12(row.EncryptedPfxBytes!, StoredPassword, Pkcs12KeyStorage.InMemory))
            opened.Thumbprint.ShouldBe(now.Thumbprint);

        // The published copy is the new certificate, and the issuer's own is where the new one says it is.
        _store.Objects[$"{Bucket}/certs/Intermediate.cer"].Bytes.ShouldBe(now.RawData);
        _store.Objects.Keys.ShouldContain($"{Bucket}/certs/Root.cer");

        (await after.AuditEvents.Where(e => e.Action == AuditActions.CertificateIssued).OrderBy(e => e.Id).LastAsync())
            .Detail!.ShouldContain("with its existing key and its issuing CA's current CRL and issuer addresses");
        (await Service().FindMismatchesAsync()).Mismatches.ShouldAllBe(m => !m.IsCa);
    }

    [Fact]
    public async Task RevokingACaThatWasSignedAgain_RevokesTheCertificateItHadBefore()
    {
        await SeedAsync();
        string first;
        await using (var db = _dbFactory.CreateDbContext())
            first = (await db.CaCertificates.SingleAsync(c => c.Id == _intermediateId)).SerialNumber;
        var signAgain = new CertificateResignRequest
        {
            ExistingCertificateId = _intermediateId, EntityType = "CaCertificate", PfxPassword = StoredPassword,
        };
        var second = await Core().ResignCertificateAsync(signAgain);
        second.Success.ShouldBeTrue(second.Error);
        var third = await Core().ResignCertificateAsync(signAgain);
        third.Success.ShouldBeTrue(third.Error);
        await using (var db = _dbFactory.CreateDbContext())
        {
            // One that has expired is not worth a line on the CRL.
            (await db.SupersededCaCertificates.SingleAsync(s => s.SerialNumber == second.SerialNumber)).NotAfter = DateTime.UtcNow.AddDays(-1);
            (await db.CaCertificates.SingleAsync(c => c.Id == _intermediateId)).IsRevoked = true;
            await db.SaveChangesAsync();
        }

        var crl = await new CrlGenerationService(_dbFactory, TestOperators.Full, NullLogger<CrlGenerationService>.Instance,
            new LocalSigningProvider()).GenerateCrlAsync(_rootId);

        crl.IsSuccess.ShouldBeTrue(crl.Error);
        await using (var db = _dbFactory.CreateDbContext())
            (await db.CertificateRevocations.Where(r => r.Crl.CaCertificateId == _rootId).Select(r => r.RevokedCertSerialNumber).ToListAsync())
                .ShouldBe([first, third.SerialNumber!], ignoreOrder: true);
        (await Core().ResignCertificateAsync(signAgain)).Error.ShouldBe("CA 'Intermediate' is revoked and cannot be signed again.");
    }

    [Fact]
    public async Task ACaIsNotSignedAgain_ByAParentThatMayNotIssue()
    {
        await SeedAsync();
        await using (var db = _dbFactory.CreateDbContext())
        {
            (await db.CaCertificates.SingleAsync(c => c.Id == _rootId)).IsRevoked = true;
            await db.SaveChangesAsync();
        }

        (await Core().ResignCertificateAsync(new CertificateResignRequest
        {
            ExistingCertificateId = _intermediateId, EntityType = "CaCertificate", PfxPassword = StoredPassword,
        })).Error.ShouldBe("Issuing CA 'Root' is revoked and cannot issue.");
    }

    [Fact]
    public async Task ReSigningWithIssuerAddresses_IsRefused_WhereThereIsNothingToChangeOrNoKeyToSignWith()
    {
        await SeedAsync();
        await using (var db = _dbFactory.CreateDbContext())
            await CaAddresses.FillAllAsync(db);

        (await Core().ResignCertificateAsync(new CertificateResignRequest { ExistingCertificateId = _rootId, UseIssuerAddresses = true }))
            .Error.ShouldBe("A self-signed certificate names no issuer, so it has no CRL or issuer address to change.");

        // The issuer has no CRL address to write: the certificate is left as it is.
        await Service().SaveAsync(_rootId, [new CaAddressEntry(CaAddressKind.Certificate, RootCertificate, true)]);
        (await Core().ResignCertificateAsync(new CertificateResignRequest { ExistingCertificateId = _intermediateId, UseIssuerAddresses = true }))
            .Error.ShouldBe("CA 'Root' has no CRL address to write into certificates. Set one under Published addresses on the CA's page.");

        await using (var db = _dbFactory.CreateDbContext())
        {
            var root = await db.CaCertificates.SingleAsync(c => c.Id == _rootId);
            (root.EncryptedPfxBytes, root.PfxPassword) = (null, null);
            await db.SaveChangesAsync();
        }
        (await Core().ResignCertificateAsync(new CertificateResignRequest { ExistingCertificateId = _intermediateId, UseIssuerAddresses = true }))
            .Error.ShouldBe("Parent CA does not have a private key.");
        (await Service().FindMismatchesAsync()).Mismatches.Where(m => m.IsCa).ShouldAllBe(m => !m.CanResign);
    }

    [Fact]
    public void AReSignedCertificate_MustBeTheOldOneInEverythingButSerialDatesAndAddresses()
    {
        using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var issuer = Ca("CN=Issuer", issuerKey, null, null, []);
        using var otherIssuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var otherIssuer = Ca("CN=Someone Else", otherIssuerKey, null, null, []);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        X509Extension[] addresses = [CertificateExtensionHelpers.MakeCdp(OldCrl)];
        using var before = Ca("CN=Sub", key, issuer, issuerKey, addresses);

        using var same = Ca("CN=Sub", key, issuer, issuerKey, addresses);
        ResignCheck.Differences(before, same, issuer, readdressed: false).ShouldBeEmpty();

        using var otherSubject = Ca("CN=Other", otherKey, otherIssuer, otherIssuerKey, []);
        ResignCheck.Differences(before, otherSubject, issuer, readdressed: true).ShouldBe(
        [
            "has a different subject", "has a different key", "lacks extension 2.5.29.31", "changes extension 2.5.29.14",
            "names 'CN=Someone Else' as its issuer, not 'CN=Issuer'",
        ]);

        using var extra = Ca("CN=Sub", key, issuer, issuerKey,
            [.. addresses, new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false)], years: 9);
        ResignCheck.Differences(before, extra, issuer, readdressed: true).ShouldBe(["adds extension 2.5.29.37", "outlives its issuer"]);
    }

    // ---- seed ----

    private static CertificateProfile Profile(
        string name, CertificateType type, string? crlTemplate, string? certificateTemplate, bool includeCdp = true) => new()
    {
        Name = name, CertificateType = type, KeyAlgorithm = "RSA", KeySize = 2048, ValidityDays = 365,
        KeyUsageFlags = (int)X509KeyUsageFlags.DigitalSignature, IsKeyUsageCritical = true, HashAlgorithm = "SHA256",
        ExtendedKeyUsageOids = "1.3.6.1.5.5.7.3.2",
        IncludeCdp = includeCdp, IncludeAia = true, CdpUrlTemplate = crlTemplate, AiaUrlTemplate = certificateTemplate,
    };

    private static CertificateProfile CaProfile() => new()
    {
        Name = "Sub CA", CertificateType = CertificateType.IntermediateCa, KeyAlgorithm = "RSA", KeySize = 2048, ValidityDays = 365,
        KeyUsageFlags = (int)(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign), IsKeyUsageCritical = true,
        IsBasicConstraintsCa = true, HashAlgorithm = "SHA256", IncludeCdp = true, IncludeAia = true,
    };

    private CertificateIssuanceRequest NewCa(int profileId, string subject) => new()
    {
        IssuingCaCertificateId = _intermediateId, ProfileId = profileId, TrustDomainId = _trustDomainId,
        SubjectDn = subject, PfxPassword = "a p12 password", SigningProviderOverride = "local",
    };

    private async Task<int> AddProfileAsync(CertificateProfile profile)
    {
        await using var db = _dbFactory.CreateDbContext();
        db.CertificateProfiles.Add(profile);
        await db.SaveChangesAsync();
        return profile.Id;
    }

    /// <summary>
    /// Root → Intermediate, both with keys and neither with addresses of its own yet. With
    /// <paramref name="oldAddresses"/> the intermediate's certificate names the root's old addresses, and it has
    /// issued one unexpired leaf and one expired leaf that each name an old CRL address.
    /// </summary>
    private async Task SeedAsync(bool baseUrl = true, bool oldAddresses = true)
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var rootCert = Ca("CN=Root", rootKey, null, null, []);
        using var intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var intermediateCert = Ca("CN=Intermediate", intermediateKey, rootCert, rootKey, oldAddresses
            ? [CertificateExtensionHelpers.MakeCdp(OldCrl),
               new X509AuthorityInformationAccessExtension(["http://ocsp.example.test/"], [OldCertificate])]
            : []);

        await using var db = _dbFactory.CreateDbContext();
        var trustDomain = new TrustDomain { Name = "Lab", Enabled = true };
        if (baseUrl)
            trustDomain.BaseUrls = [new TrustDomainBaseUrl { Url = Site, PublishingBasePath = Bucket }];
        var root = CaRow(trustDomain, null, "Root", rootCert, rootKey);
        var intermediate = CaRow(trustDomain, root, "Intermediate", intermediateCert, intermediateKey);
        db.AddRange(root, intermediate);
        if (oldAddresses)
        {
            db.AddRange(
                LeafRow(intermediate, "in use", intermediateCert, intermediateKey, Site + "/CRL/in-use.crl", days: 90),
                LeafRow(intermediate, "expired", intermediateCert, intermediateKey, Site + "/CRL/long-gone.crl", days: -1));
        }

        await db.SaveChangesAsync();
        (_trustDomainId, _rootId, _intermediateId) = (trustDomain.Id, root.Id, intermediate.Id);
    }

    private static X509Certificate2 Ca(
        string subject, ECDsa key, X509Certificate2? issuer, ECDsa? issuerKey, X509Extension[] extensions, int years = 2)
    {
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        foreach (var extension in extensions)
            request.CertificateExtensions.Add(extension);
        var notBefore = DateTimeOffset.UtcNow.AddDays(-2);
        if (issuer == null)
            return request.CreateSelfSigned(notBefore, notBefore.AddYears(5));
        return request.Create(issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey!), notBefore,
            notBefore.AddYears(years), RandomNumberGenerator.GetBytes(12));
    }

    private static CaCertificate CaRow(TrustDomain trustDomain, CaCertificate? parent, string name, X509Certificate2 cert, ECDsa key)
    {
        using var withKey = cert.HasPrivateKey ? new X509Certificate2(cert) : cert.CopyWithPrivateKey(key);
        return new CaCertificate
        {
            TrustDomain = trustDomain, Parent = parent, Name = name, Subject = cert.Subject,
            X509CertificatePem = cert.ExportCertificatePem(),
            EncryptedPfxBytes = Pkcs12Writer.Write(withKey, StoredPassword), PfxPassword = StoredPassword,
            Thumbprint = cert.Thumbprint, SerialNumber = cert.SerialNumber, KeyAlgorithm = "ECDSA", KeySize = 256,
            NotBefore = cert.NotBefore.ToUniversalTime(), NotAfter = cert.NotAfter.ToUniversalTime(),
        };
    }

    private static IssuedCertificate LeafRow(
        CaCertificate issuer, string name, X509Certificate2 issuerCert, ECDsa issuerKey, string crlAddress, int days)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(CertificateExtensionHelpers.MakeCdp(crlAddress));
        var notBefore = DateTimeOffset.UtcNow.AddDays(-100);
        using var cert = request.Create(issuerCert.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey), notBefore,
            DateTimeOffset.UtcNow.AddDays(days), RandomNumberGenerator.GetBytes(12));
        return new IssuedCertificate
        {
            IssuingCaCertificate = issuer, Name = name, Subject = cert.Subject, X509CertificatePem = cert.ExportCertificatePem(),
            Thumbprint = cert.Thumbprint, SerialNumber = cert.SerialNumber, KeyAlgorithm = "ECDSA", KeySize = 256,
            NotBefore = cert.NotBefore.ToUniversalTime(), NotAfter = cert.NotAfter.ToUniversalTime(),
        };
    }
}
