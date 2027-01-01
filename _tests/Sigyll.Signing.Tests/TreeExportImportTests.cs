#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Frameworks;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Publishing;
using Sigyll.Common.Services.Signing;
using Sigyll.Common.Services.Transfer;
using Sigyll.Common.ViewModels;

namespace Sigyll.Signing.Tests;

/// <summary>A tree exported from one instance and imported into another (two separate databases).</summary>
public class TreeExportImportTests
{
    private const string ExportPassword = "a long export password";
    private const string StoredPassword = "the stored p12 password";

    private readonly TestDbContextFactory _source = new();
    private readonly TestDbContextFactory _destination = new();

    private TreeExportService Exporter(IOperatorContext? op = null) =>
        new(_source, op ?? TestOperators.Full, NullLogger<TreeExportService>.Instance);

    private TreeImportService Importer(
        IOperatorContext? op = null, IDbContextFactory<SigyllDbContext>? db = null, ISigningProvider? keys = null) =>
        new(db ?? _destination, op ?? TestOperators.Full, NullLogger<TreeImportService>.Instance, signingProvider: keys);

    /// <summary>A key store called "the-store" that answers for the key "ca-key" with this certificate's public key.</summary>
    private static ISigningProvider KeyStoreHolding(string certificatePem)
    {
        var store = Substitute.For<ISigningProvider>();
        store.ProviderName.Returns("the-store");
        store.GetPublicKeyAsync(Arg.Any<SigningKeyReference>(), Arg.Any<CancellationToken>()).Returns(call =>
        {
            if (call.Arg<SigningKeyReference>().KeyIdentifier != "ca-key") throw new InvalidOperationException("no such key");
            using var certificate = X509Certificate2.CreateFromPem(certificatePem);
            return Task.FromResult<AsymmetricAlgorithm>(certificate.GetECDsaPublicKey()!);
        });
        return store;
    }

    /// <summary>The Lab export without keys, its intermediate CA said to have its key at <paramref name="hint"/>, in an HSM.</summary>
    private async Task<(byte[] File, string RootPem, string IntermediatePem)> FileNamingAKeyAsync(string hint)
    {
        var seeded = await SeedAsync();
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        var (manifest, files) = TreeArchive.Read(file.Bytes);
        var ca = manifest.Cas.Single(c => c.Name == "Intermediate");
        ca.StoreProviderHint = hint;
        ca.CertSecurityLevel = CertSecurityLevel.CloudHsm;
        await using var db = _source.CreateDbContext();
        return (TreeArchive.Write(manifest, files.Where(f => f.Key != TreeArchive.ManifestName)),
            (await db.CaCertificates.SingleAsync(c => c.Name == "Root")).X509CertificatePem,
            (await db.CaCertificates.SingleAsync(c => c.Name == "Intermediate")).X509CertificatePem);
    }

    [Fact]
    public async Task A_key_the_file_names_in_the_key_store_is_used_once_the_store_says_it_is_the_certificates()
    {
        var (file, _, intermediatePem) = await FileNamingAKeyAsync("the-store:ca-key");

        await Importer(keys: KeyStoreHolding(intermediatePem)).ImportAsync(file, null, null);

        await using var db = _destination.CreateDbContext();
        var ca = await db.CaCertificates.SingleAsync(c => c.Name == "Intermediate");
        ca.StoreProviderHint.ShouldBe("the-store:ca-key");
        // The file says HSM; the store says nothing about protection, so neither does Sigyll.
        ca.CertSecurityLevel.ShouldBe(CertSecurityLevel.CloudKms);
    }

    [Theory]
    [InlineData("the-store:ca-key", "is not the key of 'Intermediate'")]
    [InlineData("the-store:missing", "could not be looked up")]
    [InlineData("the-store:../ca-key", "has a name that can't be one")]
    public async Task A_key_the_file_names_that_is_not_the_certificates_stops_the_import(string hint, string reason)
    {
        var (file, rootPem, _) = await FileNamingAKeyAsync(hint);

        var refused = await Should.ThrowAsync<TreeImportRefusedException>(() =>
            Importer(keys: KeyStoreHolding(rootPem)).ImportAsync(file, null, null));

        refused.Problems.ShouldContain(p => p.Contains(reason));
        await using var db = _destination.CreateDbContext();
        (await db.CaCertificates.AnyAsync()).ShouldBeFalse();
    }

    [Fact]
    public async Task A_key_in_a_store_this_Sigyll_does_not_sign_with_is_left_out()
    {
        var (file, _, intermediatePem) = await FileNamingAKeyAsync("another-store:ca-key");
        var importer = Importer(keys: KeyStoreHolding(intermediatePem));

        (await importer.InspectAsync(file, null)).KeysLeftOut.ShouldBe(["Intermediate"]);
        var result = await importer.ImportAsync(file, null, null);

        result.Warnings.ShouldContain(w => w.Contains("without a key") && w.Contains("Intermediate"));
        await using var db = _destination.CreateDbContext();
        var ca = await db.CaCertificates.SingleAsync(c => c.Name == "Intermediate");
        ca.StoreProviderHint.ShouldBeNull();
        ca.CertSecurityLevel.ShouldBe(CertSecurityLevel.Software);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task A_ca_export_with_a_new_profile_or_a_key_in_the_key_store_needs_an_administrator(bool newProfile, bool namesAKey)
    {
        var seeded = await SeedAsync();
        var file = await Exporter().ExportAsync(
            new TreeExportScope(seeded.TrustDomainId, seeded.IntermediateId), includeKeys: false, null);
        var (manifest, files) = TreeArchive.Read(file.Bytes);
        var ca = manifest.Cas.Single(c => c.Name == "Intermediate");
        if (namesAKey) ca.StoreProviderHint = "the-store:ca-key";
        var zip = TreeArchive.Write(manifest, files.Where(f => f.Key != TreeArchive.ManifestName));
        int targetId;
        string pem;
        await using (var source = _source.CreateDbContext())
            pem = (await source.CaCertificates.SingleAsync(c => c.Name == "Intermediate")).X509CertificatePem;
        await using (var db = _destination.CreateDbContext())
        {
            var target = new TrustDomain { Name = "Somewhere else" };
            db.TrustDomains.Add(target);
            if (!newProfile)
                db.CertificateProfiles.Add(new CertificateProfile { Name = "Lab client", CertificateType = CertificateType.EndEntityClient });
            await db.SaveChangesAsync();
            targetId = target.Id;
        }

        var store = KeyStoreHolding(pem);
        var preview = await Importer(TestOperators.With(Permission.Operate), keys: store).InspectAsync(zip, targetId);
        preview.NeedsAdministratorBecause.Count.ShouldBe(1);
        await Should.ThrowAsync<OperatorAccessDeniedException>(() =>
            Importer(TestOperators.With(Permission.Operate), keys: store).ImportAsync(zip, null, targetId));
        // Nobody but an administrator has keys looked up.
        await store.DidNotReceiveWithAnyArgs().GetPublicKeyAsync(default!, default);

        (await Importer(keys: store).ImportAsync(zip, null, targetId)).CaCount.ShouldBe(2);
    }

    [Fact]
    public async Task A_profile_the_editor_would_not_store_stops_the_import()
    {
        var seeded = await SeedAsync();
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        var (manifest, files) = TreeArchive.Read(file.Bytes);
        manifest.Profiles.Single().AllowedKeys = "a key nobody has";

        var preview = await Importer().InspectAsync(
            TreeArchive.Write(manifest, files.Where(f => f.Key != TreeArchive.ManifestName)), null);

        preview.Problems.ShouldContain(p => p.Contains("Lab client") && p.Contains("a key nobody has"));
    }

    [Fact]
    public async Task A_trust_domain_arrives_with_its_shape_keys_revocations_and_crl_number()
    {
        var seeded = await SeedAsync();
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: true, ExportPassword);

        var preview = await Importer().InspectAsync(file.Bytes, null);
        preview.CanImport.ShouldBeTrue(string.Join(" ", preview.Problems));
        preview.IsTrustDomain.ShouldBeTrue();
        (preview.CaCount, preview.CertificateCount, preview.CrlCount, preview.KeyCount).ShouldBe((2, 2, 1, 4));
        preview.NewProfiles.ShouldBe(["Lab client"]);

        var result = await Importer().ImportAsync(file.Bytes, ExportPassword, null);
        (result.CaCount, result.CertificateCount, result.CrlCount, result.KeyCount, result.ProfilesCreated).ShouldBe((2, 2, 1, 4, 1));

        await using var db = _destination.CreateDbContext();
        var trustDomain = await db.TrustDomains.Include(t => t.BaseUrls).SingleAsync();
        trustDomain.Name.ShouldBe("Lab");
        trustDomain.CrlValidityDays.ShouldBe(3);
        (trustDomain.ApiSoftwareP12, trustDomain.ApiP12IncludesRoot).ShouldBe((true, false));
        trustDomain.BaseUrls.OrderBy(u => u.SortOrder).Select(u => u.Url).ShouldBe(["http://crl.example.test"]);
        // Where to publish belongs to the instance, not the export.
        trustDomain.BaseUrls.ShouldAllBe(u => u.PublishingBasePath == null);

        var root = await db.CaCertificates.SingleAsync(c => c.ParentId == null);
        var intermediate = await db.CaCertificates.SingleAsync(c => c.ParentId != null);
        root.Thumbprint.ShouldBe(seeded.RootThumbprint);
        intermediate.ParentId.ShouldBe(root.Id);
        intermediate.TrustDomainId.ShouldBe(trustDomain.Id);
        intermediate.PfxPassword.ShouldBe(StoredPassword);
        // A CA certificate keeps the profile it was made with, like an issued one; the root had none.
        (await db.CaCertificates.Where(c => c.Id == intermediate.Id).Select(c => c.Profile!.Name).SingleAsync()).ShouldBe("Lab client");
        root.ProfileId.ShouldBeNull();
        using (var opened = X509CertificateLoader.LoadPkcs12(intermediate.EncryptedPfxBytes!, StoredPassword, Pkcs12KeyStorage.InMemory))
        {
            opened.HasPrivateKey.ShouldBeTrue();
            opened.Thumbprint.ShouldBe(intermediate.Thumbprint);
        }

        var revoked = await db.IssuedCertificates.Include(c => c.Profile).SingleAsync(c => c.Name == "revoked leaf");
        revoked.IssuingCaCertificateId.ShouldBe(intermediate.Id);
        revoked.IsRevoked.ShouldBeTrue();
        revoked.RevocationReason.ShouldBe(1);
        revoked.RevokedAt.ShouldNotBeNull();
        revoked.Profile!.Name.ShouldBe("Lab client");
        revoked.Profile.ValidityDays.ShouldBe(90);
        revoked.SerialNumber.ShouldBe(seeded.RevokedSerial);

        var crl = await db.Crls.Include(c => c.Revocations).SingleAsync();
        crl.CaCertificateId.ShouldBe(intermediate.Id);
        crl.CrlNumber.ShouldBe(41);
        crl.RawBytes.ShouldBe(new byte[] { 1, 2, 3 });
        crl.Revocations.Single().RevokedCertSerialNumber.ShouldBe(seeded.RevokedSerial);
        // The file calls it valid; those bytes are no CRL its CA signed, so none will continue from it.
        crl.SignatureValid.ShouldBeFalse();

        (await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.TreeImported)).Detail!.ShouldContain("4 private keys");
        await using var sourceDb = _source.CreateDbContext();
        (await sourceDb.AuditEvents.Where(e => e.Action == AuditActions.KeyExported).CountAsync()).ShouldBe(1);
    }

    [Fact]
    public async Task A_crl_its_ca_signed_is_continued_from_where_it_arrives()
    {
        var seeded = await SeedAsync();
        static CrlGenerationService Crls(TestDbContextFactory db) =>
            new(db, TestOperators.Full, NullLogger<CrlGenerationService>.Instance, new LocalSigningProvider());
        (await Crls(_source).GenerateCrlAsync(seeded.IntermediateId)).CrlNumber.ShouldBe(42);
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: true, ExportPassword);

        await Importer().ImportAsync(file.Bytes, ExportPassword, null);

        await using var db = _destination.CreateDbContext();
        var crl = await db.Crls.SingleAsync();
        (crl.CrlNumber, crl.SignatureValid).ShouldBe((42, true));
        (await Crls(_destination).GenerateCrlAsync(crl.CaCertificateId)).CrlNumber.ShouldBe(43);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task What_an_operator_set_on_a_certificate_arrives_as_it_was(bool asCaExport)
    {
        var seeded = await SeedAsync();
        var archivedAt = new DateTime(2026, 3, 4, 5, 6, 7, DateTimeKind.Utc);
        await using (var sourceDb = _source.CreateDbContext())
        {
            var ca = await sourceDb.CaCertificates.SingleAsync(c => c.Id == seeded.IntermediateId);
            (ca.AutoRenew, ca.Enabled, ca.Version) = (false, false, 3);
            var leaf = await sourceDb.IssuedCertificates.SingleAsync(c => c.Name == "good leaf");
            (leaf.AutoRenew, leaf.Enabled, leaf.Version, leaf.IsArchived, leaf.ArchivedAt) = (false, false, 2, true, archivedAt);
            await sourceDb.SaveChangesAsync();
        }

        int? target = null;
        if (asCaExport)
        {
            await using var destinationDb = _destination.CreateDbContext();
            var elsewhere = new TrustDomain { Name = "Elsewhere" };
            destinationDb.TrustDomains.Add(elsewhere);
            await destinationDb.SaveChangesAsync();
            target = elsewhere.Id;
        }
        var file = await Exporter().ExportAsync(
            new TreeExportScope(seeded.TrustDomainId, asCaExport ? seeded.IntermediateId : null), includeKeys: false, null);
        await Importer().ImportAsync(file.Bytes, null, target);

        await using var db = _destination.CreateDbContext();
        var arrivedCa = await db.CaCertificates.SingleAsync(c => c.Name == "Intermediate");
        (arrivedCa.AutoRenew, arrivedCa.Enabled, arrivedCa.Version).ShouldBe((false, false, 3));
        var arrived = await db.IssuedCertificates.SingleAsync(c => c.Name == "good leaf");
        (arrived.AutoRenew, arrived.Enabled, arrived.Version, arrived.IsArchived, arrived.ArchivedAt)
            .ShouldBe((false, false, 2, true, archivedAt));
        // The one nobody touched keeps the defaults.
        var untouched = await db.IssuedCertificates.SingleAsync(c => c.Name == "revoked leaf");
        (untouched.AutoRenew, untouched.Enabled).ShouldBe((true, true));
    }

    [Fact]
    public async Task Without_keys_the_file_holds_none_and_needs_no_key_right()
    {
        var seeded = await SeedAsync();
        var file = await Exporter(TestOperators.With(Permission.Operate))
            .ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);

        EntryNames(file.Bytes).ShouldNotContain(n => n.StartsWith("keys/"));
        var result = await Importer().ImportAsync(file.Bytes, null, null);
        result.KeyCount.ShouldBe(0);

        await using var db = _destination.CreateDbContext();
        (await db.CaCertificates.CountAsync(c => c.EncryptedPfxBytes != null)).ShouldBe(0);
        (await db.IssuedCertificates.CountAsync(c => c.EncryptedPfxBytes != null)).ShouldBe(0);
        await using var sourceDb = _source.CreateDbContext();
        (await sourceDb.AuditEvents.AnyAsync(e => e.Action == AuditActions.KeyExported)).ShouldBeFalse();
    }

    [Fact]
    public async Task Keys_need_the_right_to_export_keys_and_a_password_of_any_length()
    {
        var seeded = await SeedAsync();
        var scope = new TreeExportScope(seeded.TrustDomainId);

        await Should.ThrowAsync<OperatorAccessDeniedException>(() =>
            Exporter(TestOperators.With(Permission.Operate)).ExportAsync(scope, includeKeys: true, ExportPassword));
        (await Should.ThrowAsync<ArgumentException>(() => Exporter().ExportAsync(scope, includeKeys: true, "")))
            .Message.ShouldContain("Type a password");

        var file = await Exporter().ExportAsync(scope, includeKeys: true, "short");
        (await Importer().ImportAsync(file.Bytes, "short", null)).KeyCount.ShouldBe(4);
    }

    [Fact]
    public async Task The_key_files_are_not_readable_without_the_password()
    {
        var seeded = await SeedAsync();
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: true, ExportPassword);

        var (manifest, files) = TreeArchive.Read(file.Bytes);
        var keyFile = files[TreeArchive.KeyPath(seeded.RootThumbprint)];
        System.Text.Encoding.UTF8.GetString(keyFile).ShouldNotContain(StoredPassword);
        System.Text.Encoding.UTF8.GetString(files[TreeArchive.ManifestName]).ShouldNotContain(StoredPassword);
        TreeKeyEnvelope.Open(manifest.KeyProtection!, "not the export password").ShouldBeNull();
    }

    [Fact]
    public async Task A_wrong_password_imports_nothing()
    {
        var seeded = await SeedAsync();
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: true, ExportPassword);

        var refused = await Should.ThrowAsync<TreeImportRefusedException>(() =>
            Importer().ImportAsync(file.Bytes, "not the export password", null));
        refused.Message.ShouldContain("not the password");
        (await Should.ThrowAsync<TreeImportRefusedException>(() => Importer().ImportAsync(file.Bytes, null, null)))
            .Message.ShouldContain("Enter the password");

        await using var db = _destination.CreateDbContext();
        (await db.TrustDomains.AnyAsync()).ShouldBeFalse();
        (await db.CaCertificates.AnyAsync()).ShouldBeFalse();
    }

    [Fact]
    public async Task A_key_file_moved_to_another_certificate_imports_nothing()
    {
        var seeded = await SeedAsync();
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: true, ExportPassword);
        var (manifest, files) = TreeArchive.Read(file.Bytes);
        var swapped = files.ToDictionary(f => f.Key, f => f.Value);
        var other = manifest.Cas.First(c => c.Thumbprint != seeded.RootThumbprint).Thumbprint;
        swapped[TreeArchive.KeyPath(seeded.RootThumbprint)] = files[TreeArchive.KeyPath(other)];
        swapped.Remove(TreeArchive.ManifestName);

        var refused = await Should.ThrowAsync<TreeImportRefusedException>(() =>
            Importer().ImportAsync(TreeArchive.Write(manifest, swapped), ExportPassword, null));
        refused.Message.ShouldContain("was changed after the export");

        await using var db = _destination.CreateDbContext();
        (await db.CaCertificates.AnyAsync()).ShouldBeFalse();
    }

    [Fact]
    public async Task A_trust_domain_that_already_exists_is_refused()
    {
        var seeded = await SeedAsync();
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        await using (var db = _destination.CreateDbContext())
        {
            db.TrustDomains.Add(new TrustDomain { Name = "Lab" });
            await db.SaveChangesAsync();
        }

        var preview = await Importer().InspectAsync(file.Bytes, null);
        preview.CanImport.ShouldBeFalse();
        preview.Problems.ShouldContain(p => p.Contains("already exists here"));
        await Should.ThrowAsync<TreeImportRefusedException>(() => Importer().ImportAsync(file.Bytes, null, null));

        await using var after = _destination.CreateDbContext();
        (await after.CaCertificates.AnyAsync()).ShouldBeFalse();
    }

    [Fact]
    public async Task A_certificate_already_stored_is_refused_rather_than_merged()
    {
        var seeded = await SeedAsync();
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        await Importer().ImportAsync(file.Bytes, null, null);
        await using (var db = _destination.CreateDbContext())
        {
            (await db.TrustDomains.SingleAsync()).Name = "Renamed";
            await db.SaveChangesAsync();
        }

        var preview = await Importer().InspectAsync(file.Bytes, null);
        preview.Problems.ShouldContain(p => p.Contains("already stored here") && p.Contains("trust domain 'Renamed'"));
    }

    [Fact]
    public async Task A_ca_export_brings_its_issuers_as_certificates_only()
    {
        var seeded = await SeedAsync();
        var file = await Exporter().ExportAsync(
            new TreeExportScope(seeded.TrustDomainId, seeded.IntermediateId), includeKeys: true, ExportPassword);
        int targetId;
        await using (var db = _destination.CreateDbContext())
        {
            var target = new TrustDomain { Name = "Somewhere else" };
            db.TrustDomains.Add(target);
            db.CertificateProfiles.Add(new CertificateProfile { Name = "Lab client", CertificateType = CertificateType.EndEntityClient });
            await db.SaveChangesAsync();
            targetId = target.Id;
        }

        (await Importer().InspectAsync(file.Bytes, null)).Problems.ShouldContain(p => p.Contains("Choose the trust domain"));
        var preview = await Importer().InspectAsync(file.Bytes, targetId);
        preview.CanImport.ShouldBeTrue(string.Join(" ", preview.Problems));
        (preview.IsTrustDomain, preview.CaName, preview.CaCount, preview.IssuerCount, preview.KeyCount).ShouldBe((false, "Intermediate", 1, 1, 3));

        // A CA export that brings no new profile goes into an existing trust domain, which an operator may do without being an administrator.
        await Importer(TestOperators.With(Permission.Operate)).ImportAsync(file.Bytes, ExportPassword, targetId);

        await using var after = _destination.CreateDbContext();
        (await after.TrustDomains.CountAsync()).ShouldBe(1);
        var root = await after.CaCertificates.SingleAsync(c => c.ParentId == null);
        root.EncryptedPfxBytes.ShouldBeNull();
        root.TrustDomainId.ShouldBe(targetId);
        var intermediate = await after.CaCertificates.SingleAsync(c => c.ParentId == root.Id);
        intermediate.EncryptedPfxBytes.ShouldNotBeNull();
        (await after.IssuedCertificates.CountAsync(c => c.IssuingCaCertificateId == intermediate.Id)).ShouldBe(2);
    }

    [Fact]
    public async Task The_certificates_a_ca_had_before_it_was_signed_again_arrive_with_it()
    {
        var seeded = await SeedAsync();
        var signedAgain = await new CertificateIssuanceService(_source, TestOperators.Full, NullLogger<CertificateIssuanceService>.Instance)
            .ResignCertificateAsync(new CertificateResignRequest
            {
                ExistingCertificateId = seeded.IntermediateId, EntityType = "CaCertificate", PfxPassword = StoredPassword,
            });
        signedAgain.Success.ShouldBeTrue(signedAgain.Error);
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);

        await Importer().ImportAsync(file.Bytes, null, null);

        await using var source = _source.CreateDbContext();
        await using var after = _destination.CreateDbContext();
        var arrived = await after.SupersededCaCertificates.Include(s => s.CaCertificate).SingleAsync();
        arrived.SerialNumber.ShouldBe((await source.SupersededCaCertificates.SingleAsync()).SerialNumber);
        arrived.CaCertificate.SerialNumber.ShouldBe(signedAgain.SerialNumber);

        // One that is another CA's stops the import: revoking this CA would revoke it.
        var (manifest, files) = TreeArchive.Read(file.Bytes);
        manifest.Cas.Single(c => c.Name == "Root").SupersededCertificates = [arrived.X509CertificatePem];
        manifest.TrustDomain.Name = "Another";
        (await Importer().InspectAsync(TreeArchive.Write(manifest, files.Where(f => f.Key != TreeArchive.ManifestName)), null))
            .Problems.ShouldContain("An earlier certificate of CA 'Root' in the file is not that CA's.");
    }

    [Fact]
    public async Task A_ca_export_uses_an_issuer_that_is_already_in_the_trust_domain()
    {
        var seeded = await SeedAsync();
        var rootOnly = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        var (manifest, files) = TreeArchive.Read(rootOnly.Bytes);
        // The destination starts with the root alone, as if it had been imported there earlier.
        manifest.Cas.RemoveAll(c => c.Thumbprint != seeded.RootThumbprint);
        manifest.Certificates.Clear();
        manifest.Crls.Clear();
        manifest.Profiles.Clear();
        var result = await Importer().ImportAsync(
            TreeArchive.Write(manifest, files.Where(f => f.Key != TreeArchive.ManifestName)), null, null);

        var file = await Exporter().ExportAsync(
            new TreeExportScope(seeded.TrustDomainId, seeded.IntermediateId), includeKeys: false, null);
        await Importer().ImportAsync(file.Bytes, null, result.TrustDomainId);

        await using var db = _destination.CreateDbContext();
        var root = await db.CaCertificates.SingleAsync(c => c.ParentId == null);
        (await db.CaCertificates.SingleAsync(c => c.ParentId != null)).ParentId.ShouldBe(root.Id);
        (await db.CaCertificates.CountAsync()).ShouldBe(2);
    }

    [Fact]
    public async Task Creating_a_trust_domain_by_import_needs_an_administrator()
    {
        var seeded = await SeedAsync();
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);

        await Should.ThrowAsync<OperatorAccessDeniedException>(() =>
            Importer(TestOperators.With(Permission.Operate)).ImportAsync(file.Bytes, null, null));
    }

    [Fact]
    public async Task A_file_that_is_not_an_export_is_named_as_such()
    {
        (await Should.ThrowAsync<InvalidDataException>(() => Importer().InspectAsync([1, 2, 3, 4], null)))
            .Message.ShouldContain("not a zip file");

        using var stream = new MemoryStream();
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            using var entry = zip.CreateEntry("readme.txt").Open();
            entry.WriteByte(1);
        }
        (await Should.ThrowAsync<InvalidDataException>(() => Importer().InspectAsync(stream.ToArray(), null)))
            .Message.ShouldContain("not a Sigyll export");
    }

    [Fact]
    public async Task A_trust_domain_arrives_offering_the_profiles_it_offered()
    {
        var seeded = await SeedAsync();
        await using (var db = _source.CreateDbContext())
        {
            db.CertificateProfiles.AddRange(
                new CertificateProfile { Name = "Lab server", CertificateType = CertificateType.EndEntityServer },
                new CertificateProfile { Name = "Only at the source", CertificateType = CertificateType.EndEntityServer });
            await db.SaveChangesAsync();
            var offered = await db.CertificateProfiles.Where(p => p.Name != "Lab server").Select(p => p.Id).ToListAsync();
            await TrustDomainProfiles.SetAsync(db, seeded.TrustDomainId, offered);
            await db.SaveChangesAsync();
        }
        int bystanderId;
        await using (var db = _destination.CreateDbContext())
        {
            var bystander = new TrustDomain { Name = "Bystander" };
            db.TrustDomains.Add(bystander);
            db.CertificateProfiles.Add(new CertificateProfile { Name = "Lab server", CertificateType = CertificateType.EndEntityServer });
            await db.SaveChangesAsync();
            bystanderId = bystander.Id;
        }

        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        TreeArchive.Read(file.Bytes).Manifest.TrustDomain.CertificateProfiles.ShouldBe(["Lab client", "Only at the source"]);
        var result = await Importer().ImportAsync(file.Bytes, null, null);

        // The profile that is not here is left out and named; the one here that the trust domain did not offer stays out.
        result.Warnings.ShouldHaveSingleItem().ShouldContain("Only at the source");
        await using var after = _destination.CreateDbContext();
        (await OfferedNamesAsync(after, result.TrustDomainId)).ShouldBe(["Lab client"]);
        // The profile the import created is new here, so the trust domain that was already here offers it.
        (await OfferedNamesAsync(after, bystanderId)).ShouldBe(["Lab client", "Lab server"]);
        (await after.AuditEvents.SingleAsync(e => e.Action == AuditActions.TreeImported)).Detail!.ShouldContain("Only at the source");
    }

    [Fact]
    public async Task A_file_from_before_trust_domains_had_their_own_profiles_offers_every_profile()
    {
        var seeded = await SeedAsync();
        await using (var db = _destination.CreateDbContext())
        {
            db.CertificateProfiles.Add(new CertificateProfile { Name = "Already here", CertificateType = CertificateType.RootCa });
            await db.SaveChangesAsync();
        }
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        var (manifest, files) = TreeArchive.Read(file.Bytes);
        manifest.TrustDomain.CertificateProfiles = null;
        var old = TreeArchive.Write(manifest, files.Where(f => f.Key != TreeArchive.ManifestName));
        System.Text.Encoding.UTF8.GetString(TreeArchive.Read(old).Files[TreeArchive.ManifestName]).ShouldNotContain("certificateProfiles");

        var result = await Importer().ImportAsync(old, null, null);

        result.Warnings.ShouldBeEmpty();
        await using var after = _destination.CreateDbContext();
        (await OfferedNamesAsync(after, result.TrustDomainId)).ShouldBe(["Already here", "Lab client"]);
    }

    [Fact]
    public async Task A_trust_domain_that_offered_nothing_arrives_offering_nothing()
    {
        var seeded = await SeedAsync();
        await using (var db = _source.CreateDbContext())
        {
            await TrustDomainProfiles.SetAsync(db, seeded.TrustDomainId, []);
            await db.SaveChangesAsync();
        }

        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        var result = await Importer().ImportAsync(file.Bytes, null, null);

        await using var after = _destination.CreateDbContext();
        (await after.CertificateProfiles.CountAsync()).ShouldBe(1);
        (await OfferedNamesAsync(after, result.TrustDomainId)).ShouldBeEmpty();
    }

    [Fact]
    public async Task A_ca_arrives_with_the_addresses_it_publishes_at()
    {
        var seeded = await SeedAsync();
        await using (var db = _source.CreateDbContext())
        {
            var intermediate = await db.CaCertificates.SingleAsync(c => c.Id == seeded.IntermediateId);
            await CaAddresses.StoreAsync(db, intermediate,
            [
                new CaAddressEntry(CaAddressKind.Crl, "http://crl.example.test/crls/Intermediate.crl", true),
                new CaAddressEntry(CaAddressKind.Crl, "http://crl.example.test/CRL/old.crl", false),
                new CaAddressEntry(CaAddressKind.Certificate, "http://crl.example.test/certs/Intermediate.cer", true),
            ]);
        }

        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        await Importer().ImportAsync(file.Bytes, null, null);

        await using var after = _destination.CreateDbContext();
        var arrived = await after.CaCertificates.SingleAsync(c => c.ParentId != null);
        arrived.AddressesSetAt.ShouldNotBeNull();
        (await CaAddresses.OfAsync(after, arrived.Id)).Entries.ShouldBe(
        [
            new CaAddressEntry(CaAddressKind.Crl, "http://crl.example.test/crls/Intermediate.crl", true),
            new CaAddressEntry(CaAddressKind.Crl, "http://crl.example.test/CRL/old.crl", false),
            new CaAddressEntry(CaAddressKind.Certificate, "http://crl.example.test/certs/Intermediate.cer", true),
        ]);

        // The root's addresses were never set where it came from, so it gets its first ones where it lands.
        var root = await after.CaCertificates.SingleAsync(c => c.ParentId == null);
        root.AddressesSetAt.ShouldBeNull();
        (await CaAddresses.FillAllAsync(after)).ShouldBe(1);
        (await CaAddresses.OfAsync(after, root.Id)).Written(CaAddressKind.Crl).ShouldBe(["http://crl.example.test/crls/Root.crl"]);
    }

    [Fact]
    public async Task A_ca_arrives_with_its_hash_and_one_from_an_older_file_gets_it_at_the_next_start()
    {
        var seeded = await SeedAsync();
        await using (var db = _source.CreateDbContext())
        {
            (await db.CaCertificates.SingleAsync(c => c.Id == seeded.IntermediateId)).SignatureHash = "SHA512";
            await db.SaveChangesAsync();
        }
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        var (manifest, files) = TreeArchive.Read(file.Bytes);
        manifest.Cas.OrderBy(c => c.Name).Select(c => c.SignatureHash).ShouldBe(["SHA512", "SHA256"]);   // the root's follows its P-256 key

        // As a file from before the hash belonged to the CA has it, for the root alone.
        manifest.Cas.Single(c => c.Name == "Root").SignatureHash = null;
        await Importer().ImportAsync(TreeArchive.Write(manifest, files.Where(f => f.Key != TreeArchive.ManifestName)), null, null);

        await using var after = _destination.CreateDbContext();
        var root = await after.CaCertificates.SingleAsync(c => c.Name == "Root");
        var intermediate = await after.CaCertificates.SingleAsync(c => c.Name == "Intermediate");
        (intermediate.SignatureHash, intermediate.SignatureHashPending).ShouldBe(("SHA512", false));
        (root.SignatureHash, root.SignatureHashPending).ShouldBe((null, true));
        (await Sigyll.Common.Services.Signing.CaSignatureHash.FillAllAsync(after)).ShouldBe(1);
        (root.SignatureHash, root.SignatureHashPending).ShouldBe(("SHA256", false));   // the one client profile that came along said so
    }

    [Fact]
    public async Task A_profile_merged_here_since_leads_the_files_certificates_to_the_one_that_stayed()
    {
        var seeded = await SeedAsync();
        // Called something else here before it was merged: the id is what says it is the same one.
        var survivorId = await MergedHereAsync("Lab client, as it was called here", "Client");

        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        var result = await Importer().ImportAsync(file.Bytes, null, null);

        result.ProfilesCreated.ShouldBe(0);
        await using var after = _destination.CreateDbContext();
        (await after.CertificateProfiles.SingleAsync()).Id.ShouldBe(survivorId);
        (await after.IssuedCertificates.Select(c => c.ProfileId).Distinct().ToListAsync()).ShouldBe([survivorId]);
        (await OfferedNamesAsync(after, result.TrustDomainId)).ShouldBe(["Client"]);
    }

    [Fact]
    public async Task A_profile_that_only_shares_its_name_with_one_merged_here_arrives_as_a_new_one()
    {
        var seeded = await SeedAsync();
        var survivorId = await MergedHereAsync("Lab client", "Client", withTheFilesId: false);

        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        var result = await Importer().ImportAsync(file.Bytes, null, null);

        result.ProfilesCreated.ShouldBe(1);
        await using var after = _destination.CreateDbContext();
        var arrived = await after.CertificateProfiles.SingleAsync(p => p.Name == "Lab client");
        arrived.Id.ShouldNotBe(survivorId);
        (await after.IssuedCertificates.Select(c => c.ProfileId).Distinct().ToListAsync()).ShouldBe([arrived.Id]);
    }

    /// <summary>The file's trust domain offered both profiles; here they are one by now.</summary>
    [Fact]
    public async Task A_trust_domain_that_offered_two_profiles_merged_here_since_arrives_offering_the_one()
    {
        var seeded = await SeedAsync();
        await using (var db = _source.CreateDbContext())
        {
            // A new profile is offered by every trust domain, so the file's offers both.
            db.CertificateProfiles.Add(new CertificateProfile { Name = "Client", CertificateType = CertificateType.EndEntityClient });
            await db.SaveChangesAsync();
        }
        await MergedHereAsync("Lab client", "Client");

        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        TreeArchive.Read(file.Bytes).Manifest.TrustDomain.CertificateProfiles.ShouldBe(["Client", "Lab client"]);
        var result = await Importer().ImportAsync(file.Bytes, null, null);

        await using var after = _destination.CreateDbContext();
        (await OfferedNamesAsync(after, result.TrustDomainId)).ShouldBe(["Client"]);
    }

    /// <summary>
    /// The destination has a profile <paramref name="into"/> that <paramref name="from"/> was merged into; its row id.
    /// The merged one is the profile the file brings, by its public id, unless <paramref name="withTheFilesId"/> is false.
    /// </summary>
    private async Task<int> MergedHereAsync(string from, string into, bool withTheFilesId = true)
    {
        await using var db = _destination.CreateDbContext();
        var gone = new CertificateProfile { Name = from, CertificateType = CertificateType.EndEntityClient };
        if (withTheFilesId)
        {
            await using var source = _source.CreateDbContext();
            gone.PublicId = (await source.CertificateProfiles.SingleAsync(p => p.Name == "Lab client")).PublicId;
        }
        var stays = new CertificateProfile { Name = into, CertificateType = CertificateType.EndEntityClient };
        db.AddRange(gone, stays);
        await db.SaveChangesAsync();
        var merged = await new CertificateProfileMergeService(_destination, TestOperators.Full)
            .MergeAsync(gone.Id, stays.Id, addKeys: true, acceptValidity: false);
        merged.Merged.ShouldBeTrue(merged.Error);
        return stays.Id;
    }

    private static Task<List<string>> OfferedNamesAsync(SigyllDbContext db, int trustDomainId) =>
        TrustDomainProfiles.OfferedIn(db, trustDomainId).OrderBy(p => p.Name).Select(p => p.Name).ToListAsync();

    [Theory]
    [InlineData(null)]
    [InlineData("purpose")]
    public async Task A_trust_domain_takes_along_the_frameworks_it_adopted_with_their_settings(string? queryParameter)
    {
        var seeded = await SeedAsync(tefca: true, queryParameter);
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        var written = TreeArchive.Read(file.Bytes).Manifest.TrustDomain;
        written.Frameworks.ShouldNotBeNull().ShouldHaveSingleItem().Id.ShouldBe("tefca");
        written.UsesExchangePurposes.ShouldBeNull();

        var result = await Importer().ImportAsync(file.Bytes, null, null);

        result.Warnings.ShouldBeEmpty();
        await using var db = _destination.CreateDbContext();
        var adopted = await db.TrustDomainFrameworks.SingleAsync();
        (adopted.FrameworkId, adopted.AdoptedBy).ShouldBe(("tefca", "test"));
        (await AdoptedFrameworks.TefcaOfTrustDomainAsync(db, adopted.TrustDomainId))
            .ShouldNotBeNull().ExchangePurposeQueryParameter.ShouldBe(queryParameter);
    }

    [Fact]
    public async Task A_trust_domain_that_adopted_no_framework_imports_with_none()
    {
        var seeded = await SeedAsync();
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        TreeArchive.Read(file.Bytes).Manifest.TrustDomain.Frameworks.ShouldNotBeNull().ShouldBeEmpty();

        var result = await Importer().ImportAsync(file.Bytes, null, null);

        result.Warnings.ShouldBeEmpty();
        await using var db = _destination.CreateDbContext();
        (await db.TrustDomainFrameworks.AnyAsync()).ShouldBeFalse();
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(null, false)]
    public async Task A_file_from_before_trust_frameworks_adopts_TEFCA_only_when_it_says_names_may_carry_an_exchange_purpose(
        bool? usesExchangePurposes, bool adoptsTefca)
    {
        var older = await OlderFileAsync(trustDomain =>
        {
            trustDomain.Frameworks = null;
            trustDomain.UsesExchangePurposes = usesExchangePurposes;
        });

        var result = await Importer().ImportAsync(older, null, null);

        await using var db = _destination.CreateDbContext();
        (await db.TrustDomainFrameworks.Select(f => f.FrameworkId).ToListAsync()).ShouldBe(adoptsTefca ? ["tefca"] : []);
        // A file that says nothing either way cannot be told from one whose trust domain used exchange purposes, so the operator is told.
        if (usesExchangePurposes is null)
            result.Warnings.ShouldHaveSingleItem().ShouldContain("follows none");
        else
            result.Warnings.ShouldBeEmpty();
    }

    [Fact]
    public async Task A_file_that_names_a_framework_this_Sigyll_does_not_know_is_refused()
    {
        var newer = await OlderFileAsync(trustDomain => trustDomain.Frameworks!.Add(new ManifestFramework { Id = "from-a-newer-sigyll" }));

        (await Importer().InspectAsync(newer, null)).Problems.ShouldHaveSingleItem()
            .ShouldStartWith("The file's trust domain follows a framework this Sigyll does not know ('from-a-newer-sigyll')");
        await Should.ThrowAsync<TreeImportRefusedException>(() => Importer().ImportAsync(newer, null, null));

        await using var db = _destination.CreateDbContext();
        (await db.TrustDomains.AnyAsync()).ShouldBeFalse();
    }

    [Fact]
    public async Task A_file_with_framework_settings_the_framework_does_not_accept_is_refused()
    {
        var wrong = await OlderFileAsync(trustDomain => trustDomain.Frameworks =
        [
            new ManifestFramework
            {
                Id = "tefca",
                Settings = System.Text.Json.JsonDocument.Parse("""{"exchangePurposeQueryParameter":"a b"}""").RootElement.Clone(),
            },
        ]);

        (await Importer().InspectAsync(wrong, null)).Problems.ShouldHaveSingleItem()
            .ShouldStartWith("The file's settings for the TEFCA framework can't be used:");
    }

    /// <summary>An export of the seeded trust domain, with its manifest's trust domain changed as a file of another version would have it.</summary>
    private async Task<byte[]> OlderFileAsync(Action<ManifestTrustDomain> change)
    {
        var seeded = await SeedAsync();
        var file = await Exporter().ExportAsync(new TreeExportScope(seeded.TrustDomainId), includeKeys: false, null);
        var (manifest, files) = TreeArchive.Read(file.Bytes);
        change(manifest.TrustDomain);
        return TreeArchive.Write(manifest, files.Where(f => f.Key != TreeArchive.ManifestName));
    }

    private static List<string> EntryNames(byte[] zip)
    {
        using var archive = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read);
        return archive.Entries.Select(e => e.FullName).ToList();
    }

    private sealed record Seeded(int TrustDomainId, int IntermediateId, string RootThumbprint, string RevokedSerial);

    /// <summary>Lab: Root → Intermediate → two leaves (one revoked), a CRL on the intermediate, all with keys.</summary>
    private async Task<Seeded> SeedAsync(bool tefca = false, string? queryParameter = null)
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var rootCert = Ca("CN=Root", rootKey, null, null);
        using var intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var intermediateCert = Ca("CN=Intermediate", intermediateKey, rootCert, rootKey);

        await using var db = _source.CreateDbContext();
        var trustDomain = new TrustDomain
        {
            Name = "Lab",
            Description = "Lab hierarchy",
            CrlValidityDays = 3,
            ApiSoftwareP12 = true,
            ApiP12IncludesRoot = false,
            Frameworks = tefca
                ?
                [
                    new TrustDomainFramework
                    {
                        FrameworkId = TefcaFramework.FrameworkId, AdoptedBy = "an operator there",
                        Settings = TefcaFramework.Write(new Sigyll.Contracts.TefcaFrameworkSettings { ExchangePurposeQueryParameter = queryParameter }),
                    },
                ]
                : [],
            BaseUrls = [new TrustDomainBaseUrl { Url = "http://crl.example.test", SortOrder = 0, PublishingBasePath = "C:/publish/here" }]
        };
        var profile = new CertificateProfile { Name = "Lab client", CertificateType = CertificateType.EndEntityClient, ValidityDays = 90 };
        var root = CaRow(trustDomain, null, "Root", rootCert, rootKey);
        var intermediate = CaRow(trustDomain, root, "Intermediate", intermediateCert, intermediateKey);
        intermediate.Profile = profile;
        var good = LeafRow(intermediate, profile, "good leaf", intermediateCert, intermediateKey);
        var revoked = LeafRow(intermediate, profile, "revoked leaf", intermediateCert, intermediateKey);
        revoked.IsRevoked = true;
        revoked.RevokedAt = DateTime.UtcNow.AddDays(-1);
        revoked.RevocationReason = 1;
        db.AddRange(root, intermediate, good, revoked);
        db.Crls.Add(new Crl
        {
            CaCertificate = intermediate,
            CrlNumber = 41,
            ThisUpdate = DateTime.UtcNow.AddHours(-1),
            NextUpdate = DateTime.UtcNow.AddDays(3),
            SignatureAlgorithm = "SHA256withECDSA",
            RawBytes = [1, 2, 3],
            SignatureValid = true,
            Revocations = [new CertificateRevocation { RevokedCertSerialNumber = revoked.SerialNumber, RevocationDate = revoked.RevokedAt.Value, RevocationReason = 1 }]
        });
        // An earlier CRL that was replaced: history, which stays behind.
        db.Crls.Add(new Crl { CaCertificate = intermediate, CrlNumber = 40, RawBytes = [9], IsArchived = true });
        await db.SaveChangesAsync();
        return new Seeded(trustDomain.Id, intermediate.Id, root.Thumbprint, revoked.SerialNumber);
    }

    private static X509Certificate2 Ca(string subject, ECDsa key, X509Certificate2? issuer, ECDsa? issuerKey)
    {
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        var notBefore = DateTimeOffset.UtcNow.AddDays(-1);
        if (issuer == null)
            return request.CreateSelfSigned(notBefore, notBefore.AddYears(5));
        return request.Create(issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey!), notBefore,
            notBefore.AddYears(2), RandomNumberGenerator.GetBytes(12));
    }

    private static CaCertificate CaRow(TrustDomain trustDomain, CaCertificate? parent, string name, X509Certificate2 cert, ECDsa key)
    {
        using var withKey = cert.HasPrivateKey ? new X509Certificate2(cert) : cert.CopyWithPrivateKey(key);
        return new CaCertificate
        {
            TrustDomain = trustDomain,
            Parent = parent,
            Name = name,
            Subject = cert.Subject,
            X509CertificatePem = cert.ExportCertificatePem(),
            EncryptedPfxBytes = Pkcs12Writer.Write(withKey, StoredPassword),
            PfxPassword = StoredPassword,
            Thumbprint = cert.Thumbprint,
            SerialNumber = cert.SerialNumber,
            KeyAlgorithm = "ECDSA",
            KeySize = 256,
            NotBefore = cert.NotBefore.ToUniversalTime(),
            NotAfter = cert.NotAfter.ToUniversalTime()
        };
    }

    private static IssuedCertificate LeafRow(CaCertificate issuer, CertificateProfile profile, string name, X509Certificate2 issuerCert, ECDsa issuerKey)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        var notBefore = DateTimeOffset.UtcNow.AddDays(-1);
        using var cert = request.Create(issuerCert.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey), notBefore,
            notBefore.AddDays(90), RandomNumberGenerator.GetBytes(12));
        using var withKey = cert.CopyWithPrivateKey(key);
        return new IssuedCertificate
        {
            IssuingCaCertificate = issuer,
            Profile = profile,
            Name = name,
            Subject = cert.Subject,
            X509CertificatePem = cert.ExportCertificatePem(),
            EncryptedPfxBytes = Pkcs12Writer.Write(withKey, StoredPassword),
            PfxPassword = StoredPassword,
            Thumbprint = cert.Thumbprint,
            SerialNumber = cert.SerialNumber,
            KeyAlgorithm = "ECDSA",
            KeySize = 256,
            NotBefore = cert.NotBefore.ToUniversalTime(),
            NotAfter = cert.NotAfter.ToUniversalTime()
        };
    }
}
