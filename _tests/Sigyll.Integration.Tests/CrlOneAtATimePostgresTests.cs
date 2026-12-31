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
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Signing;

namespace Sigyll.Integration.Tests;

/// <summary>The CRLs of one CA are made one after the other, also when several are asked for at once.</summary>
[Collection(SigyllAppCollection.Name)]
public class CrlOneAtATimePostgresTests(SigyllApp app)
{
    private const string Password = "crl-turn-pw";

    [Fact]
    public async Task RevocationsAtTheSameTime_EachGetACrlNumberOfTheirOwn_AndTheLastCrlListsThemAll()
    {
        await app.WithServicesAsync(async services =>
        {
            var dbFactory = services.GetRequiredService<IDbContextFactory<SigyllDbContext>>();
            var (caId, issued) = await SeedAsync(dbFactory, certificates: 8);

            var results = await Task.WhenAll(issued.Select(id =>
                Task.Run(() => Management(services, dbFactory).RevokeAsync(id, "IssuedCertificate", 1))));

            results.ShouldAllBe(r => r.Success && r.Error == null);
            await using var db = await dbFactory.CreateDbContextAsync();
            var crls = await db.Crls.Where(c => c.CaCertificateId == caId).OrderBy(c => c.CrlNumber)
                .Select(c => new { c.CrlNumber, c.IsArchived, c.Revocations.Count }).ToListAsync();
            crls.Select(c => c.CrlNumber).ShouldBe(Enumerable.Range(1, 8).Select(n => (long)n));
            var current = crls.Where(c => !c.IsArchived).ShouldHaveSingleItem();
            (current.CrlNumber, current.Count).ShouldBe((8, 8));
            return true;
        });
    }

    [Fact]
    public async Task ACrlAnotherInstanceIsMaking_IsWaitedFor()
    {
        await app.WithServicesAsync(async services =>
        {
            var dbFactory = services.GetRequiredService<IDbContextFactory<SigyllDbContext>>();
            var (caId, _) = await SeedAsync(dbFactory, certificates: 0);
            await using var other = await dbFactory.CreateDbContextAsync();
            await other.Database.OpenConnectionAsync();
            await other.Database.ExecuteSqlAsync($"SELECT pg_advisory_lock(4411980, {caId})");

            var ours = Crls(dbFactory).GenerateCrlAsync(caId);
            await using (var watch = await dbFactory.CreateDbContextAsync())
                for (var i = 0; i < 100 && await watch.Database.SqlQuery<int>(
                         $"SELECT count(*)::int AS \"Value\" FROM pg_locks WHERE locktype = 'advisory' AND NOT granted").SingleAsync() == 0; i++)
                    await Task.Delay(50);
            ours.IsCompleted.ShouldBeFalse();
            (await other.Crls.CountAsync(c => c.CaCertificateId == caId)).ShouldBe(0);

            await other.Database.ExecuteSqlAsync($"SELECT pg_advisory_unlock(4411980, {caId})");
            (await ours).CrlNumber.ShouldBe(1);
            // Nothing is left locked on the pooled connection.
            (await Crls(dbFactory).GenerateCrlAsync(caId)).CrlNumber.ShouldBe(2);
            return true;
        });
    }

    [Fact]
    public async Task ACrlAnotherInstanceNeverFinishes_IsGivenUp_AndTheJobGoesOn()
    {
        await app.WithServicesAsync(async services =>
        {
            var dbFactory = services.GetRequiredService<IDbContextFactory<SigyllDbContext>>();
            var (caId, issued) = await SeedAsync(dbFactory, certificates: 1);
            (await Crls(dbFactory).GenerateCrlAsync(caId)).CrlNumber.ShouldBe(1);
            var (laterCaId, _) = await SeedAsync(dbFactory, certificates: 0);
            var wait = CrlTurn.OtherInstance;
            CrlTurn.OtherInstance = TimeSpan.FromSeconds(1);
            try
            {
                await using (var other = await dbFactory.CreateDbContextAsync())
                {
                    await other.Database.OpenConnectionAsync();
                    await other.Database.ExecuteSqlAsync($"SELECT pg_advisory_lock(4411980, {caId})");

                    // The revocation stands, and whoever asked for it is told that its CRL does not.
                    var revoked = await Management(services, dbFactory).RevokeAsync(issued[0], "IssuedCertificate", 1);
                    revoked.Success.ShouldBeTrue();
                    revoked.Error.ShouldNotBeNull().ShouldContain("Another Sigyll instance");

                    await new CrlAutoRenewalJob(dbFactory, Operator(), Crls(dbFactory), NullLogger<CrlAutoRenewalJob>.Instance)
                        .ExecuteAsync(CancellationToken.None);
                    (await other.Crls.CountAsync(c => c.CaCertificateId == laterCaId)).ShouldBe(1);
                    await other.Database.ExecuteSqlAsync($"SELECT pg_advisory_unlock(4411980, {caId})");
                }

                var made = await Crls(dbFactory).GenerateCrlAsync(caId);
                (made.CrlNumber, made.RevokedCount).ShouldBe((2, 1));
            }
            finally
            {
                CrlTurn.OtherInstance = wait;
            }
            return true;
        });
    }

    [Fact]
    public async Task ARevocationIsSeenThrough_WhenWhoeverAskedForItStopsWaiting()
    {
        await app.WithServicesAsync(async services =>
        {
            var dbFactory = services.GetRequiredService<IDbContextFactory<SigyllDbContext>>();
            var (caId, issued) = await SeedAsync(dbFactory, certificates: 1);
            await using var other = await dbFactory.CreateDbContextAsync();
            var certificate = await other.IssuedCertificates.SingleAsync(c => c.Id == issued[0]);
            (certificate.IssuedThroughRa, certificate.ApiClientId) = (true, "api-client");
            await other.SaveChangesAsync();
            await other.Database.OpenConnectionAsync();
            await other.Database.ExecuteSqlAsync($"SELECT pg_advisory_lock(4411980, {caId})");

            using var asking = new CancellationTokenSource();
            var revoking = Management(services, dbFactory).RevokeForClientAsync(
                certificate.SerialNumber, 1, "api-client", "api-client", "api-client", asking.Token);
            for (var i = 0; i < 100 && !await other.IssuedCertificates.AnyAsync(c => c.Id == issued[0] && c.IsRevoked); i++)
                await Task.Delay(50);
            await asking.CancelAsync();
            await other.Database.ExecuteSqlAsync($"SELECT pg_advisory_unlock(4411980, {caId})");

            var revoked = await revoking;
            (revoked.Success, revoked.CrlError).ShouldBe((true, null));
            (await other.CertificateRevocations.CountAsync(r => r.Crl.CaCertificateId == caId)).ShouldBe(1);
            return true;
        });
    }

    private static OperatorContext Operator()
    {
        var context = new OperatorContext();
        context.RunAs(OperatorIdentity.System("test", Enum.GetValues<Permission>()));
        return context;
    }

    private static CrlGenerationService Crls(IDbContextFactory<SigyllDbContext> dbFactory) =>
        new(dbFactory, Operator(), NullLogger<CrlGenerationService>.Instance, new LocalSigningProvider());

    private static CertificateManagementService Management(IServiceProvider services, IDbContextFactory<SigyllDbContext> dbFactory) =>
        new(dbFactory, Operator(), NullLogger<CertificateManagementService>.Instance,
            services.GetRequiredService<ChainValidationService>(), Crls(dbFactory));

    private static async Task<(int CaId, List<int> Issued)> SeedAsync(IDbContextFactory<SigyllDbContext> dbFactory, int certificates)
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=CRL Root", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        using var root = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));

        await using var db = await dbFactory.CreateDbContextAsync();
        var ca = new CaCertificate
        {
            TrustDomain = new TrustDomain { Name = $"CRL {Guid.NewGuid():N}" }, Name = "CRL Root", Subject = root.Subject,
            X509CertificatePem = root.ExportCertificatePem(), EncryptedPfxBytes = root.Export(X509ContentType.Pkcs12, Password), PfxPassword = Password,
            Thumbprint = root.Thumbprint, SerialNumber = root.SerialNumber, KeyAlgorithm = "ECDSA", KeySize = 256,
            NotBefore = root.NotBefore.ToUniversalTime(), NotAfter = root.NotAfter.ToUniversalTime(),
        };
        var issued = Enumerable.Range(0, certificates).Select(i =>
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var certificate = new CertificateRequest($"CN=leaf {i}", key, HashAlgorithmName.SHA256)
                .Create(root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), RandomNumberGenerator.GetBytes(12));
            return new IssuedCertificate
            {
                IssuingCaCertificate = ca, Name = $"leaf {i}", Subject = certificate.Subject, X509CertificatePem = certificate.ExportCertificatePem(),
                Thumbprint = certificate.Thumbprint, SerialNumber = certificate.SerialNumber, KeyAlgorithm = "ECDSA", KeySize = 256,
                NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
            };
        }).ToList();
        db.CaCertificates.Add(ca);
        db.IssuedCertificates.AddRange(issued);
        await db.SaveChangesAsync();
        return (ca.Id, issued.ConvertAll(c => c.Id));
    }
}
