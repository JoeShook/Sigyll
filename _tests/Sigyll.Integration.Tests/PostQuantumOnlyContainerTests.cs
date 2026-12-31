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
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Tests;
using Testcontainers.PostgreSql;

namespace Sigyll.Integration.Tests;

/// <summary>
/// <c>Tls:PostQuantumOnly</c> on Linux, where it takes effect, through Sigyll's own start-up; and what a second
/// start of the same Sigyll does and does not do again.
/// </summary>
public class PostQuantumOnlyContainerTests
{
    private sealed class Contexts(string connectionString) : IDbContextFactory<SigyllDbContext>
    {
        public SigyllDbContext CreateDbContext() =>
            new(new DbContextOptionsBuilder<SigyllDbContext>().UseNpgsql(connectionString).Options);
    }

    [Fact]
    public async Task WithOpenSsl35_SigyllStarts_AndASecondStart_NeitherFillsHashesAgainNorBringsBackAMergedPreset()
    {
        await using var postgres = new PostgreSqlBuilder("postgres:18.7").WithDatabase("sigil").Build();
        await postgres.StartAsync();
        var appDatabase = await FlywaySchema.CreateAppRoleAsync(postgres.GetConnectionString(), "sigil");
        await FlywaySchema.ApplyAsync(postgres.GetConnectionString(), "sigil");
        var contexts = new Contexts(postgres.GetConnectionString());
        await using var sigyll = LinuxContainer.Create(LinuxContainer.OpenSsl35, "Sigyll.dll", "SigyllDb", appDatabase,
            ("KeyProtection__MasterKey", Convert.ToBase64String(new byte[32])),
            ("Tls__PostQuantumOnly", "true"));

        (await LinuxContainer.RunAsync(sigyll)).ShouldContain("Application started.");
        using (var browser = LinuxContainer.Browser(sigyll))
            (await Browser.GetAsync(browser, "/Account/Login")).Status.ShouldBe(HttpStatusCode.OK);

        // A CA from before the hash was its own, and a preset merged into another.
        const string Gone = "UDAP Client (ML-DSA-87)";
        string goneId;
        await using (var db = contexts.CreateDbContext())
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            var request = new CertificateRequest("CN=Old Root", key, HashAlgorithmName.SHA384);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));
            db.CaCertificates.Add(new CaCertificate
            {
                TrustDomain = new TrustDomain { Name = "Old" }, Name = "Old Root", Subject = cert.Subject,
                X509CertificatePem = cert.ExportCertificatePem(), Thumbprint = cert.Thumbprint, SerialNumber = cert.SerialNumber,
                KeyAlgorithm = "ECDSA", KeySize = 384, SignatureHashPending = true,
                NotBefore = cert.NotBefore.ToUniversalTime(), NotAfter = cert.NotAfter.ToUniversalTime(),
            });
            await db.SaveChangesAsync();
            var gone = await db.CertificateProfiles.SingleAsync(p => p.Name == Gone);
            var from = gone.Id;
            goneId = gone.PublicId;
            var into = (await db.CertificateProfiles.SingleAsync(p => p.Name == "UDAP Client")).Id;
            var admin = new OperatorContext();
            admin.RunAs(OperatorIdentity.System("test", Enum.GetValues<Permission>()));
            var merged = await new CertificateProfileMergeService(contexts, admin).MergeAsync(from, into, addKeys: true, acceptValidity: true);
            merged.Merged.ShouldBeTrue(merged.Error);
        }

        for (var start = 2; start <= 3; start++)
        {
            await sigyll.StopAsync();
            (await LinuxContainer.RunAsync(sigyll)).ShouldContain("Application started.");

            await using var db = contexts.CreateDbContext();
            (await db.CaCertificates.SingleAsync()).SignatureHashPending.ShouldBeFalse();
            (await db.AuditEvents.CountAsync(e => e.Action == AuditActions.CaSignatureHashSet)).ShouldBe(1, $"after start {start}");
            (await db.CertificateProfiles.AnyAsync(p => p.Name == Gone)).ShouldBeFalse($"after start {start}");
            (await CertificateProfileNames.FindAsync(db, goneId)).ShouldNotBeNull().Name.ShouldBe("UDAP Client");
        }
    }

    [Fact]
    public async Task WithOlderOpenSsl_SigyllDoesNotStart_AndSaysWhatItNeeds()
    {
        await using var sigyll = LinuxContainer.Create(LinuxContainer.OpenSsl30, "Sigyll.dll", "SigyllDb", "Host=localhost;Port=1;Database=none",
            ("Tls__PostQuantumOnly", "true"));

        var log = await LinuxContainer.RunAsync(sigyll);

        log.ShouldContain("Tls:PostQuantumOnly is on, but this process still offers classical groups");
        log.ShouldContain("It needs OpenSSL 3.5 or newer");
        log.ShouldNotContain("Application started.");
    }
}
