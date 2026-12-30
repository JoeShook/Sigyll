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
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Publishing;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The RA API on PostgreSQL: a certificate asked for over either endpoint carries its issuing CA's CRL and issuer
/// addresses, the same ones an operator's certificate gets, and none goes out while the CA has no address. The CA's
/// addresses are rows of their own, set once and changed only by an operator.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class IssuanceRulesPostgresTests(SigyllApp app)
{
    private const string Password = "issuance-rules-pw";

    [Fact]
    public async Task TheRaApi_WritesTheCasAddresses_AsAnOperatorsCertificateHasThem()
    {
        var tag = Guid.NewGuid().ToString("N")[..8];
        string trustDomainName = $"Rules {tag}", rootName = $"Rules Root {tag}", clientName = $"Rules Client {tag}";
        int trustDomainId = 0, rootId = 0, clientProfileId = 0;
        string operatorPem = "", trustDomainPublicId = "", clientProfilePublicId = "";

        await WithServicesAsync(async (dbFactory, operatorContext) =>
        {
            var issuance = new CertificateIssuanceService(dbFactory, operatorContext, NullLogger<CertificateIssuanceService>.Instance);
            await using var db = await dbFactory.CreateDbContextAsync();
            var rootProfile = Profile(rootName, CertificateType.RootCa);
            var clientProfile = Profile(clientName, CertificateType.EndEntityClient);
            (clientProfile.IncludeCdp, clientProfile.IncludeAia, clientProfile.ExtendedKeyUsageOids) = (true, true, "1.3.6.1.5.5.7.3.2");
            db.CertificateProfiles.AddRange(rootProfile, clientProfile);
            var trustDomain = new TrustDomain { Name = trustDomainName };
            db.TrustDomains.Add(trustDomain);
            await db.SaveChangesAsync();
            (trustDomainId, clientProfileId) = (trustDomain.Id, clientProfile.Id);
            (trustDomainPublicId, clientProfilePublicId) = (trustDomain.PublicId, clientProfile.PublicId);

            var root = await issuance.IssueCertificateAsync(new CertificateIssuanceRequest
            {
                ProfileId = rootProfile.Id, TrustDomainId = trustDomainId, SubjectDn = $"CN={rootName}", CertificateName = rootName,
                PfxPassword = Password,
            });
            root.Success.ShouldBeTrue(root.Error);
            rootId = root.EntityId!.Value;
        });

        using var ra = app.RaClient();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=rules.example.test", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        List<ApiSanEntry> sans = [new() { Type = "Uri", Value = "https://rules.example.test/fhir" }];
        var reviewed = new IssuanceApiRequest
        {
            CsrPem = csr, ProfileId = clientProfilePublicId, TrustDomainId = trustDomainPublicId, Route = IssuanceApiRoutes.Request, RequesterRef = "tester",
            RaApprovalRef = "approved in a test", ApprovedSubject = "CN=rules.example.test", AuthorizedExchangePurposes = [], RequestedSans = sans,
        };
        var forClient = new ClientIssuanceApiRequest
        {
            CsrPem = csr, ProfileId = clientProfilePublicId, TrustDomainId = trustDomainPublicId, ClientId = "client-1", ClientRef = "client-1", AuthorizedExchangePurposes = [],
            RequestedSans = sans,
        };

        // No base URL yet, so the CA could be given no address: neither endpoint issues.
        var early = await ra.PostAsJsonAsync("/api/ra/issue", reviewed);
        early.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await early.Content.ReadFromJsonAsync<IssuanceApiResult>())!.Error!.ShouldContain($"CA '{rootName}' has no CRL address to write into certificates");
        var earlyForClient = await ra.PostAsJsonAsync("/api/ra/issue-for-client", forClient);
        earlyForClient.StatusCode.ShouldBe(HttpStatusCode.BadRequest);

        await WithServicesAsync(async (dbFactory, operatorContext) =>
        {
            await using (var db = await dbFactory.CreateDbContextAsync())
            {
                db.TrustDomainBaseUrls.Add(new TrustDomainBaseUrl { TrustDomainId = trustDomainId, Url = "http://pki.rules.example.test" });
                await db.SaveChangesAsync();
            }

            var byOperator = await new CertificateIssuanceService(dbFactory, operatorContext, NullLogger<CertificateIssuanceService>.Instance)
                .IssueCertificateAsync(new CertificateIssuanceRequest
                {
                    IssuingCaCertificateId = rootId, ProfileId = clientProfileId, TrustDomainId = trustDomainId,
                    SubjectDn = "CN=by an operator", SubjectAltNames = [new SanEntry(SanType.Uri, "https://rules.example.test/fhir")],
                    PfxPassword = Password,
                });
            byOperator.Success.ShouldBeTrue(byOperator.Error);
            await using var read = await dbFactory.CreateDbContextAsync();
            operatorPem = (await read.IssuedCertificates.SingleAsync(c => c.Id == byOperator.EntityId)).X509CertificatePem;
        });

        var issued = await ra.PostAsJsonAsync("/api/ra/issue", reviewed);
        issued.StatusCode.ShouldBe(HttpStatusCode.OK, await issued.Content.ReadAsStringAsync());
        var issuedForClient = await ra.PostAsJsonAsync("/api/ra/issue-for-client", forClient);
        issuedForClient.StatusCode.ShouldBe(HttpStatusCode.OK, await issuedForClient.Content.ReadAsStringAsync());

        using var fromOperator = X509Certificate2.CreateFromPem(operatorPem);
        using var fromRa = X509Certificate2.CreateFromPem((await issued.Content.ReadFromJsonAsync<IssuanceApiResult>())!.CertificatePem!);
        using var fromClient = X509Certificate2.CreateFromPem((await issuedForClient.Content.ReadFromJsonAsync<ClientIssuanceApiResult>())!.CertificatePem!);

        var crl = $"http://pki.rules.example.test/crls/{Uri.EscapeDataString(rootName)}.crl";
        var issuer = $"http://pki.rules.example.test/certs/{Uri.EscapeDataString(rootName)}.cer";
        foreach (var certificate in new[] { fromOperator, fromRa, fromClient })
        {
            Encoding.ASCII.GetString(certificate.Extensions["2.5.29.31"].ShouldNotBeNull().RawData).ShouldContain(crl);
            Encoding.ASCII.GetString(certificate.Extensions["1.3.6.1.5.5.7.1.1"].ShouldNotBeNull().RawData).ShouldContain(issuer);
            foreach (var oid in new[] { "2.5.29.19", "2.5.29.15", "2.5.29.37", "2.5.29.31", "1.3.6.1.5.5.7.1.1" })
                certificate.Extensions[oid].ShouldNotBeNull().RawData.ShouldBe(fromOperator.Extensions[oid]!.RawData);
        }

        // The read-only report finds nothing wrong with any of them.
        await WithServicesAsync(async (dbFactory, operatorContext) =>
        {
            var report = await new ProfileConformanceReportService(dbFactory, operatorContext).FindMismatchesAsync();
            report.Mismatches.ShouldNotContain(m => m.TrustDomainId == trustDomainId);
        });

        // The CA got its addresses once, the first time one was needed after it could have any, and that is recorded.
        await WithServicesAsync(async (dbFactory, operatorContext) =>
        {
            await using var db = await dbFactory.CreateDbContextAsync();
            var first = await CaAddresses.OfAsync(db, rootId);
            first.Entries.ShouldBe(
            [
                new CaAddressEntry(CaAddressKind.Crl, crl, true), new CaAddressEntry(CaAddressKind.Certificate, issuer, true),
            ]);
            (await db.CaCertificates.SingleAsync(c => c.Id == rootId)).AddressesSetAt.ShouldNotBeNull();
            var set = await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.CaAddressesSet && e.EntityId == rootId);
            (set.Actor, set.ActorIsSystem).ShouldBe((CaAddresses.FillActor.Name, true));
            // Asked again, it is left as it is.
            (await CaAddresses.EnsureFilledAsync(db, await db.CaCertificates.SingleAsync(c => c.Id == rootId))).ShouldBeFalse();
            (await db.AuditEvents.CountAsync(e => e.Action == AuditActions.CaAddressesSet && e.EntityId == rootId)).ShouldBe(1);

            // An operator moves the written CRL address and keeps the first one published.
            var addresses = new CaAddressService(dbFactory, operatorContext, new AuditTrail(dbFactory, operatorContext),
                NullLogger<CaAddressService>.Instance);
            var moved = $"http://pki.rules.example.test/lists/{tag}.crl";
            var saved = await addresses.SaveAsync(rootId,
            [
                new CaAddressEntry(CaAddressKind.Crl, moved, true), new CaAddressEntry(CaAddressKind.Crl, crl, false),
                new CaAddressEntry(CaAddressKind.Certificate, issuer, true),
            ]);
            saved.Saved.ShouldBeTrue(saved.Error);
            (await db.AuditEvents.CountAsync(e => e.Action == AuditActions.CaAddressesChanged && e.EntityId == rootId)).ShouldBe(1);

            var view = (await addresses.GetAsync(rootId)).ShouldNotBeNull();
            view.Written(CaAddressKind.Crl).Select(a => (a.Url, a.InUse)).ShouldBe([(moved, false)]);
            view.Also(CaAddressKind.Crl).Select(a => (a.Url, a.InUse)).ShouldBe([(crl, true)]);

            // The three certificates issued before the move now name another CRL address than the CA writes.
            var check = await addresses.FindMismatchesAsync();
            var found = check.Mismatches.Where(m => m.TrustDomainId == trustDomainId).ToList();
            found.Count.ShouldBe(3);
            found.ShouldAllBe(m => !m.IsCa && m.NamesCrl.Single() == crl && m.CaWritesCrl.Single() == moved);

            // The same address twice for one file is refused by the rule, and by the table underneath it.
            (await addresses.SaveAsync(rootId, [new CaAddressEntry(CaAddressKind.Crl, crl, true), new CaAddressEntry(CaAddressKind.Crl, crl, false)]))
                .Error!.ShouldContain("is listed twice");
            db.CaPublishedAddresses.Add(new CaPublishedAddress { CaCertificateId = rootId, Kind = CaAddressKind.Crl, Url = moved, IsWritten = false });
            await Should.ThrowAsync<DbUpdateException>(() => db.SaveChangesAsync());
        });
    }

    private Task WithServicesAsync(Func<IDbContextFactory<SigyllDbContext>, IOperatorContext, Task> work) =>
        app.WithServicesAsync(async services =>
        {
            var operatorContext = new OperatorContext();
            operatorContext.RunAs(OperatorIdentity.System("test", Enum.GetValues<Permission>()));
            await work(services.GetRequiredService<IDbContextFactory<SigyllDbContext>>(), operatorContext);
            return true;
        });

    private static CertificateProfile Profile(string name, CertificateType type) => new()
    {
        Name = name,
        CertificateType = type,
        KeyAlgorithm = "ECDSA",
        KeySize = 256,
        EcdsaCurve = "nistP256",
        ValidityDays = 365,
        IsBasicConstraintsCa = type == CertificateType.RootCa,
        KeyUsageFlags = (int)(type == CertificateType.RootCa
            ? X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign
            : X509KeyUsageFlags.DigitalSignature),
    };
}
