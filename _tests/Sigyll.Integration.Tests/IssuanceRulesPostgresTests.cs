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
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The RA API on PostgreSQL: a certificate asked for over either endpoint carries the CRL and issuer addresses its
/// profile includes, the same ones an operator's certificate gets, and none goes out when they cannot be built.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class IssuanceRulesPostgresTests(SigyllApp app)
{
    private const string Password = "issuance-rules-pw";

    [Fact]
    public async Task TheRaApi_WritesTheAddressesTheProfileIncludes_AsAnOperatorsCertificateHasThem()
    {
        var tag = Guid.NewGuid().ToString("N")[..8];
        string trustDomainName = $"Rules {tag}", rootName = $"Rules Root {tag}", clientName = $"Rules Client {tag}";
        int trustDomainId = 0, rootId = 0, clientProfileId = 0;
        string operatorPem = "";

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
            CsrPem = csr, ProfileName = clientName, TrustDomainName = trustDomainName, RequesterRef = "tester",
            RaApprovalRef = "approved in a test", RequestedSans = sans,
        };
        var forClient = new ClientIssuanceApiRequest
        {
            CsrPem = csr, ProfileName = clientName, TrustDomainName = trustDomainName, ClientRef = "client-1", RequestedSans = sans,
        };

        // No base URL yet: the addresses cannot be built, so neither endpoint issues.
        var early = await ra.PostAsJsonAsync("/api/ra/issue", reviewed);
        early.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await early.Content.ReadFromJsonAsync<IssuanceApiResult>())!.Error!.ShouldContain($"trust domain '{trustDomainName}' has none");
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
