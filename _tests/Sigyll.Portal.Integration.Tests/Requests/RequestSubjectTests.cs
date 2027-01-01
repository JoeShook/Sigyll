#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Integration.Tests.Acme;
using Sigyll.Portal.Services;
using Sigyll.Tests;
using CertificateRequest = Sigyll.Portal.Data.Entities.CertificateRequest;
using Pkcs10Request = System.Security.Cryptography.X509Certificates.CertificateRequest;

namespace Sigyll.Portal.Integration.Tests.Requests;

/// <summary>
/// The subject of a requested certificate is the one in the CSR that is stored: that is what a reviewer is shown,
/// what the CA is told was approved, and what decides whether a person must look at all.
/// </summary>
[Collection(PortalAppCollection.Name)]
public sealed class RequestSubjectTests : IAsyncLifetime
{
    private const string Host = "app.example.test";

    private readonly PortalApp _app;
    private readonly FakeCa _ca = new() { Catalog = CatalogueCa.Catalog };
    private readonly FakeWeb _web = new();
    private readonly WebApplicationFactory<Program> _portal;
    private string _requesterId = null!, _requesterEmail = null!;

    public RequestSubjectTests(PortalApp app)
    {
        _app = app;
        _portal = app.Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.AddHttpClient<CaApiClient>().ConfigurePrimaryHttpMessageHandler(() => _ca);
            services.AddHttpClient("dv").ConfigurePrimaryHttpMessageHandler(() => _web);
        }));
        _ = _portal.Server;
    }

    public async Task InitializeAsync()
    {
        _requesterEmail = $"user-{Guid.NewGuid():N}@example.test";
        await _app.CreateUserAsync(_requesterEmail);
        _requesterId = (await _app.FindUserAsync(_requesterEmail))!.Id;
    }

    /// <summary>The staff queue is shared with the other tests: nothing is left waiting in it.</summary>
    public async Task DisposeAsync()
    {
        await WithAsync<PortalDbContext, int>(db => db.CertificateRequests.Where(r => r.RequesterId == _requesterId).ExecuteDeleteAsync());
        await _portal.DisposeAsync();
    }

    private async Task<T> WithAsync<TService, T>(Func<TService, Task<T>> work) where TService : notnull
    {
        using var scope = _portal.Services.CreateScope();
        return await work(scope.ServiceProvider.GetRequiredService<TService>());
    }

    private static string Csr(string? subject) =>
        PemEncoding.WriteString("CERTIFICATE REQUEST", TestAcmeClient.Csr([Host], subject));

    private async Task<CertificateRequest> SubmitAsync(string csr, string profileId = CatalogueCa.ServerId, string type = "Dns", string name = Host)
    {
        var sent = await WithAsync<RequestWorkflowService, CertificateRequest>(workflow => workflow.SubmitAsync(
            _requesterId, null, CatalogueCa.TrustDomainId, profileId, [new ApiSanEntry { Type = type, Value = name }], csr));
        return await WithAsync<PortalDbContext, CertificateRequest>(db => db.CertificateRequests.AsNoTracking()
            .Include(r => r.Challenges).SingleAsync(r => r.Id == sent.Id));
    }

    private Task<CertificateRequest> SubmitClientAsync(string csr) =>
        SubmitAsync(csr, CatalogueCa.UdapClientId, "Uri", "https://app.example.test/fhir");

    private Task<CertificateRequest> ApproveAsync(int id) =>
        WithAsync<RequestWorkflowService, CertificateRequest>(async workflow => await workflow.ApproveAsync(await _app.StaffAsync("ra-user"), id, "Looks right."));

    private Task<CertificateRequest> VerifyAsync(CertificateRequest request)
    {
        foreach (var challenge in request.Challenges)
            _web.Serve(challenge.Identifier, $"/{DomainValidationService.WellKnownPath}/{challenge.Token}", challenge.KeyAuthorization);
        return WithAsync<RequestWorkflowService, CertificateRequest>(workflow => workflow.VerifyAndIssueAsync(request.Id, _requesterId));
    }

    [Theory]
    [InlineData("CN=app, O=Some Bank")]
    [InlineData("CN=app, O=\"Clinic, Inc.\", C=US")]
    [InlineData("O=Clinic")]
    [InlineData("")]
    public async Task TheSubjectStored_IsTheStoredCsrs_AndTheOneTheReviewerSees(string subject)
    {
        // What a page read earlier, from another CSR, has no way in.
        typeof(RequestWorkflowService).GetMethod(nameof(RequestWorkflowService.SubmitAsync))!.GetParameters().Select(p => p.Name)
            .ShouldBe(["requesterId", "organizationId", "trustDomainId", "profileId", "sans", "csrPem", "ct"]);

        var stored = await SubmitClientAsync(Csr(subject));

        stored.SubjectDn.ShouldBe(CertificateRequestSubject(stored.CsrPem));
        stored.SubjectDn.ShouldBe(subject);

        var staff = $"ra-{Guid.NewGuid():N}@example.test";
        var key = await _app.CreateUserAsync(staff, authenticator: true, roles: "RA");
        using var reviewer = Client();
        var page = await Browser.SubmitAsync(reviewer, "/Account/Login", "login",
            new Dictionary<string, string> { ["Input.Email"] = staff, ["Input.Password"] = PortalApp.Password });
        await Browser.SubmitAsync(reviewer, page.PathAndQuery, "login-with-2fa",
            new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(key!) });
        var queue = (await Browser.GetAsync(reviewer, "/ra/queue")).Html;
        var start = queue.IndexOf($"aria-label=\"Request {stored.Id}\"", StringComparison.Ordinal);
        start.ShouldBeGreaterThan(0, "the request is not in the queue");
        System.Net.WebUtility.HtmlDecode(queue[start..queue.IndexOf("</section>", start, StringComparison.Ordinal)])
            .ShouldContain($"<h2>{(subject.Length == 0 ? "(no subject)" : subject)}</h2>");
    }

    private HttpClient Client() => _portal.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = true, HandleCookies = true,
    });

    private async Task<HttpClient> RequesterAsync()
    {
        var browser = Client();
        await Browser.SubmitAsync(browser, "/Account/Login", "login",
            new Dictionary<string, string> { ["Input.Email"] = _requesterEmail, ["Input.Password"] = PortalApp.Password });
        return browser;
    }

    [Fact]
    public async Task ARequestWithoutASubject_SaysSo_OnEveryPageOfTheRequester()
    {
        var waiting = await SubmitClientAsync(Csr(""));
        var issued = await ApproveAsync((await SubmitClientAsync(Csr(""))).Id);
        issued.Status.ShouldBe(RequestStatus.Issued, issued.FailureReason);
        using var requester = await RequesterAsync();

        (await Browser.GetAsync(requester, $"/requests/{waiting.Id}")).Html.ShouldContain("<strong>Subject:</strong> (no subject)</div>");
        // In the list and on the home page the subject is what the row is called, and the home page's link to it.
        Count((await Browser.GetAsync(requester, "/requests")).Html, "(no subject)").ShouldBe(2);
        var home = (await Browser.GetAsync(requester, "/")).Html;
        foreach (var id in new[] { waiting.Id, issued.Id })
            home.ShouldContain($"href=\"requests/{id}\">(no subject)</a>");
        (await Browser.GetAsync(requester, "/certificates")).Html.ShouldContain($"href=\"requests/{issued.Id}\">(no subject)</a>");

        static int Count(string html, string text) => html.Split(text).Length - 1;
    }

    [Fact]
    public async Task TheRequestPage_SaysWhichSubjectsAreIssuedWithoutReview_WhereAnyAre()
    {
        const string note = "A request is issued without review only when the CSR's subject is empty or is just the DNS name; otherwise a person reviews it.";
        using var requester = await RequesterAsync();
        async Task<string> PageAsync(string profile) =>
            System.Net.WebUtility.HtmlDecode((await Browser.GetAsync(requester, $"/requests/new?profile={profile}")).Html);

        (await PageAsync(CatalogueCa.ServerId)).ShouldContain(note);
        // Every request for these is reviewed, whatever its subject.
        foreach (var reviewed in new[] { CatalogueCa.UdapClientId, CatalogueCa.ReviewedServerId })
        {
            var page = await PageAsync(reviewed);
            page.ShouldContain("BEGIN CERTIFICATE REQUEST");
            page.ShouldNotContain("issued without review");
        }
    }

    /// <summary>
    /// A CSR for an SLH-DSA key, which Windows and older OpenSSL versions cannot check. Where the system has the
    /// algorithm the CSR is an ordinary one and its signature is checked.
    /// </summary>
    [Fact]
    public async Task ACsr_WhoseSignatureThePortalsSystemCannotCheck_IsTaken_WithItsSubject()
    {
        var request = await SubmitClientAsync(SlhDsaCsr("CN=app, O=Clinic"));

        (request.SubjectDn, request.Status).ShouldBe(("CN=app, O=Clinic", RequestStatus.PendingRaApproval));
        // The same rules decide about review.
        (await SubmitAsync(SlhDsaCsr($"CN={Host}"))).Status.ShouldBe(RequestStatus.PendingValidation);
        (await SubmitAsync(SlhDsaCsr($"CN={Host}, O=Some Bank"))).Status.ShouldBe(RequestStatus.PendingRaApproval);
        _ca.Requests.ShouldBeEmpty();
    }

    private static string SlhDsaCsr(string subject)
    {
        if (SlhDsa.IsSupported)
        {
            using var key = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
            return new Pkcs10Request(subject, key).CreateSigningRequestPem();
        }

        // A key and a signature of the right size that say nothing, which a system without the algorithm cannot tell.
        const string slhDsaSha2_128s = "2.16.840.1.101.3.4.3.20";
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteInteger(0);
                writer.WriteEncodedValue(new X500DistinguishedName(subject).RawData);
                using (writer.PushSequence())
                {
                    using (writer.PushSequence()) writer.WriteObjectIdentifier(slhDsaSha2_128s);
                    writer.WriteBitString(new byte[32]);
                }
                using (writer.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 0))) { }
            }
            using (writer.PushSequence()) writer.WriteObjectIdentifier(slhDsaSha2_128s);
            writer.WriteBitString(new byte[7856]);
        }
        return PemEncoding.WriteString("CERTIFICATE REQUEST", writer.Encode());
    }

    private static string CertificateRequestSubject(string pem) =>
        Pkcs10Request.LoadSigningRequestPem(pem, HashAlgorithmName.SHA256).SubjectName.Name;

    [Theory]
    [InlineData("CN=app.example.test, O=Some Bank")]
    [InlineData("O=Some Bank")]
    [InlineData("CN=other.example.test")]
    [InlineData("CN=app.example.test, CN=app.example.test")]
    [InlineData("CN=app.example.test + O=Some Bank")]
    public async Task AServerRequest_WhoseSubjectSaysMoreThanItsName_WaitsForAPerson(string subject)
    {
        var request = await SubmitAsync(Csr(subject));

        (request.Status, request.PolicyDecision).ShouldBe((RequestStatus.PendingRaApproval, PolicyDecisionKind.RequiresRaApproval));
        request.PolicyReason!.ShouldStartWith("The CSR's subject says more than the DNS names being validated, so a person reviews it");
        request.Challenges.ShouldBeEmpty();
        // Asking for the check anyway issues nothing.
        (await VerifyAsync(request)).Status.ShouldBe(RequestStatus.PendingRaApproval);
        _ca.Requests.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("CN=app.example.test")]
    [InlineData("CN=APP.example.test")]
    [InlineData(null)]
    public async Task AServerRequest_WhoseSubjectIsItsNameOrNothing_IsIssuedOnTheDomainCheck(string? subject)
    {
        var request = await SubmitAsync(Csr(subject));
        request.Status.ShouldBe(RequestStatus.PendingValidation);

        var issued = await VerifyAsync(request);

        issued.Status.ShouldBe(RequestStatus.Issued, issued.FailureReason);
        var asked = _ca.Requests.ShouldHaveSingleItem();
        (asked.RaApprovalRef, asked.ApprovedSubject).ShouldBe((null, null));
        asked.ValidatedIdentifiers.ShouldBe([Host]);
    }

    [Fact]
    public async Task WhenTheCaCannotBeReached_TheRequestDoesNotSayWhereItIs()
    {
        var request = await SubmitAsync(Csr(null));
        _ca.Unreachable = true;

        var failed = await VerifyAsync(request);

        failed.Status.ShouldBe(RequestStatus.Failed);
        failed.FailureReason.ShouldBe(RequestWorkflowService.CaNotReached);
        var events = await WithAsync<PortalDbContext, List<string?>>(db => db.CertificateRequests
            .Where(r => r.Id == request.Id).SelectMany(r => r.Events).Select(e => e.Detail).ToListAsync());
        events.ShouldNotContain(detail => detail != null && detail.Contains("ca.internal.example"));
    }

    [Theory]
    [InlineData("CN=app, O=Clinic")]
    [InlineData("")]
    public async Task AnApprovedRequest_TellsTheCaTheSubjectApproved(string subject)
    {
        var request = await SubmitClientAsync(Csr(subject));

        var issued = await ApproveAsync(request.Id);

        issued.Status.ShouldBe(RequestStatus.Issued, issued.FailureReason);
        _ca.Requests.ShouldHaveSingleItem().ApprovedSubject.ShouldBe(subject);
        using var certificate = X509Certificate2.CreateFromPem(issued.CertificatePem!);
        certificate.Subject.ShouldBe(subject);
    }

    [Fact]
    public async Task ARequestWhoseCsrIsNotTheOneReviewed_IsRefusedByTheCa()
    {
        // As a request from before the subject was read from the CSR can be.
        var request = await SubmitClientAsync(Csr("CN=app, O=Some Bank"));
        await WithAsync<PortalDbContext, int>(db => db.CertificateRequests.Where(r => r.Id == request.Id)
            .ExecuteUpdateAsync(set => set.SetProperty(r => r.SubjectDn, "CN=app, O=Clinic")));

        var refused = await ApproveAsync(request.Id);

        refused.Status.ShouldBe(RequestStatus.Failed);
        refused.FailureReason.ShouldBe(FakeNameRule.OtherSubject("CN=app, O=Some Bank", "CN=app, O=Clinic"));
        refused.SerialNumber.ShouldBeNull();
    }

    [Fact]
    public async Task ACsrThatCannotBeRead_IsNotTaken_AndThePersonIsToldWhy()
    {
        var good = Csr("CN=app");
        var changed = TestAcmeClient.Csr([Host], "CN=app");
        changed[^1] ^= 1;
        foreach (var (csr, why) in new[]
        {
            ("hello", "'CERTIFICATE REQUEST' label"),
            ("-----BEGIN CERTIFICATE REQUEST-----", "'CERTIFICATE REQUEST' label"),
            (good[..200], "'CERTIFICATE REQUEST' label"),
            (good.Replace("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"), "'CERTIFICATE REQUEST' label"),
            (PemEncoding.WriteString("CERTIFICATE REQUEST", [1, 2, 3]), "ASN1"),
            (PemEncoding.WriteString("CERTIFICATE REQUEST", changed), "signature"),
            (WithBrokenNames(), "encoded length"),
        })
        {
            // The request page shows the message as it is.
            var refused = await Should.ThrowAsync<InvalidOperationException>(() => SubmitClientAsync(csr));
            refused.Message.ShouldStartWith("The CSR could not be read: ");
            refused.Message.ShouldContain(why, Case.Insensitive, csr);
        }
        (await WithAsync<PortalDbContext, bool>(db => db.CertificateRequests.AnyAsync(r => r.RequesterId == _requesterId))).ShouldBeFalse();

        static string WithBrokenNames()
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new Pkcs10Request("CN=app", key, HashAlgorithmName.SHA256);
            // A subjectAltName whose one name says it is longer than what follows.
            request.CertificateExtensions.Add(new X509Extension("2.5.29.17", [0x30, 0x05, 0x82, 0x20, 1, 2, 3], critical: false));
            return request.CreateSigningRequestPem();
        }
    }
}
