#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Integration.Tests.Acme;
using Sigyll.Portal.Services;

namespace Sigyll.Portal.Integration.Tests.Requests;

/// <summary>
/// A request is decided once and issued once, whoever has it open and however many ask at the same time, and only
/// the person who sent it can have its domain check run.
/// </summary>
[Collection(PortalAppCollection.Name)]
public sealed class RequestDecisionTests : IAsyncLifetime
{
    private const string Host = "once.example.test";

    private readonly PortalApp _app;
    private readonly FakeCa _ca = new() { Catalog = CatalogueCa.Catalog };
    private readonly MeetingWeb _web = new();
    private readonly WebApplicationFactory<Program> _portal;
    private string _requesterId = null!;

    public RequestDecisionTests(PortalApp app)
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
        var email = $"user-{Guid.NewGuid():N}@example.test";
        await _app.CreateUserAsync(email);
        _requesterId = (await _app.FindUserAsync(email))!.Id;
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

    private Task<CertificateRequest> SubmitAsync(string profileId, string type, string name) =>
        WithAsync<RequestWorkflowService, CertificateRequest>(workflow => workflow.SubmitAsync(
            _requesterId, null, CatalogueCa.TrustDomainId, profileId, [new ApiSanEntry { Type = type, Value = name }],
            PemEncoding.WriteString("CERTIFICATE REQUEST", TestAcmeClient.Csr([Host], ""))));

    private Task<CertificateRequest> SubmitReviewedAsync() =>
        SubmitAsync(CatalogueCa.UdapClientId, "Uri", "https://once.example.test/fhir");

    private Task<CertificateRequest> SubmitServerAsync() => SubmitAsync(CatalogueCa.ServerId, "Dns", Host);

    private Task<CertificateRequest> ApproveAsync(int id, string staff = "ra-one") =>
        WithAsync<RequestWorkflowService, CertificateRequest>(async w => await w.ApproveAsync(await _app.StaffAsync(staff), id, "Looks right."));

    private Task<CertificateRequest> RejectAsync(int id, string staff = "ra-one") =>
        WithAsync<RequestWorkflowService, CertificateRequest>(async w => await w.RejectAsync(await _app.StaffAsync(staff), id, "Not theirs."));

    private Task<CertificateRequest> VerifyAsync(int id, string? requesterId = null) =>
        WithAsync<RequestWorkflowService, CertificateRequest>(w => w.VerifyAndIssueAsync(id, requesterId ?? _requesterId));

    private Task<CertificateRequest> StoredAsync(int id) =>
        WithAsync<PortalDbContext, CertificateRequest>(db => db.CertificateRequests.AsNoTracking()
            .Include(r => r.Events).Include(r => r.Challenges).SingleAsync(r => r.Id == id));

    private static int Count(CertificateRequest request, string eventType) => request.Events.Count(e => e.EventType == eventType);

    [Fact]
    public async Task ADomainCheckAskedForSeveralTimesAtOnce_IssuesOneCertificate()
    {
        var request = await SubmitServerAsync();
        _web.Serve(request.Challenges.Single());
        // Every one of them has passed its check before the first goes on.
        _web.WaitFor(4);

        await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => VerifyAsync(request.Id)));

        _ca.Requests.Count.ShouldBe(1);
        var stored = await StoredAsync(request.Id);
        stored.Status.ShouldBe(RequestStatus.Issued, stored.FailureReason);
        Count(stored, "Issued").ShouldBe(1);
    }

    [Fact]
    public async Task ARequestApprovedByTwoReviewersAtOnce_IsIssuedOnce_AndBelongsToOneOfThem()
    {
        var request = await SubmitReviewedAsync();

        // Each has the request open, from when it was still waiting, and they press the button together.
        var pages = Enumerable.Range(0, 6).Select(_ => _portal.Services.CreateScope()).ToList();
        foreach (var page in pages)
            (await page.ServiceProvider.GetRequiredService<PortalDbContext>().CertificateRequests.SingleAsync(r => r.Id == request.Id))
                .Status.ShouldBe(RequestStatus.PendingRaApproval);
        var reviewers = new List<ClaimsPrincipal>();
        foreach (var i in Enumerable.Range(0, pages.Count))
            reviewers.Add(await _app.StaffAsync($"ra-{i}"));
        await Task.WhenAll(pages.Select((page, i) => Task.Run(() =>
            page.ServiceProvider.GetRequiredService<RequestWorkflowService>().ApproveAsync(reviewers[i], request.Id, "Looks right."))));
        pages.ForEach(page => page.Dispose());

        var asked = _ca.Requests.ShouldHaveSingleItem();
        var stored = await StoredAsync(request.Id);
        stored.Status.ShouldBe(RequestStatus.Issued, stored.FailureReason);
        stored.RaApprovalRef.ShouldBe(asked.RaApprovalRef);
        stored.RaApprovalRef!.ShouldStartWith($"ra:{stored.RaApproverId}:");
        Count(stored, "Approved").ShouldBe(1);
    }

    [Fact]
    public async Task APageOpenedBeforeTheRequestWasDecided_CannotDecideItAgain()
    {
        var rejected = await SubmitReviewedAsync();
        var issued = await SubmitReviewedAsync();

        // A page keeps its context, and with it the requests as they were when it was opened.
        using var page = _portal.Services.CreateScope();
        var pageDb = page.ServiceProvider.GetRequiredService<PortalDbContext>();
        (await pageDb.CertificateRequests.Where(r => r.Id == rejected.Id || r.Id == issued.Id).ToListAsync())
            .ShouldAllBe(r => r.Status == RequestStatus.PendingRaApproval);
        var workflow = page.ServiceProvider.GetRequiredService<RequestWorkflowService>();

        (await RejectAsync(rejected.Id)).Status.ShouldBe(RequestStatus.Rejected);
        (await ApproveAsync(issued.Id)).Status.ShouldBe(RequestStatus.Issued);

        var approvedLate = await workflow.ApproveAsync(await _app.StaffAsync("ra-late"), rejected.Id, "Looks right.");
        var rejectedLate = await workflow.RejectAsync(await _app.StaffAsync("ra-late"), issued.Id, "Not theirs.");

        (approvedLate.Status, approvedLate.RaApproverId).ShouldBe((RequestStatus.Rejected, "ra-one"));
        (rejectedLate.Status, rejectedLate.RaApproverId).ShouldBe((RequestStatus.Issued, "ra-one"));
        _ca.Requests.Count.ShouldBe(1);
        (await StoredAsync(rejected.Id)).Status.ShouldBe(RequestStatus.Rejected);
        (await StoredAsync(issued.Id)).SerialNumber.ShouldNotBeNull();
    }

    [Fact]
    public async Task OnlyThePersonWhoSentARequest_CanHaveItsDomainCheckRun()
    {
        var request = await SubmitServerAsync();
        _web.Serve(request.Challenges.Single());

        (await Should.ThrowAsync<InvalidOperationException>(() => VerifyAsync(request.Id, "someone-else")))
            .Message.ShouldBe($"Request {request.Id} not found.");

        _web.Fetched.ShouldBe(0);
        _ca.Requests.ShouldBeEmpty();
        (await VerifyAsync(request.Id)).Status.ShouldBe(RequestStatus.Issued);
    }

    [Fact]
    public async Task ANameProvenTooLongAgo_IsProvenAgainBeforeAnythingIsIssued()
    {
        var request = await SubmitServerAsync();
        var challenge = request.Challenges.Single();
        async Task ProvenAsync(TimeSpan ago)
        {
            var at = DateTime.UtcNow - ago;
            await WithAsync<PortalDbContext, int>(db => db.Set<DomainValidationChallenge>().Where(c => c.Id == challenge.Id)
                .ExecuteUpdateAsync(set => set.SetProperty(c => c.Status, DomainValidationStatus.Valid).SetProperty(c => c.VerifiedAt, at)));
        }

        // The name no longer answers with the key authorization.
        await ProvenAsync(DomainValidationService.ProofLifetime + TimeSpan.FromMinutes(1));
        (await VerifyAsync(request.Id)).Status.ShouldBe(RequestStatus.PendingValidation);
        (await StoredAsync(request.Id)).Challenges.Single().Status.ShouldBe(DomainValidationStatus.Invalid);
        _ca.Requests.ShouldBeEmpty();

        await ProvenAsync(DomainValidationService.ProofLifetime - TimeSpan.FromMinutes(5));
        (await VerifyAsync(request.Id)).Status.ShouldBe(RequestStatus.Issued);
    }

    [Theory]
    [InlineData("once.example.test/fhir")]
    [InlineData("once.example.test:8080")]
    [InlineData("once.example.test#")]
    [InlineData("user@once.example.test")]
    [InlineData("http://once.example.test")]
    [InlineData("10.0.0.1")]
    [InlineData("")]
    public async Task ADnsNameThatIsNoHostName_IsRefusedWhenTheRequestIsSent(string name)
    {
        (await Should.ThrowAsync<InvalidOperationException>(() => SubmitAsync(CatalogueCa.ServerId, "Dns", name)))
            .Message.ShouldStartWith($"DNS name '{name}' is not a host name.");
        (await WithAsync<PortalDbContext, bool>(db => db.CertificateRequests.AnyAsync(r => r.RequesterId == _requesterId))).ShouldBeFalse();
    }

    /// <summary>Serves challenge answers, and can hold every fetch until a number of them have come.</summary>
    private sealed class MeetingWeb : HttpMessageHandler
    {
        private readonly TaskCompletionSource _allHere = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private string? _path, _body;
        private int _fetched, _expected;

        public int Fetched => _fetched;

        public void Serve(DomainValidationChallenge challenge) =>
            (_path, _body) = ($"/{DomainValidationService.WellKnownPath}/{challenge.Token}", challenge.KeyAuthorization);

        public void WaitFor(int fetches) => _expected = fetches;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (Interlocked.Increment(ref _fetched) >= _expected)
                _allHere.TrySetResult();
            await _allHere.Task.WaitAsync(TimeSpan.FromSeconds(20), ct);
            return request.RequestUri!.AbsolutePath == _path
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(_body!) }
                : new HttpResponseMessage(HttpStatusCode.NotFound);
        }
    }
}
