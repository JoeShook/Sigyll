#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Integration.Tests.Acme;
using Sigyll.Portal.Integration.Tests.Requests;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.Acme;
using Sigyll.Portal.Services.ApiAccess;
using Sigyll.Portal.Services.CaCall;
using Sigyll.Portal.Services.SignIn;
using Sigyll.Portal.Services.Staff;

namespace Sigyll.Portal.Integration.Tests.Staff;

/// <summary>
/// A page someone has open goes on under the roles it was opened with for up to a minute. What it changes does not:
/// every change staff make reads the roles the account has in the database at that moment.
/// </summary>
[Collection(PortalAppCollection.Name)]
public sealed class StaffAuthorityTests : IAsyncLifetime
{
    private readonly PortalApp _app;
    private readonly FakeCa _ca = new() { Catalog = CatalogueCa.Catalog };
    private readonly WebApplicationFactory<Program> _portal;
    private string _requesterId = null!;

    /// <summary>Run when the portal next reads the CA's catalog, which it does in the middle of an approval.</summary>
    private Func<Task>? _whenTheCatalogIsRead;

    public StaffAuthorityTests(PortalApp app)
    {
        _app = app;
        _portal = app.Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddHttpClient<CaApiClient>().ConfigurePrimaryHttpMessageHandler(() => new Interrupted(this) { InnerHandler = _ca })));
        _ = _portal.Server;
    }

    public async Task InitializeAsync()
    {
        var email = $"user-{Guid.NewGuid():N}@example.test";
        await _app.CreateUserAsync(email);
        _requesterId = (await _app.FindUserAsync(email))!.Id;
    }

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

    private Task<CertificateRequest> SubmitAsync() => WithAsync<RequestWorkflowService, CertificateRequest>(workflow => workflow.SubmitAsync(
        _requesterId, null, CatalogueCa.TrustDomainId, CatalogueCa.UdapClientId, [new ApiSanEntry { Type = "Uri", Value = "https://authority.example.test/fhir" }],
        PemEncodedCsr()));

    private static string PemEncodedCsr() => System.Security.Cryptography.PemEncoding.WriteString(
        "CERTIFICATE REQUEST", TestAcmeClient.Csr(["authority.example.test"], ""));

    private Task<CertificateRequest> StoredAsync(int id) =>
        WithAsync<PortalDbContext, CertificateRequest>(db => db.CertificateRequests.AsNoTracking().Include(r => r.Events).SingleAsync(r => r.Id == id));

    private Task<CertificateRequest> ApproveAsync(ClaimsPrincipal staff, int id) =>
        WithAsync<RequestWorkflowService, CertificateRequest>(w => w.ApproveAsync(staff, id, "Looks right."));

    private Task<CertificateRequest> RejectAsync(ClaimsPrincipal staff, int id) =>
        WithAsync<RequestWorkflowService, CertificateRequest>(w => w.RejectAsync(staff, id, "Not theirs."));

    /// <summary>Someone new with the role, whose name and id end in <paramref name="role"/>.</summary>
    private Task<ClaimsPrincipal> NewStaffAsync(string role) => _app.StaffAsync($"{Guid.NewGuid():N}-{role.ToLowerInvariant()}", role: role);

    /// <summary>A portal admin takes the role away. The session of <paramref name="staff"/> still carries it.</summary>
    private async Task TakeAwayAsync(ClaimsPrincipal staff, string role)
    {
        await WithAsync<StaffService, bool>(async s =>
        {
            await s.RemoveAsync(ApiAccess.ApiIssuanceHost.Admin, staff.FindFirstValue(ClaimTypes.NameIdentifier)!, role);
            return true;
        });
        staff.IsInRole(role).ShouldBeTrue();
    }

    private async Task ShouldStillWaitAsync(int id)
    {
        var stored = await StoredAsync(id);
        (stored.Status, stored.RaApproverId, stored.RaApprovalRef).ShouldBe((RequestStatus.PendingRaApproval, null, null));
        stored.Events.ShouldNotContain(e => e.EventType == "Approved" || e.EventType == "Rejected" || e.EventType == "Issuing");
        _ca.Requests.ShouldBeEmpty();
    }

    // ---- requests ----

    [Fact]
    public async Task AReviewerWhoseRoleIsTakenAway_DecidesNothingMore_AndIsToldWhy()
    {
        var reviewer = await NewStaffAsync(StaffService.Ra);
        var request = await SubmitAsync();
        request.Status.ShouldBe(RequestStatus.PendingRaApproval);

        await TakeAwayAsync(reviewer, StaffService.Ra);

        const string why = "Your account no longer has a staff role, so nothing was done. If it has been given back to you, sign in again.";
        (await Should.ThrowAsync<UnauthorizedAccessException>(() => ApproveAsync(reviewer, request.Id))).Message.ShouldBe(why);
        (await Should.ThrowAsync<UnauthorizedAccessException>(() => RejectAsync(reviewer, request.Id))).Message.ShouldBe(why);
        await ShouldStillWaitAsync(request.Id);

        // Whoever does have the role decides it.
        (await ApproveAsync(await NewStaffAsync(StaffService.Ra), request.Id)).Status.ShouldBe(RequestStatus.Issued);
    }

    [Fact]
    public async Task ARoleTakenAwayWhileTheApprovalRuns_StopsIt()
    {
        var reviewer = await NewStaffAsync(StaffService.Ra);
        var request = await SubmitAsync();
        await WithAsync<CatalogService, bool>(catalog => { catalog.Invalidate(); return Task.FromResult(true); });
        var taken = false;
        _whenTheCatalogIsRead = async () =>
        {
            _whenTheCatalogIsRead = null;
            await TakeAwayAsync(reviewer, StaffService.Ra);
            taken = true;
        };

        await Should.ThrowAsync<UnauthorizedAccessException>(() => ApproveAsync(reviewer, request.Id));

        taken.ShouldBeTrue();
        await ShouldStillWaitAsync(request.Id);
    }

    [Fact]
    public async Task TheDatabaseAlone_IsNotEnough_TheSessionCarriesTheRoleToo()
    {
        // Such as a session signed in without the second factor staff need.
        var staff = await NewStaffAsync(StaffService.Ra);
        var without = ApiAccess.ApiIssuanceHost.Principal(staff.FindFirstValue(ClaimTypes.NameIdentifier)!, staff.Identity!.Name!);
        var request = await SubmitAsync();

        (await Should.ThrowAsync<UnauthorizedAccessException>(() => ApproveAsync(without, request.Id))).Message.ShouldBe("Only portal staff decide on requests.");
        await ShouldStillWaitAsync(request.Id);
    }

    // ---- everything else staff change ----

    private static readonly (string What, Func<IServiceProvider, ClaimsPrincipal, Task> Change)[] ByStaff =
    [
        ("approve a request", (s, me) => s.GetRequiredService<RequestWorkflowService>().ApproveAsync(me, 0, "")),
        ("reject a request", (s, me) => s.GetRequiredService<RequestWorkflowService>().RejectAsync(me, 0, "")),
        ("authorize a purpose", (s, me) => s.GetRequiredService<ExchangePurposeService>().AuthorizeAsync(me, 0, "T-TRTMNT")),
        ("withdraw a purpose", (s, me) => s.GetRequiredService<ExchangePurposeService>().WithdrawAsync(me, 0, "T-TRTMNT")),
        ("revoke for a purpose", (s, me) => s.GetRequiredService<ExchangePurposeService>().RevokeByExchangePurposeAsync(me, 0, "T-TRTMNT")),
        ("add an organization", (s, me) => s.GetRequiredService<OrganizationService>().CreateAsync(me, $"Never {Guid.NewGuid():N}")),
        ("enable an organization", (s, me) => s.GetRequiredService<OrganizationService>().SetEnabledAsync(me, 0, true)),
        ("give a trust domain", (s, me) => s.GetRequiredService<OrganizationService>().AuthorizeTrustDomainAsync(me, 0, "td")),
        ("take a trust domain", (s, me) => s.GetRequiredService<OrganizationService>().WithdrawTrustDomainAsync(me, 0, 0)),
        ("add a member", (s, me) => s.GetRequiredService<OrganizationService>().AddMemberAsync(me, 0, "someone@example.test")),
        ("remove a member", (s, me) => s.GetRequiredService<OrganizationService>().RemoveMemberAsync(me, 0, 0)),
        ("approve an app", (s, me) => s.GetRequiredService<ApiClientService>().ApproveAsync(me, 0)),
        ("suspend an app", (s, me) => s.GetRequiredService<ApiClientService>().SuspendAsync(me, 0)),
        ("give a grant", (s, me) => s.GetRequiredService<ApiClientService>().GrantAsync(me, 0, "td", "prof")),
        ("take a grant", (s, me) => s.GetRequiredService<ApiClientService>().RemoveGrantAsync(me, 0, 0)),
        ("give a recipe", (s, me) => s.GetRequiredService<ApiClientService>().GrantRecipeAsync(me, 0, "td", "rcp")),
        ("take a recipe", (s, me) => s.GetRequiredService<ApiClientService>().RemoveRecipeGrantAsync(me, 0, 0)),
        ("set an app's names", (s, me) => s.GetRequiredService<ApiClientService>().SetNameRuleAsync(me, 0, "")),
        ("set an app's organization", (s, me) => s.GetRequiredService<ApiClientService>().SetOrganizationAsync(me, 0, null)),
        ("revoke an app's certificate", (s, me) => s.GetRequiredService<ApiIssuanceService>().RevokeAsStaffAsync(me, 0, 0)),
        ("make an ACME credential", (s, me) => s.GetRequiredService<AcmeExternalAccountService>().CreateAsync(me, "")),
        ("revoke an ACME credential", (s, me) => s.GetRequiredService<AcmeExternalAccountService>().RevokeAsync(me, "")),
    ];

    private static readonly (string What, Func<IServiceProvider, ClaimsPrincipal, Task> Change)[] ByAdmins =
    [
        ("set an app's limits", (s, me) => s.GetRequiredService<ApiClientService>().SetLimitsAsync(me, 0, null, null)),
        ("give a role", (s, me) => s.GetRequiredService<StaffService>().GrantAsync(me, "someone@example.test", StaffService.Ra)),
        ("take a role", (s, me) => s.GetRequiredService<StaffService>().RemoveAsync(me, "", StaffService.Ra)),
        ("make a key for the CA", (s, me) => s.GetRequiredService<CaCallKeyService>().MakeKeyAsync(me)),
        ("use a key for the CA", (s, me) => s.GetRequiredService<CaCallKeyService>().UseKeyAsync(me, 0)),
        ("delete a key for the CA", (s, me) => s.GetRequiredService<CaCallKeyService>().RemoveKeyAsync(me, 0)),
        ("save the sign-in provider", (s, me) => s.GetRequiredService<SignInProviderService>().SaveAsync(me, new SignInProviderForm())),
        ("make a sign-in key", (s, me) => s.GetRequiredService<SignInProviderService>().MakeKeyAsync(me)),
        ("use a sign-in key", (s, me) => s.GetRequiredService<SignInProviderService>().UseKeyAsync(me, 0)),
        ("delete a sign-in key", (s, me) => s.GetRequiredService<SignInProviderService>().RemoveKeyAsync(me, 0)),
    ];

    [Fact]
    public async Task NothingStaffChange_IsChangedBySomeoneWhoNoLongerIsStaff()
    {
        var reviewer = await NewStaffAsync(StaffService.Ra);
        await TakeAwayAsync(reviewer, StaffService.Ra);
        var admin = await NewStaffAsync(StaffService.PortalAdmin);
        await TakeAwayAsync(admin, StaffService.PortalAdmin);

        foreach (var (what, change) in ByStaff)
            await ShouldBeRefusedAsync(reviewer, what, change, "a staff role");
        foreach (var (what, change) in ByStaff)
            await ShouldBeRefusedAsync(admin, what, change, "a staff role");
        foreach (var (what, change) in ByAdmins)
            await ShouldBeRefusedAsync(admin, what, change, "the PortalAdmin role");
    }

    [Fact]
    public async Task AnAdminWhoIsNowRaStaffOnly_KeepsWhatRaStaffMayDo()
    {
        var staff = await NewStaffAsync(StaffService.PortalAdmin);
        await _app.StaffAsync(staff.FindFirstValue(ClaimTypes.NameIdentifier)!, role: StaffService.Ra);
        await TakeAwayAsync(staff, StaffService.PortalAdmin);

        foreach (var (what, change) in ByAdmins)
            await ShouldBeRefusedAsync(staff, what, change, "the PortalAdmin role");
        (await ApproveAsync(staff, (await SubmitAsync()).Id)).Status.ShouldBe(RequestStatus.Issued);
    }

    private async Task ShouldBeRefusedAsync(ClaimsPrincipal actor, string what, Func<IServiceProvider, ClaimsPrincipal, Task> change, string lacks)
    {
        using var scope = _portal.Services.CreateScope();
        var refused = await Record.ExceptionAsync(() => change(scope.ServiceProvider, actor));
        refused.ShouldBeOfType<UnauthorizedAccessException>(what).Message.ShouldStartWith($"Your account no longer has {lacks}", customMessage: what);
    }

    private sealed class Interrupted(StaffAuthorityTests test) : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.AbsolutePath == "/api/ra/catalog" && test._whenTheCatalogIsRead is { } work)
                await work();
            return await base.SendAsync(request, ct);
        }
    }
}
