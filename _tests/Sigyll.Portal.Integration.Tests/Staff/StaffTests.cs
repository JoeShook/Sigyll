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
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.Staff;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests.Staff;

/// <summary>
/// A portal admin decides who is staff, over PostgreSQL: gives the RA or PortalAdmin role to a registered account
/// and takes it away, with every change audited and the account's open sessions ended. Nobody else can, and the
/// portal can't be left without an admin.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class StaffTests(PortalApp app)
{
    [Fact]
    public async Task AnAdmin_MakesARegisteredAccountStaff_AndTakesItAway()
    {
        var admin = await NewAccountAsync("admin", StaffService.PortalAdmin);
        var email = $"person-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        var stampBefore = (await app.FindUserAsync(email))!.SecurityStamp;

        var member = await WithServiceAsync(s => s.GrantAsync(admin, $"  {email} ", StaffService.Ra));

        member.Account.ShouldBe(email);
        member.IsRa.ShouldBeTrue();
        member.IsPortalAdmin.ShouldBeFalse();
        member.HasSecondFactor.ShouldBeFalse();
        (await app.WithUserAsync(email, (users, user) => users.GetRolesAsync(user))).ShouldBe([StaffService.Ra]);
        // Open sessions end, so the next sign-in carries the role and meets the second-factor rule.
        (await app.FindUserAsync(email))!.SecurityStamp.ShouldNotBe(stampBefore);
        var listed = (await WithServiceAsync(s => s.ListAsync(admin))).Single(m => m.Account == email);
        listed.IsSelf.ShouldBeFalse();
        (await WithServiceAsync(s => s.ListAsync(admin))).Single(m => m.IsSelf).IsPortalAdmin.ShouldBeTrue();

        (await Should.ThrowAsync<StaffException>(() => WithServiceAsync(s => s.GrantAsync(admin, email, StaffService.Ra))))
            .Message.ShouldContain("already has");

        await WithServiceAsync(async s => { await s.RemoveAsync(admin, member.UserId, StaffService.Ra); return 0; });

        (await app.WithUserAsync(email, (users, user) => users.GetRolesAsync(user))).ShouldBeEmpty();
        (await WithServiceAsync(s => s.ListAsync(admin))).ShouldNotContain(m => m.Account == email);
        var events = (await app.AuditEventsAsync(email)).Where(e => e.Action.StartsWith("staff.")).ToList();
        events.Select(e => e.Action).ShouldBe([PortalAuditActions.StaffRoleGranted, PortalAuditActions.StaffRoleRemoved]);
        events.ShouldAllBe(e => e.Actor == admin.Identity!.Name);
    }

    [Fact]
    public async Task OnlyAPortalAdmin_DecidesWhoIsStaff()
    {
        var ra = await NewAccountAsync("ra", StaffService.Ra);
        var requester = await NewAccountAsync("requester");
        var email = $"person-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);

        foreach (var actor in new[] { ra, requester, new ClaimsPrincipal(new ClaimsIdentity()) })
        {
            await Should.ThrowAsync<UnauthorizedAccessException>(() => WithServiceAsync(s => s.ListAsync(actor)));
            await Should.ThrowAsync<UnauthorizedAccessException>(() => WithServiceAsync(s => s.GrantAsync(actor, email, StaffService.PortalAdmin)));
        }
        (await app.WithUserAsync(email, (users, user) => users.GetRolesAsync(user))).ShouldBeEmpty();
    }

    [Fact]
    public async Task ARefusedChange_SaysWhy()
    {
        var admin = await NewAccountAsync("admin", StaffService.PortalAdmin);
        var adminId = admin.FindFirstValue(ClaimTypes.NameIdentifier)!;

        (await Should.ThrowAsync<StaffException>(() => WithServiceAsync(s => s.GrantAsync(admin, "nobody@example.test", StaffService.Ra))))
            .Message.ShouldContain("No account is registered");
        (await Should.ThrowAsync<StaffException>(() => WithServiceAsync(s => s.GrantAsync(admin, " ", StaffService.Ra))))
            .Message.ShouldContain("Enter the email");
        (await Should.ThrowAsync<StaffException>(() => WithServiceAsync(s => s.GrantAsync(admin, admin.Identity!.Name, "Requester"))))
            .Message.ShouldContain("not a staff role");
        (await Should.ThrowAsync<StaffException>(() => WithServiceAsync(async s => { await s.RemoveAsync(admin, adminId, StaffService.PortalAdmin); return 0; })))
            .Message.ShouldContain("from yourself");
        (await app.WithUserAsync(admin.Identity!.Name!, (users, user) => users.GetRolesAsync(user))).ShouldBe([StaffService.PortalAdmin]);
    }

    [Fact]
    public async Task TheLastPortalAdmin_CantBeRemoved()
    {
        // Other tests add admins of their own, so leave exactly one here and put the rest back afterwards.
        var first = await NewAccountAsync("admin", StaffService.PortalAdmin);
        var second = await NewAccountAsync("admin", StaffService.PortalAdmin);
        var secondId = second.FindFirstValue(ClaimTypes.NameIdentifier)!;
        var others = await app.WithUserAsync(first.Identity!.Name!, async (users, _) =>
            (await users.GetUsersInRoleAsync(StaffService.PortalAdmin)).Where(u => u.Id != secondId).Select(u => u.Email!).ToList());
        try
        {
            foreach (var email in others)
                await app.WithUserAsync(email, (users, user) => users.RemoveFromRoleAsync(user, StaffService.PortalAdmin));

            // "first" still carries the role in its session; the only admin left in the database is "second".
            (await Should.ThrowAsync<StaffException>(() => WithServiceAsync(async s => { await s.RemoveAsync(first, secondId, StaffService.PortalAdmin); return 0; })))
                .Message.ShouldContain("only portal admin");
            (await app.WithUserAsync(second.Identity!.Name!, (users, user) => users.GetRolesAsync(user))).ShouldBe([StaffService.PortalAdmin]);
        }
        finally
        {
            foreach (var email in others)
                await app.WithUserAsync(email, (users, user) => users.AddToRoleAsync(user, StaffService.PortalAdmin));
        }
    }

    [Fact]
    public async Task TheStaffPage_IsForPortalAdminsOnly()
    {
        var email = $"ra-{Guid.NewGuid():N}@example.test";
        var key = await app.CreateUserAsync(email, authenticator: true, roles: StaffService.Ra);
        using var browser = app.Browser();
        var twoFactor = await Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });
        await Browser.SubmitAsync(browser, twoFactor.PathAndQuery, "login-with-2fa",
            new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(key!) });

        var queue = await Browser.GetAsync(browser, "/ra/queue");
        queue.Status.ShouldBe(HttpStatusCode.OK);
        queue.Url.AbsolutePath.ShouldBe("/ra/queue");
        queue.Html.ShouldNotContain("href=\"ra/staff\"");

        // The queue also opens when a request is waiting, with a reason box for it.
        var requestId = await PendingRequestAsync(email);
        try
        {
            var waiting = await Browser.GetAsync(browser, "/ra/queue");
            waiting.Status.ShouldBe(HttpStatusCode.OK);
            waiting.Html.ShouldContain("CN=queue.example.test");
            waiting.Html.ShouldContain($"ra-reason-{requestId}");
            waiting.Html.ShouldContain(email);   // who asked
        }
        finally
        {
            using var scope = app.Factory.Services.CreateScope();
            await scope.ServiceProvider.GetRequiredService<PortalDbContext>()
                .CertificateRequests.Where(r => r.Id == requestId).ExecuteDeleteAsync();
        }

        // Exchange Purposes opens too when there is an organization to list, with a box for it.
        var organization = new Organization { Name = $"Clinic {Guid.NewGuid():N}" };
        using (var scope = app.Factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
            db.Organizations.Add(organization);
            await db.SaveChangesAsync();
        }
        try
        {
            var purposes = await Browser.GetAsync(browser, "/ra/exchange-purposes");
            purposes.Status.ShouldBe(HttpStatusCode.OK);
            purposes.Html.ShouldContain(organization.Name);
            purposes.Html.ShouldContain("Authorize exchange purpose");
        }
        finally
        {
            using var scope = app.Factory.Services.CreateScope();
            await scope.ServiceProvider.GetRequiredService<PortalDbContext>()
                .Organizations.Where(o => o.Id == organization.Id).ExecuteDeleteAsync();
        }

        var staff = await Browser.GetAsync(browser, "/ra/staff");
        staff.Url.AbsolutePath.ShouldNotBe("/ra/staff");
    }

    private async Task<ClaimsPrincipal> NewAccountAsync(string kind, params string[] roles)
    {
        var email = $"{kind}-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email, roles: roles);
        return new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, (await app.FindUserAsync(email))!.Id), new Claim(ClaimTypes.Name, email),
                .. roles.Select(r => new Claim(ClaimTypes.Role, r))],
            "test", ClaimTypes.Name, ClaimTypes.Role));
    }

    private async Task<T> WithServiceAsync<T>(Func<StaffService, Task<T>> work)
    {
        await using var scope = app.Factory.Services.CreateAsyncScope();
        return await work(scope.ServiceProvider.GetRequiredService<StaffService>());
    }

    private async Task<int> PendingRequestAsync(string requesterEmail)
    {
        var request = new CertificateRequest
        {
            RequesterId = (await app.FindUserAsync(requesterEmail))!.Id,
            SubjectDn = "CN=queue.example.test",
            TrustDomainName = "Test Trust",
            ProfileName = "TLS Server",
            CsrPem = "-----BEGIN CERTIFICATE REQUEST-----",
            Status = RequestStatus.PendingRaApproval,
        };
        using var scope = app.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        db.CertificateRequests.Add(request);
        await db.SaveChangesAsync();
        return request.Id;
    }
}
