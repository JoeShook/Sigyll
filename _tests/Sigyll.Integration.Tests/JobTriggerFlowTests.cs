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
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sigyll.Common.Data;
using Sigyll.Common.Services.Jobs;
using Sigyll.Services;

namespace Sigyll.Integration.Tests;

/// <summary>
/// An outside scheduler runs the due recurring jobs by calling the job trigger with an identity token; anyone else
/// is refused, signed in or not.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class JobTriggerFlowTests(SigyllApp app)
{
    [Fact]
    public async Task TheScheduler_RunsTheDueJobs_AndTheCallReturnsWhenTheyHaveRun()
    {
        var started = DateTime.UtcNow;
        await app.WithServicesAsync(async services =>
        {
            await services.GetRequiredService<RecurringJobRunner>().EnsureRegisteredAsync();
            await using var db = await services.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
            var job = await db.RecurringJobs.SingleAsync(j => j.Id == CrlAutoRenewalJob.Id);
            job.NextRunAt = started.AddMinutes(-5);
            return await db.SaveChangesAsync();
        });

        using var scheduler = app.Browser();
        scheduler.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Token(SigyllApp.JobTriggerCaller));
        var response = await scheduler.PostAsync(JobTriggerAuth.Path, null);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        body.RootElement.GetProperty("ran").GetInt32().ShouldBeGreaterThanOrEqualTo(0);

        // Whether this call ran it or the app's own poll got there first, it has run by the time the call returns.
        var after = await app.WithServicesAsync(async services =>
        {
            await using var db = await services.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
            return await db.RecurringJobs.AsNoTracking().SingleAsync(j => j.Id == CrlAutoRenewalJob.Id);
        });
        after.LastRunAt.ShouldNotBeNull().ShouldBeGreaterThanOrEqualTo(started.AddSeconds(-1));
        after.LastResult.ShouldBe("Succeeded");
        after.NextRunAt.ShouldNotBeNull().ShouldBeGreaterThan(started);
    }

    [Fact]
    public async Task AnyoneElse_IsRefused()
    {
        using var anonymous = app.Browser();
        (await anonymous.PostAsync(JobTriggerAuth.Path, null)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        using var someoneElse = app.Browser();
        someoneElse.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Token("someone-else@sigyll.test"));
        (await someoneElse.PostAsync(JobTriggerAuth.Path, null)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    private string Token(string email) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = SigyllApp.JobTriggerIssuer,
        Audience = SigyllApp.JobTriggerAudience,
        Expires = DateTime.UtcNow.AddMinutes(5),
        Claims = new Dictionary<string, object> { ["email"] = email, ["email_verified"] = true },
        SigningCredentials = new SigningCredentials(app.JobTriggerIssuerKey, SecurityAlgorithms.RsaSha256)
    });
}
