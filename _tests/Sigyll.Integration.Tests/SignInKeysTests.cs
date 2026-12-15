#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion


using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Data;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The keys behind sign-in cookies are kept in the database, encrypted with the master key, so a restarted app
/// reads the same keys and operators stay signed in.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class SignInKeysTests(SigyllApp app)
{
    [Fact]
    public async Task TheKeysBehindSignInCookies_AreInTheDatabase_Encrypted()
    {
        // Any page with a form makes the app protect something, which creates a key if there is none.
        using var browser = app.Browser();
        (await browser.GetAsync("/Account/Login")).EnsureSuccessStatusCode();

        var keys = await app.WithServicesAsync(services =>
            services.GetRequiredService<SigyllAuthDbContext>().DataProtectionKeys.AsNoTracking().ToListAsync());

        keys.ShouldNotBeEmpty();
        foreach (var key in keys)
        {
            key.Xml.ShouldNotBeNull().ShouldContain("protection=\"aes-256-gcm\"");
            key.Xml.ShouldNotContain("<masterKey");
        }
    }
}
