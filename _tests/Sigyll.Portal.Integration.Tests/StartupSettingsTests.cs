#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>Settings the portal does not start without.</summary>
public class StartupSettingsTests
{
    private const string App = "Sigyll.Portal.dll";

    [Theory]
    [InlineData("Production")]
    [InlineData("Development")]
    public async Task WithNoConnectionString_ThePortalStops_AndSaysHowToSetIt(string environment)
    {
        var (exitCode, log) = await AppProcess.RunToEndAsync(App, environment);

        exitCode.ShouldNotBe(0);
        log.ShouldContain("ConnectionStrings:PortalDb is not set.");
        log.ShouldContain("dotnet user-secrets set \"ConnectionStrings:PortalDb\"");
    }

    [Fact]
    public async Task OutsideDevelopment_AConnectionStringWithNoPassword_StopsThePortal()
    {
        var (exitCode, log) = await AppProcess.RunToEndAsync(App, "Production",
            ("ConnectionStrings__PortalDb", "Host=db.example.test;Database=none;Username=none;Timeout=3"));

        exitCode.ShouldNotBe(0);
        log.ShouldContain("ConnectionStrings:PortalDb has no password");
    }
}
