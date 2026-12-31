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

    [Fact]
    public async Task OutsideDevelopment_WithNoMasterKey_ThePortalStops_AndSaysWhatToSet()
    {
        var (exitCode, log) = await AppProcess.RunToEndAsync(App, "Production", ("ConnectionStrings__PortalDb", AppProcess.NoDatabase), ("Portal__PublicUrl", "https://localhost"));

        exitCode.ShouldNotBe(0);
        log.ShouldContain("No master key is configured, so the keys behind sign-in cookies and the portal's own signing keys would be stored in plain text.");
        log.ShouldContain("KeyProtection__MasterKey");
    }

    [Fact]
    public async Task InDevelopment_WithNoMasterKey_ThePortalOnlyWarns()
    {
        var (_, log) = await AppProcess.RunToEndAsync(App, "Development", ("ConnectionStrings__PortalDb", AppProcess.NoDatabase));

        log.ShouldContain("No master key is configured, so the keys behind sign-in cookies and the portal's own signing keys are stored in plain text");
        log.ShouldNotContain("would be stored in plain text");
    }

    [Fact]
    public async Task OutsideDevelopment_WithAMasterKey_ThePortalGoesOnToItsDatabase()
    {
        var (_, log) = await AppProcess.RunToEndAsync(App, "Production", ("ConnectionStrings__PortalDb", AppProcess.NoDatabase),
            ("KeyProtection__MasterKey", Convert.ToBase64String(new byte[32])), ("Portal__PublicUrl", "https://localhost"));

        log.ShouldNotContain("No master key is configured");
        log.ShouldContain("127.0.0.1:1");
    }
}
