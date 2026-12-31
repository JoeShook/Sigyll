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

namespace Sigyll.Integration.Tests;

/// <summary>Settings Sigyll does not start without.</summary>
public class StartupSettingsTests
{
    private const string App = "Sigyll.dll";

    [Theory]
    [InlineData("Production")]
    [InlineData("Development")]
    public async Task WithNoConnectionString_SigyllStops_AndSaysHowToSetIt(string environment)
    {
        var (exitCode, log) = await AppProcess.RunToEndAsync(App, environment);

        exitCode.ShouldNotBe(0);
        log.ShouldContain("ConnectionStrings:SigyllDb is not set.");
        log.ShouldContain("dotnet user-secrets set \"ConnectionStrings:SigyllDb\"");
    }

    [Fact]
    public async Task OutsideDevelopment_AConnectionStringWithNoPassword_StopsSigyll()
    {
        var (exitCode, log) = await AppProcess.RunToEndAsync(App, "Production",
            ("ConnectionStrings__SigyllDb", "Host=db.example.test;Database=none;Username=none;Timeout=3"));

        exitCode.ShouldNotBe(0);
        log.ShouldContain("ConnectionStrings:SigyllDb has no password");
    }

    [Fact]
    public async Task OutsideDevelopment_WithNoMasterKey_SigyllStops_AndSaysWhatToSet()
    {
        var (exitCode, log) = await AppProcess.RunToEndAsync(App, "Production", ("ConnectionStrings__SigyllDb", AppProcess.NoDatabase));

        exitCode.ShouldNotBe(0);
        log.ShouldContain("No master key is configured, so the passwords of private keys and the keys behind sign-in cookies would be stored in plain text.");
        log.ShouldContain("KeyProtection__MasterKey");
    }

    [Fact]
    public async Task InDevelopment_WithNoMasterKey_SigyllOnlyWarns()
    {
        var (_, log) = await AppProcess.RunToEndAsync(App, "Development", ("ConnectionStrings__SigyllDb", AppProcess.NoDatabase));

        log.ShouldContain("No master key is configured, so the passwords of private keys and the keys behind sign-in cookies are stored in plain text");
        log.ShouldNotContain("would be stored in plain text");
    }

    [Fact]
    public async Task OutsideDevelopment_WithAMasterKey_SigyllGoesOnToItsDatabase()
    {
        var (_, log) = await AppProcess.RunToEndAsync(App, "Production", ("ConnectionStrings__SigyllDb", AppProcess.NoDatabase),
            ("KeyProtection__MasterKey", Convert.ToBase64String(new byte[32])));

        log.ShouldNotContain("No master key is configured");
        log.ShouldContain("127.0.0.1:1");
    }
}
