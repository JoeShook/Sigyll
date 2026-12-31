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
}
