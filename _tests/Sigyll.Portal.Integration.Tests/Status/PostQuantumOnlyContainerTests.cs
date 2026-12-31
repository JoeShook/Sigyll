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
using DotNet.Testcontainers.Containers;
using Shouldly;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests.Status;

/// <summary><c>Tls:PostQuantumOnly</c> on Linux, where it takes effect, through the portal's own start-up.</summary>
[Collection(PortalAppCollection.Name)]
public class PostQuantumOnlyContainerTests(PortalApp app)
{
    /// <summary>Another instance of the shared portal, over the same database.</summary>
    private static IContainer Portal(string image, string postQuantumOnly) =>
        LinuxContainer.Create(image, "Sigyll.Portal.dll", "PortalDb", Environment.GetEnvironmentVariable("ConnectionStrings__PortalDb")!,
            ("Portal__PublicUrl", "https://localhost"),
            ("KeyProtection__MasterKey", PortalApp.MasterKey),
            ("Tls__PostQuantumOnly", postQuantumOnly));

    private async Task<(string Email, string Key)> AdminAsync()
    {
        var email = $"admin-{Guid.NewGuid():N}@example.test";
        return (email, (await app.CreateUserAsync(email, authenticator: true, roles: "PortalAdmin"))!);
    }

    [Fact]
    public async Task WithOpenSsl35_ThePortalStarts_AndSignsSomeoneIn()
    {
        var (email, key) = await AdminAsync();
        await using var portal = Portal(LinuxContainer.OpenSsl35, "true");
        (await LinuxContainer.RunAsync(portal)).ShouldContain("Application started.");

        using var browser = LinuxContainer.Browser(portal);
        (await Browser.GetAsync(browser, "/")).Status.ShouldBe(HttpStatusCode.OK);
        var twoFactor = await Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });
        await Browser.SubmitAsync(browser, twoFactor.PathAndQuery, "login-with-2fa",
            new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(key) });

        var page = await Browser.GetAsync(browser, "/ra/system-status");
        page.Status.ShouldBe(HttpStatusCode.OK);
        page.Url.AbsolutePath.ShouldBe("/ra/system-status");
    }

    [Fact]
    public async Task WithOlderOpenSsl_ThePortalDoesNotStart_AndSaysWhatItNeeds()
    {
        await using var portal = Portal(LinuxContainer.OpenSsl30, "true");

        var log = await LinuxContainer.RunAsync(portal);

        log.ShouldContain("Tls:PostQuantumOnly is on, but this process still offers classical groups");
        log.ShouldContain("It needs OpenSSL 3.5 or newer");
        log.ShouldNotContain("Application started.");
    }
}
