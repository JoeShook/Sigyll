#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Concurrent;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Portal.Data;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.Acme;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>
/// The addresses the portal gives out are its configured public one (https://localhost in these tests), whatever
/// host a request says it was sent to.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class PublicAddressTests(PortalApp app)
{
    [Fact]
    public async Task ALinkInMail_IsOnThePublicAddress_NotOnTheRequestsHost()
    {
        var mail = new Mailbox();
        await using var portal = app.Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddSingleton<IEmailSender<PortalUser>>(mail)));
        using var browser = AtAnotherHost(portal);
        var known = $"link-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(known);

        await Browser.SubmitAsync(browser, "/Account/ForgotPassword", "forgot-password", new Dictionary<string, string> { ["Input.Email"] = known });
        mail.Links[known].ShouldStartWith("https://localhost/Account/ResetPassword?code=");

        var registering = $"link-{Guid.NewGuid():N}@example.test";
        await Browser.SubmitAsync(browser, "/Account/Register", "register", new Dictionary<string, string>
        {
            ["Input.Email"] = registering, ["Input.Password"] = PortalApp.Password, ["Input.ConfirmPassword"] = PortalApp.Password,
        });
        mail.Links[registering].ShouldStartWith("https://localhost/Account/ConfirmEmail?");
    }

    [Fact]
    public async Task AcmeUrls_AndTheTokenIssuer_AreOnThePublicAddress()
    {
        await using var portal = app.Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.Configure<AcmeOptions>(options => options.Enabled = true)));
        using var http = AtAnotherHost(portal);

        (await http.GetStringAsync("/acme/directory")).ShouldContain("\"https://localhost/acme/new-order\"");
        var discovery = await http.GetStringAsync("/.well-known/oauth-authorization-server");
        discovery.ShouldContain("\"token_endpoint\": \"https://localhost/connect/token\"");
        discovery.ShouldContain("\"issuer\": \"https://localhost/\"");
        discovery.ShouldNotContain("another.example");
    }

    [Theory]
    [InlineData(null, null, false, "Set Portal:PublicUrl")]
    [InlineData(null, null, true, null)]
    [InlineData("https://portal.example.org", null, false, null)]
    [InlineData(null, "https://portal.example.org/", false, null)]
    [InlineData("http://portal.example.org", null, false, "Portal:PublicUrl must be")]
    [InlineData("http://portal.example.org", null, true, null)]
    [InlineData("portal.example.org", null, false, "Portal:PublicUrl must be")]
    [InlineData("https://portal.example.org", "https://portal.example.org?x=1", false, "ApiAccess:Issuer must be")]
    public void ThePortalNeedsItsAddress_OutsideDevelopment(string? address, string? issuer, bool development, string? problem)
    {
        var said = PublicAddress.Problem(Settings(address, issuer), development);

        if (problem is null) said.ShouldBeNull();
        else said.ShouldNotBeNull().ShouldStartWith(problem);
    }

    [Fact]
    public void TheIssuersOwnSetting_IsForTheIssuer_AndStandsInForThePublicAddress()
    {
        var both = Settings("https://portal.example.org/app", "https://tokens.example.org");
        PublicAddress.Configured(both).ShouldBe(new Uri("https://portal.example.org/app/"));
        PublicAddress.Issuer(both).ShouldBe(new Uri("https://tokens.example.org/"));
        PublicAddress.Configured(Settings(null, "https://tokens.example.org")).ShouldBe(new Uri("https://tokens.example.org/"));
        PublicAddress.Issuer(Settings("https://portal.example.org", "")).ShouldBe(new Uri("https://portal.example.org/"));
    }

    [Fact]
    public void TheTokenAddressShownToApps_IsWhereTheIssuerIs()
    {
        var both = Settings("https://portal.example.org", "https://tokens.example.org");
        new PublicAddress(both, null!).TokenEndpoint.ShouldBe("https://tokens.example.org/connect/token");
        new PublicAddress(both, null!).Page("Account/ConfirmEmail").ShouldBe("https://portal.example.org/Account/ConfirmEmail");
        new PublicAddress(Settings("https://portal.example.org", null), null!).TokenEndpoint.ShouldBe("https://portal.example.org/connect/token");
    }

    private static IConfiguration Settings(string? address, string? issuer) => new ConfigurationBuilder()
        .AddInMemoryCollection(new Dictionary<string, string?> { [PublicAddress.Setting] = address, [PublicAddress.IssuerSetting] = issuer })
        .Build();

    private static HttpClient AtAnotherHost(WebApplicationFactory<Program> portal) => portal.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://another.example"), AllowAutoRedirect = true, HandleCookies = true,
    });

    /// <summary>Stands in for the mail server: keeps the last link sent to each address.</summary>
    private sealed class Mailbox : IEmailSender<PortalUser>
    {
        public ConcurrentDictionary<string, string> Links { get; } = new();

        public Task SendConfirmationLinkAsync(PortalUser user, string email, string confirmationLink) => Keep(email, confirmationLink);
        public Task SendPasswordResetLinkAsync(PortalUser user, string email, string resetLink) => Keep(email, resetLink);
        public Task SendPasswordResetCodeAsync(PortalUser user, string email, string resetCode) => Task.CompletedTask;

        private Task Keep(string email, string link)
        {
            Links[email] = link;
            return Task.CompletedTask;
        }
    }
}
