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
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Sigyll.Portal.Services.SignIn;
using Sigyll.Portal.Services.Status;

namespace Sigyll.Portal.Integration.Tests.SignIn;

/// <summary>
/// Where the portal goes when it asks a sign-in provider for something: to no address inside the network unless its
/// host is listed in <c>OutboundFetch:AllowedHosts</c>, whether an admin is checking the address or someone signs in.
/// The provider here listens on this machine's loopback address, so the portal's own connections are what is tested.
/// </summary>
[Collection(PortalAppCollection.Name)]
public sealed class ProviderAddressTests(PortalApp app)
{
    private const string Setting = "OutboundFetch:AllowedHosts";
    private static readonly (string, string) LocalhostListed = (Setting + ":0", "localhost");

    [Fact]
    public async Task AProviderInsideTheNetwork_IsNotAsked_AndTheAdminIsToldWhereToListIt()
    {
        await using var provider = await LoopbackProvider.StartAsync();
        await using var portal = Start();
        await using var scope = portal.Services.CreateAsyncScope();
        var setup = scope.ServiceProvider.GetRequiredService<SignInProviderService>();

        var check = await setup.CheckAsync(Admin, provider.Issuer);

        check.Ok.ShouldBeFalse();
        check.Text.ShouldContain(" localhost ");
        check.Text.ShouldContain(Setting);
        var admin = await StaffAdminAsync();
        var refusal = await Should.ThrowAsync<SignInProviderException>(() => setup.SaveAsync(admin, Form(provider.Issuer)));
        refusal.Message.ShouldContain(Setting);
        provider.Requests.ShouldBe(0);
    }

    [Fact]
    public async Task OnceItsHostIsListed_ItAnswers()
    {
        await using var provider = await LoopbackProvider.StartAsync();
        await using var portal = Start(LocalhostListed);
        await using var scope = portal.Services.CreateAsyncScope();

        var check = await scope.ServiceProvider.GetRequiredService<SignInProviderService>().CheckAsync(Admin, provider.Issuer);

        check.Ok.ShouldBeTrue(check.Text);
        check.Issuer.ShouldBe(provider.Issuer);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AListedProvider_CannotSendThePortalOnToAnotherInsideAddress(bool byRedirect)
    {
        await using var provider = await LoopbackProvider.StartAsync();
        // The same listener by another name, one that is not listed.
        var elsewhere = provider.Issuer.Replace("localhost", "127.0.0.1");
        if (byRedirect)
            provider.RedirectsTo = elsewhere + "/moved";
        else
            provider.KeysAt = elsewhere + "/jwks";
        await using var portal = Start(LocalhostListed);
        await using var scope = portal.Services.CreateAsyncScope();

        var check = await scope.ServiceProvider.GetRequiredService<SignInProviderService>().CheckAsync(Admin, provider.Issuer);

        check.Ok.ShouldBeFalse();
        check.Text.ShouldContain("127.0.0.1");
        check.Text.ShouldContain(Setting);
        provider.Requests.ShouldBe(1);
    }

    [Fact]
    public async Task TheCloudsMetadataAddress_IsNeverAsked_EvenListed()
    {
        await using var portal = Start((Setting + ":0", "169.254.169.254"));
        await using var scope = portal.Services.CreateAsyncScope();

        var check = await scope.ServiceProvider.GetRequiredService<SignInProviderService>().CheckAsync(Admin, "169.254.169.254");

        check.Ok.ShouldBeFalse();
        check.Text.ShouldContain("169.254.169.254");
        check.Text.ShouldContain("no setting");
    }

    [Fact]
    public async Task ASignIn_HoldsToTheSameRule()
    {
        await using var provider = await LoopbackProvider.StartAsync();
        (string, string)[] settings =
        [
            ("Auth:Provider:Issuer", provider.Issuer), ("Auth:Provider:ClientId", "portal"), ("Auth:Provider:PublicClient", "true"),
        ];

        await using (var portal = Start(settings))
        {
            using var browser = Browser(portal);
            using var answer = await browser.GetAsync("/Account/Login");
            answer.Headers.Location?.ToString().ShouldNotStartWith(provider.Issuer);

            // The code is redeemed over this same client.
            var wire = portal.Services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(ProviderSignIn.Scheme).Backchannel;
            await Should.ThrowAsync<HttpRequestException>(() => wire.PostAsync(provider.Issuer + "/token", new FormUrlEncodedContent([])));

            await using var scope = portal.Services.CreateAsyncScope();
            var status = await scope.ServiceProvider.GetRequiredService<PortalStatusService>().CheckProviderAsync(Admin);
            status.ShouldNotBeNull().Ok.ShouldBeFalse();
            status.Text.ShouldContain(Setting);
            provider.Requests.ShouldBe(0);
        }

        await using (var portal = Start([.. settings, LocalhostListed]))
        {
            using var browser = Browser(portal);
            using var answer = await browser.GetAsync("/Account/Login");
            answer.StatusCode.ShouldBe(HttpStatusCode.Redirect);
            answer.Headers.Location!.ToString().ShouldStartWith(provider.Issuer + "/authorize?");
        }
    }

    [Fact]
    public async Task WithSettingsThatDoNotAddUp_ACheckHoldsToTheRuleToo()
    {
        await using var provider = await LoopbackProvider.StartAsync();
        // Neither a secret, a key nor a public client: the sign-in has no wire of its own.
        await using var portal = Start(("Auth:Provider:Issuer", "https://accounts.example.test"), ("Auth:Provider:ClientId", "portal"));
        await using var scope = portal.Services.CreateAsyncScope();

        var check = await scope.ServiceProvider.GetRequiredService<SignInProviderService>().CheckAsync(Admin, provider.Issuer);

        check.Ok.ShouldBeFalse();
        check.Text.ShouldContain(Setting);
    }

    [Fact]
    public void AHostNamedByAWordInTheSettings_AddsToTheList()
    {
        // How the AppHost lists the accounts server: beside the numbered entries of the settings files, not in place of one.
        var list = new ConfigurationBuilder()
            .AddInMemoryCollection([new(Setting + ":0", "localhost"), new(Setting + ":LocalAccounts", "accounts.dev.localhost")]).Build()
            .GetSection("OutboundFetch");

        list.Get<Sigyll.ServiceDefaults.OutboundFetchOptions>()!
            .AllowedHosts.ShouldBe(["localhost", "accounts.dev.localhost"]);
    }

    private static ClaimsPrincipal Admin { get; } = new(new ClaimsIdentity(
        [new Claim(ClaimTypes.NameIdentifier, "address-admin"), new Claim(ClaimTypes.Name, "address-admin@example.test"), new Claim(ClaimTypes.Role, "PortalAdmin")],
        "test", ClaimTypes.Name, ClaimTypes.Role));

    /// <summary>Saving takes an account that holds the role in the database, not only in its session.</summary>
    private async Task<ClaimsPrincipal> StaffAdminAsync()
    {
        var email = $"address-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email, roles: "PortalAdmin");
        return new(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, (await app.FindUserAsync(email))!.Id), new Claim(ClaimTypes.Name, email), new Claim(ClaimTypes.Role, "PortalAdmin")],
            "test", ClaimTypes.Name, ClaimTypes.Role));
    }

    private static SignInProviderForm Form(string issuer) => new()
    {
        Enabled = true, Issuer = issuer, ClientId = "portal", PublicClient = true, EmergencyAdminSignIn = true,
    };

    private static HttpClient Browser(WebApplicationFactory<Program> portal) => portal.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false,
    });

    /// <summary>A portal that reaches its provider over its own connections, and takes the stand-in's certificate.</summary>
    private WebApplicationFactory<Program> Start(params (string Key, string Value)[] settings) =>
        app.Factory.WithWebHostBuilder(host =>
        {
            foreach (var (key, value) in settings)
                host.UseSetting(key, value);
            host.ConfigureTestServices(services => services.Configure<OpenIdConnectOptions>(ProviderSignIn.Scheme, options =>
                // The portal's own handler, not one in its place.
                options.BackchannelHttpHandler.ShouldBeOfType<SocketsHttpHandler>().SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true));
        });

    /// <summary>A provider's discovery document and keys, over TLS on the loopback address.</summary>
    private sealed class LoopbackProvider : IAsyncDisposable
    {
        private readonly RSA _key = RSA.Create(2048);
        private WebApplication _web = null!;
        private int _requests;

        public string Issuer { get; private set; } = "";
        public string? KeysAt { get; set; }
        public string? RedirectsTo { get; set; }
        public int Requests => _requests;

        public static async Task<LoopbackProvider> StartAsync()
        {
            var provider = new LoopbackProvider();
            var request = new CertificateRequest("CN=localhost", provider._key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            // Windows serves TLS only from a key it has loaded itself.
            var certificate = X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null);

            var builder = WebApplication.CreateBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.UseKestrel(options => options.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(certificate)));
            var web = provider._web = builder.Build();
            web.Use((context, next) =>
            {
                Interlocked.Increment(ref provider._requests);
                return next(context);
            });
            web.MapGet("/.well-known/openid-configuration", () => provider.RedirectsTo is { } elsewhere ? Results.Redirect(elsewhere) : provider.Discovery());
            web.MapGet("/moved", () => provider.Discovery());
            web.MapGet("/jwks", () =>
            {
                var p = provider._key.ExportParameters(false);
                return Results.Json(new { keys = new[] { new { kty = "RSA", use = "sig", kid = "1", n = Base64UrlEncoder.Encode(p.Modulus), e = Base64UrlEncoder.Encode(p.Exponent) } } });
            });
            await web.StartAsync();
            provider.Issuer = $"https://localhost:{new Uri(web.Urls.First()).Port}";
            return provider;
        }

        private IResult Discovery() => Results.Json(new
        {
            issuer = Issuer,
            authorization_endpoint = Issuer + "/authorize",
            token_endpoint = Issuer + "/token",
            jwks_uri = KeysAt ?? Issuer + "/jwks",
        });

        public async ValueTask DisposeAsync()
        {
            await _web.DisposeAsync();
            _key.Dispose();
        }
    }
}
