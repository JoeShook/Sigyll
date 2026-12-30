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
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Sigyll.Portal.Components.Account;
using Sigyll.Portal.Services.SignIn;

namespace Sigyll.Portal.Integration.Tests.SignIn;

/// <summary>A clock that stands still until a test moves it.</summary>
public sealed class TestClock : TimeProvider
{
    private long _ticks = DateTimeOffset.UtcNow.UtcTicks;

    public override DateTimeOffset GetUtcNow() => new(Interlocked.Read(ref _ticks), TimeSpan.Zero);

    public void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);
}

/// <summary>The portal on a clock the test moves, over the shared test database, with a stand-in provider if given one.</summary>
internal sealed class SessionPortal : IAsyncDisposable
{
    private readonly WebApplicationFactory<Program> _factory;
    private readonly FakeProvider? _provider;

    public SessionPortal(PortalApp app, Action<IServiceCollection>? services = null, FakeProvider? provider = null,
        params (string Key, string Value)[] settings)
    {
        _provider = provider;
        _factory = app.Factory.WithWebHostBuilder(host =>
        {
            if (provider is not null)
            {
                host.UseSetting("Auth:Provider:Issuer", FakeProvider.Issuer);
                host.UseSetting("Auth:Provider:ClientId", FakeProvider.ClientId);
                host.UseSetting("Auth:Provider:ClientSecret", FakeProvider.ClientSecret);
                host.UseSetting("Auth:Provider:DisplayName", "Example accounts");
            }
            foreach (var (key, value) in settings)
                host.UseSetting(key, value);
            host.ConfigureTestServices(collection =>
            {
                collection.AddSingleton<TimeProvider>(Clock);
                if (provider is not null)
                    collection.Configure<OpenIdConnectOptions>(ProviderSignIn.Scheme, options => options.BackchannelHttpHandler = provider.Handler());
                services?.Invoke(collection);
            });
        });
        _ = _factory.Server;
    }

    public TestClock Clock { get; } = new();

    public IServiceProvider Services => _factory.Services;

    /// <summary>A browser: keeps cookies and follows redirects, to the stand-in provider too, and shows its session.</summary>
    public SessionBrowser Browser()
    {
        var portal = _factory.Server.CreateHandler();
        var cookies = new CookieContainer();
        return new SessionBrowser(cookies, Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(IdentityConstants.ApplicationScheme),
            new RedirectHandler(20)
            {
                InnerHandler = new CookieContainerHandler(cookies)
                {
                    InnerHandler = _provider is null ? portal : new Router(portal, _provider.Handler()),
                },
            }) { BaseAddress = new Uri("https://localhost") };
    }

    public ValueTask DisposeAsync() => _factory.DisposeAsync();
}

/// <summary>A browser whose session cookie a test can read, put back and change.</summary>
internal sealed class SessionBrowser(CookieContainer cookies, CookieAuthenticationOptions options, HttpMessageHandler handler)
    : HttpClient(handler)
{
    private static readonly Uri Portal = new("https://localhost/");

    /// <summary>The session cookie's value, whole when the portal split it in parts; null without a session.</summary>
    public string? Session
    {
        get
        {
            var http = new DefaultHttpContext();
            http.Request.Headers.Cookie = cookies.GetCookieHeader(Portal);
            return options.CookieManager.GetRequestCookie(http, options.Cookie.Name!);
        }
        set => cookies.Add(Portal, new Cookie(options.Cookie.Name!, value, "/") { Secure = true });
    }

    private AuthenticationTicket Ticket => options.TicketDataFormat.Unprotect(Session).ShouldNotBeNull();

    public string? Claim(string type) => Ticket.Principal.FindFirstValue(type);
    public string? Start => Claim(PortalSession.StartClaimType);
    public DateTimeOffset IssuedAt => Ticket.Properties.IssuedUtc!.Value;
    public bool IsPersistent => Ticket.Properties.IsPersistent;

    /// <summary>Puts back the same session with only the claims <paramref name="keep"/> says yes to.</summary>
    public void Rewrite(Func<Claim, bool> keep)
    {
        var ticket = Ticket;
        var identity = (ClaimsIdentity)ticket.Principal.Identity!;
        var fewer = new ClaimsIdentity(identity.Claims.Where(keep), identity.AuthenticationType, identity.NameClaimType, identity.RoleClaimType);
        var properties = new AuthenticationProperties { IssuedUtc = ticket.Properties.IssuedUtc, ExpiresUtc = ticket.Properties.ExpiresUtc };
        Session = options.TicketDataFormat.Protect(new AuthenticationTicket(new ClaimsPrincipal(fewer), properties, ticket.AuthenticationScheme));
    }
}
