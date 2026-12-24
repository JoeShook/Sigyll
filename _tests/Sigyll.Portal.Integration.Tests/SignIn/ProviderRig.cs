#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;

namespace Sigyll.Portal.Integration.Tests.SignIn;

/// <summary>A portal started for a test, and the stand-in provider it reaches over the test's own wire.</summary>
internal sealed class ProviderRig(WebApplicationFactory<Program> portal, FakeProvider idp) : IAsyncDisposable
{
    public FakeProvider Idp => idp;

    public IServiceProvider Services => portal.Services;

    /// <summary>A browser that reaches both the portal and the provider, keeps cookies and follows redirects.</summary>
    public HttpClient Browser() => new(new RedirectHandler(20)
    {
        InnerHandler = new CookieContainerHandler { InnerHandler = new Router(portal.Server.CreateHandler(), idp.Handler()) },
    })
    {
        BaseAddress = new Uri("https://localhost"),
    };

    public async ValueTask DisposeAsync()
    {
        await portal.DisposeAsync();
        await idp.DisposeAsync();
    }
}

internal sealed class Router(HttpMessageHandler portal, HttpMessageHandler idp) : HttpMessageHandler
{
    private readonly HttpMessageInvoker _portal = new(portal);
    private readonly HttpMessageInvoker _idp = new(idp);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        (request.RequestUri!.Host == new Uri(FakeProvider.Issuer).Host ? _idp : _portal).SendAsync(request, cancellationToken);
}
