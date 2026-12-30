#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Sigyll.Contracts;
using Sigyll.Portal.Services;

namespace Sigyll.Signing.Tests;

/// <summary>What the portal makes of the frameworks in the CA's catalogue, and when its menu has Exchange Purposes.</summary>
public class CatalogFrameworksTests
{
    private static CatalogResponse Read(string frameworks) => JsonSerializer.Deserialize<CatalogResponse>(
        $$"""{"trustDomains":[{"id":"td_1","name":"One","enabled":true{{frameworks}}}]}""", JsonSerializerOptions.Web)!;

    [Theory]
    [InlineData("", false)]
    [InlineData(""","usesExchangePurposes":true""", false)]   // a CA from before frameworks
    [InlineData(""","frameworks":[]""", false)]
    [InlineData(""","frameworks":[{"id":"from-a-newer-sigyll","settings":{"anything":[1]}}]""", false)]
    [InlineData(""","frameworks":[{"id":"TEFCA","settings":{}}]""", false)]
    [InlineData(""","frameworks":[{"id":"tefca"}]""", true)]
    [InlineData(""","frameworks":[{"id":"from-a-newer-sigyll","settings":{}},{"id":"tefca","settings":{}}]""", true)]
    [InlineData(""","frameworks":[{"id":"tefca","settings":{"aNewerSetting":1}}]""", true)]
    [InlineData(""","frameworks":[{"id":"tefca","settings":[]}]""", true)]
    [InlineData(""","frameworks":[{"id":"tefca","settings":{"exchangePurposeQueryParameter":7}}]""", true)]
    public void ATrustDomainFollowsTefca_OnlyWhenTheCatalogueListsIt_AndNothingElseThereIsAnError(string frameworks, bool follows)
    {
        var catalog = Read(frameworks);

        catalog.AnyFollowsTefca.ShouldBe(follows);
        (catalog.TrustDomains[0].TefcaSettings() is not null).ShouldBe(follows);
        catalog.TrustDomains[0].TefcaSettings()?.ExchangePurposeQueryParameter.ShouldBeNull();
        // Worked out by the portal, not sent by the CA.
        JsonSerializer.Serialize(catalog, JsonSerializerOptions.Web).ShouldNotContain("anyFollowsTefca");
    }

    [Fact]
    public async Task TheMenu_HasExchangePurposes_WhileATrustDomainFollowsTefca_AndRemembersThatWhenTheCaDoesNotAnswer()
    {
        var ca = new Ca { Answer = Read(""","frameworks":[]""") };
        using var cache = new MemoryCache(new MemoryCacheOptions());
        var catalog = new CatalogService(
            new CaApiClient(new HttpClient(ca) { BaseAddress = new Uri("https://ca.test") }, Options.Create(new PortalOptions())),
            cache, NullLogger<CatalogService>.Instance);

        (await catalog.MenuShowsExchangePurposesAsync()).ShouldBeFalse();
        ca.Answer = Read(""","frameworks":[{"id":"tefca"}]""");
        catalog.Invalidate();
        (await catalog.MenuShowsExchangePurposesAsync()).ShouldBeTrue();

        ca.Answer = null;
        catalog.Invalidate();
        var before = ca.Asked;
        (await catalog.MenuShowsExchangePurposesAsync()).ShouldBeTrue();
        (await catalog.MenuShowsExchangePurposesAsync()).ShouldBeTrue();
        // Not asked again for every page while it is away.
        ca.Asked.ShouldBe(before + 1);
    }

    [Fact]
    public async Task TheMenu_DoesNotWaitLongForACaThatHangs()
    {
        using var cache = new MemoryCache(new MemoryCacheOptions());
        var catalog = new CatalogService(
            new CaApiClient(new HttpClient(new Ca { Hangs = true }) { BaseAddress = new Uri("https://ca.test") }, Options.Create(new PortalOptions())),
            cache, NullLogger<CatalogService>.Instance);

        (await catalog.MenuShowsExchangePurposesAsync().WaitAsync(TimeSpan.FromSeconds(30))).ShouldBeFalse();
    }

    private sealed class Ca : HttpMessageHandler
    {
        public CatalogResponse? Answer { get; set; }
        public bool Hangs { get; init; }
        public int Asked { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Asked++;
            if (Hangs) await Task.Delay(Timeout.Infinite, ct);
            return Answer is null ? throw new HttpRequestException("Connection refused.")
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(Answer) };
        }
    }
}
