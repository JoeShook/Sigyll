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
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Sigyll.ServiceDefaults;

namespace Sigyll.Signing.Tests;

public class OutboundFetchTests
{
    [Theory]
    [InlineData("169.254.169.254", false, true)]   // cloud metadata: always refused
    [InlineData("0.0.0.0", false, true)]
    [InlineData("224.0.0.1", false, true)]
    [InlineData("fe80::1", false, true)]
    [InlineData("10.1.2.3", true, true)]
    [InlineData("172.20.0.1", true, true)]
    [InlineData("192.168.1.1", true, true)]
    [InlineData("127.0.0.1", true, true)]
    [InlineData("100.64.0.1", true, true)]
    [InlineData("::1", true, true)]
    [InlineData("fd00::1", true, true)]
    [InlineData("::ffff:10.0.0.1", true, true)]
    [InlineData("10.1.2.3", false, false)]          // private allowed when the host is allow-listed
    [InlineData("127.0.0.1", false, false)]
    [InlineData("8.8.8.8", true, false)]
    [InlineData("2606:4700:4700::1111", true, false)]
    [InlineData("192.0.0.8", true, true)]           // special-purpose ranges
    [InlineData("192.0.2.1", true, true)]
    [InlineData("198.19.0.1", true, true)]
    [InlineData("198.51.100.1", true, true)]
    [InlineData("203.0.113.1", true, true)]
    [InlineData("192.0.1.1", true, false)]          // beside them
    [InlineData("198.20.0.1", true, false)]
    [InlineData("64:ff9b::a00:1", true, true)]      // NAT64 and 6to4 of 10.0.0.1
    [InlineData("2002:a00:1::1", true, true)]
    [InlineData("64:ff9b::a00:1", false, false)]
    [InlineData("64:ff9b::a9fe:a9fe", false, true)] // of 169.254.169.254: always refused
    [InlineData("2002:a9fe:a9fe::1", false, true)]
    [InlineData("::169.254.169.254", false, true)]
    [InlineData("64:ff9b::808:808", true, false)]   // of 8.8.8.8
    [InlineData("2002:808:808::1", true, false)]
    [InlineData("64:ff9b:1::1", true, true)]
    [InlineData("2001:0:1::1", true, true)]
    [InlineData("2001:db8::1", true, true)]
    [InlineData("2001:4860:4860::8888", true, false)]
    [InlineData("::", false, true)]
    public void Addresses_AreRefusedByCategory(string address, bool blockPrivate, bool refused) =>
        OutboundFetch.IsRefused(IPAddress.Parse(address), blockPrivate).ShouldBe(refused);

    [Fact]
    public void AllowedHosts_MatchExactNamesAndDotSuffixes()
    {
        string[] allowed = ["localhost", ".pki.example.test"];
        OutboundFetch.IsAllowedHost("LOCALHOST", allowed).ShouldBeTrue();
        OutboundFetch.IsAllowedHost("crl.pki.example.test", allowed).ShouldBeTrue();
        OutboundFetch.IsAllowedHost("pki.example.test.evil.test", allowed).ShouldBeFalse();
        OutboundFetch.IsAllowedHost("evilpki.example.test", allowed).ShouldBeFalse();
    }

    [Fact]
    public async Task Loopback_IsRefused_UnlessTheHostIsAllowed()
    {
        await using var server = await StartServerAsync();
        var port = new Uri(Address(server)).Port;

        using var blocked = Client(new OutboundFetchOptions());
        var ex = await Should.ThrowAsync<HttpRequestException>(() => blocked.GetStringAsync($"http://localhost:{port}/ok"));
        ex.InnerException.ShouldBeOfType<OutboundFetchBlockedException>();

        using var allowed = Client(new OutboundFetchOptions { AllowedHosts = ["localhost"] });
        (await allowed.GetStringAsync($"http://localhost:{port}/ok")).ShouldBe("ok");
    }

    [Fact]
    public async Task ARedirectToTheMetadataAddress_IsRefused_EvenFromAnAllowedHost()
    {
        await using var server = await StartServerAsync();
        var port = new Uri(Address(server)).Port;
        using var client = Client(new OutboundFetchOptions { AllowedHosts = ["localhost"] });

        var ex = await Should.ThrowAsync<HttpRequestException>(() => client.GetStringAsync($"http://localhost:{port}/metadata"));
        ex.InnerException.ShouldBeOfType<OutboundFetchBlockedException>();
    }

    [Fact]
    public async Task ResponsesLargerThanTheLimit_AreNotRead()
    {
        await using var server = await StartServerAsync();
        var port = new Uri(Address(server)).Port;
        var options = new OutboundFetchOptions { AllowedHosts = ["localhost"], MaxResponseBytes = 1024 };
        using var client = Client(options);

        await Should.ThrowAsync<HttpRequestException>(() => client.GetByteArrayAsync($"http://localhost:{port}/big"));
    }

    private static HttpClient Client(OutboundFetchOptions options) =>
        new(OutboundFetch.CreateHandler(options)) { MaxResponseContentBufferSize = options.MaxResponseBytes };

    private static async Task<WebApplication> StartServerAsync()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        var app = builder.Build();
        app.MapGet("/ok", () => "ok");
        app.MapGet("/metadata", () => Results.Redirect("http://169.254.169.254/latest/meta-data/"));
        app.MapGet("/big", () => Results.Bytes(new byte[64 * 1024]));
        await app.StartAsync();
        return app;
    }

    private static string Address(WebApplication app) =>
        app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
}
