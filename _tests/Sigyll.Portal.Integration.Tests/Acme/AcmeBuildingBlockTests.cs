#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Sigyll.Portal.Services.Acme;

namespace Sigyll.Portal.Integration.Tests.Acme;

/// <summary>The parts of the ACME server that need no host: account keys and the http-01 fetch rules.</summary>
public class AcmeBuildingBlockTests
{
    [Fact]
    public void AJwkThumbprint_CoversOnlyTheRequiredMembers_InRfc7638Order()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var p = rsa.ExportParameters(false);
        var (n, e) = (TestAcmeClient.B64(p.Modulus), TestAcmeClient.B64(p.Exponent));
        var expected = TestAcmeClient.B64(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes($$"""{"e":"{{e}}","kty":"RSA","n":"{{n}}"}""")));

        // Members in another order, with ones a thumbprint leaves out.
        using var jwk = JsonDocument.Parse($$"""{"n":"{{n}}","kid":"2011-04-29","alg":"RS256","kty":"RSA","use":"sig","e":"{{e}}"}""");
        var key = AcmeJwk.Parse(jwk.RootElement);
        key.Thumbprint.ShouldBe(expected);
        // The member name with its quotes: the letters alone can turn up in a key's base64.
        key.CanonicalJson.ShouldNotContain("\"kid\"");
        AcmeJwk.FromCanonicalJson(key.CanonicalJson).Thumbprint.ShouldBe(expected);
        key.Supports("RS256").ShouldBeTrue();
        key.Supports("ES256").ShouldBeFalse();
        key.ExportSubjectPublicKeyInfo().ShouldBe(rsa.ExportSubjectPublicKeyInfo());
    }


    [Theory]
    [InlineData("""{"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}""")]   // not on the curve
    [InlineData("""{"kty":"EC","crv":"secp256k1","x":"AA","y":"AA"}""")]
    [InlineData("""{"kty":"RSA","n":"AQAB","e":"AQAB"}""")]                     // far too small
    [InlineData("""{"kty":"oct","k":"c2VjcmV0"}""")]                            // a symmetric key
    [InlineData("""{"kty":"OKP","crv":"Ed25519","x":"AA"}""")]
    [InlineData("""{"kty":"RSA","n":"AQAB","e":"AQAB","d":"AQAB"}""")]          // a private key
    [InlineData("""{"kty":"RSA","n":"AQ==","e":"AQAB"}""")]                     // padded base64
    [InlineData("""["EC"]""")]
    public void AKeyTheServerDoesNotAccept_IsABadPublicKey(string json)
    {
        using var jwk = JsonDocument.Parse(json);
        Should.Throw<AcmeProblemException>(() => AcmeJwk.Parse(jwk.RootElement)).Type.ShouldBe("badPublicKey");
    }

    [Theory]
    [InlineData("http://www.example.org/.well-known/acme-challenge/t", true)]
    [InlineData("http://www.example.org:80/x", true)]
    [InlineData("https://www.example.org/.well-known/acme-challenge/t", false)]
    [InlineData("http://www.example.org:8080/.well-known/acme-challenge/t", false)]
    [InlineData("http://www.example.org:443/x", false)]
    [InlineData("http://user:secret@www.example.org/x", false)]
    [InlineData("http://127.0.0.1/x", false)]
    [InlineData("http://[::1]/x", false)]
    [InlineData("http://169.254.169.254/latest/meta-data", false)]
    [InlineData("ftp://www.example.org/x", false)]
    [InlineData("file:///etc/passwd", false)]
    public void OnlyPlainHttpOnPort80ToADnsName_IsFetched(string url, bool allowed) =>
        (AcmeHttp01Validator.CheckUrl(new Uri(url)) is null).ShouldBe(allowed);

    private static AcmeHttp01Validator Validator(HttpMessageHandler handler, Action<AcmeOptions.Http01Options>? configure = null)
    {
        var services = new ServiceCollection();
        services.AddHttpClient(AcmeHttp01Validator.ClientName).ConfigurePrimaryHttpMessageHandler(() => handler);
        services.Configure<AcmeOptions>(options => configure?.Invoke(options.Http01));
        var provider = services.BuildServiceProvider();
        return new AcmeHttp01Validator(provider.GetRequiredService<IHttpClientFactory>(),
            provider.GetRequiredService<IOptionsMonitor<AcmeOptions>>(), NullLogger<AcmeHttp01Validator>.Instance);
    }

    [Fact]
    public async Task TheResponse_MustBeExactlyTheKeyAuthorization_GiveOrTakeTrailingWhitespace()
    {
        var web = new FakeWeb();
        var validator = Validator(web);
        web.ServeChallenge("a.example.org", "tok1", "tok1.thumb\r\n");
        web.ServeChallenge("a.example.org", "tok2", "tok2.other");
        web.ServeChallenge("a.example.org", "tok3", " tok3.thumb");
        web.ServeChallenge("a.example.org", "tok4", "tok4.thumb" + new string(' ', 5000));

        (await validator.ValidateAsync("a.example.org", "tok1", "tok1.thumb")).Valid.ShouldBeTrue();
        (await validator.ValidateAsync("a.example.org", "tok2", "tok2.thumb")).ErrorType.ShouldBe("unauthorized");
        (await validator.ValidateAsync("a.example.org", "tok3", "tok3.thumb")).ErrorType.ShouldBe("unauthorized");
        (await validator.ValidateAsync("a.example.org", "tok4", "tok4.thumb")).ErrorType.ShouldBe("unauthorized");   // too large
        (await validator.ValidateAsync("a.example.org", "none", "none.thumb")).ErrorType.ShouldBe("unauthorized");   // 404
        web.Fetched.ShouldAllBe(u => u.Scheme == "http" && u.Port == 80 && u.Host == "a.example.org");
    }

    [Fact]
    public async Task Redirects_AreFollowedOnlyToPlainHttpOnPort80_AndOnlyAFew()
    {
        var web = new FakeWeb();
        var validator = Validator(web);
        const string path = AcmeHttp01Validator.WellKnownPath;

        // One hop to another host, and a relative one: fine.
        web.Redirect("a.example.org", path + "ok", "http://b.example.org/elsewhere");
        web.Serve("b.example.org", "/elsewhere", "ok.thumb");
        (await validator.ValidateAsync("a.example.org", "ok", "ok.thumb")).Valid.ShouldBeTrue();
        web.Redirect("a.example.org", path + "rel", "/moved", HttpStatusCode.PermanentRedirect);
        web.Serve("a.example.org", "/moved", "rel.thumb");
        (await validator.ValidateAsync("a.example.org", "rel", "rel.thumb")).Valid.ShouldBeTrue();

        // To HTTPS, another port, an IP address, or a URL with credentials: not followed.
        var before = web.Fetched.Count;
        foreach (var (token, target) in new[]
        {
            ("tls", "https://b.example.org/elsewhere"),
            ("port", "http://b.example.org:8080/elsewhere"),
            ("loop", "http://127.0.0.1/elsewhere"),
            ("meta", "http://169.254.169.254/latest/meta-data/"),
            ("v6", "http://[::1]/elsewhere"),
            ("cred", "http://user:secret@b.example.org/elsewhere"),
            ("file", "file:///etc/passwd"),
        })
        {
            web.Redirect("a.example.org", path + token, target);
            var result = await validator.ValidateAsync("a.example.org", token, "ok.thumb");
            result.Valid.ShouldBeFalse(target);
            result.ErrorType.ShouldBe("connection", target);
        }
        web.Fetched.Count.ShouldBe(before + 7);   // each first request, and nothing after it

        // A chain longer than the limit (2 by default) stops.
        web.Redirect("a.example.org", path + "chain", "http://a.example.org/1");
        web.Redirect("a.example.org", "/1", "http://a.example.org/2");
        web.Redirect("a.example.org", "/2", "http://a.example.org/3");
        web.Serve("a.example.org", "/3", "chain.thumb");
        (await validator.ValidateAsync("a.example.org", "chain", "chain.thumb")).ErrorType.ShouldBe("connection");
        web.Fetched.ShouldNotContain(u => u.AbsolutePath == "/3");
    }

    [Fact]
    public async Task ANameThatResolvesToThisMachine_IsNotConnectedTo()
    {
        // The real handler, with its address rules: localhost resolves to loopback, which is refused before any
        // connection is made.
        using var handler = AcmeHttp01Validator.CreateHandler(new AcmeOptions.Http01Options { TimeoutSeconds = 5 });
        handler.UseProxy.ShouldBeFalse();
        handler.AllowAutoRedirect.ShouldBeFalse();
        var validator = Validator(handler);

        var result = await validator.ValidateAsync("localhost", "tok", "tok.thumb");
        result.Valid.ShouldBeFalse();
        result.ErrorType.ShouldBe("connection");
        result.Detail!.ShouldContain("does not resolve to a public address");
    }

    [Fact]
    public async Task ANameThatDoesNotResolve_IsAnsweredLikeOneOnThisNetwork()
    {
        using var handler = AcmeHttp01Validator.CreateHandler(new AcmeOptions.Http01Options { TimeoutSeconds = 5 });
        var validator = Validator(handler);

        var onThisNetwork = await validator.ValidateAsync("localhost", "tok", "tok.thumb");
        // ".invalid" never resolves (RFC 6761).
        var unknown = await validator.ValidateAsync("nowhere.invalid", "tok", "tok.thumb");

        unknown.ErrorType.ShouldBe(onThisNetwork.ErrorType);
        unknown.Detail!.Replace("nowhere.invalid", "localhost").ShouldBe(onThisNetwork.Detail);
    }

    [Theory]
    [InlineData("10.1.2.3")]
    [InlineData("172.16.0.1")]
    [InlineData("192.168.1.1")]
    [InlineData("127.0.0.1")]
    [InlineData("100.64.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("0.0.0.0")]
    [InlineData("224.0.0.1")]
    [InlineData("::1")]
    [InlineData("fe80::1")]
    [InlineData("fc00::1")]
    [InlineData("::ffff:10.0.0.1")]
    public void NonPublicAddresses_AreRefused(string address) =>
        Sigyll.ServiceDefaults.OutboundFetch.IsRefused(IPAddress.Parse(address), blockPrivate: true).ShouldBeTrue();

    [Theory]
    [InlineData("www.example.org", true)]
    [InlineData("a-b.c1.example", true)]
    [InlineData("xn--bcher-kva.example", true)]
    [InlineData("example", false)]
    [InlineData("*.example.org", false)]
    [InlineData("a..example.org", false)]
    [InlineData("a.example.org.", false)]
    [InlineData("a b.example.org", false)]
    [InlineData("a.example.org/path", false)]
    [InlineData("a.example.org:8080", false)]
    [InlineData("user@a.example.org", false)]
    [InlineData("10.0.0.1", false)]
    public void OrderNames_AreFullyQualifiedAsciiHostNames(string name, bool accepted) =>
        (AcmeService.DescribeBadDnsName(name) is null).ShouldBe(accepted);
}
