#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.ApiAccess;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests.ApiAccess;

/// <summary>
/// API access end to end over PostgreSQL: an account registers an app with a public key, staff approve it, the app
/// gets a token from /connect/token with a signed assertion and calls /api/v1 with it.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class ApiAccessTests(PortalApp app)
{
    private const string Audience = "https://localhost/";
    private const string Profiles = "/api/v1/profiles";

    [Fact]
    public async Task AnApprovedApp_GetsAToken_AndCallsTheApi()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true);
        using var http = Api();

        var token = await TokenAsync(http, Assertion(client, key));

        token.Status.ShouldBe(HttpStatusCode.OK, token.Body);
        token.Json.GetProperty("token_type").GetString().ShouldBe("DPoP");
        token.Json.GetProperty("expires_in").GetInt32().ShouldBeInRange(1, (int)Services.ApiAccess.ApiAccess.AccessTokenLifetime.TotalSeconds);
        token.Json.TryGetProperty("refresh_token", out _).ShouldBeFalse();

        var call = await CallAsync(http, token.AccessToken);
        call.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await call.Content.ReadAsStringAsync()).ShouldBe("""{"profiles":[],"limits":{"certificatesPerHour":20,"certificatesPerDay":100,"requestsPerMinute":120}}""");
    }

    [Fact]
    public async Task AnRsaKeyUploadedAsAJwk_Works()
    {
        using var key = RSA.Create(2048);
        var p = key.ExportParameters(false);
        var jwk = $$"""{"kty":"RSA","kid":"rsa-1","n":"{{Base64UrlEncoder.Encode(p.Modulus)}}","e":"{{Base64UrlEncoder.Encode(p.Exponent)}}","exp":{{TestKeys.Exp()}}}""";
        var client = await RegisterAsync(jwk, approve: true);
        using var http = Api();

        var token = await TokenAsync(http, Assertion(client, new RsaSecurityKey(key) { KeyId = "rsa-1" }, SecurityAlgorithms.RsaSha256));

        token.Status.ShouldBe(HttpStatusCode.OK, token.Body);
    }

    [Fact]
    public async Task AKeyUploadedWithoutAKeyId_IsFoundByItsThumbprint()
    {
        // A P-384 public JWK with no "kid": the portal names it by its RFC 7638 thumbprint, which the app works out for itself.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var p = key.ExportParameters(false);
        var (x, y) = (Base64UrlEncoder.Encode(p.Q.X), Base64UrlEncoder.Encode(p.Q.Y));
        var client = await RegisterAsync($$"""{"kty":"EC","crv":"P-384","x":"{{x}}","y":"{{y}}","exp":{{TestKeys.Exp()}}}""", approve: true);
        var thumbprint = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(
            $$"""{"crv":"P-384","kty":"EC","x":"{{x}}","y":"{{y}}"}""")));
        client.Keys.ShouldHaveSingleItem().KeyId.ShouldBe(thumbprint);
        using var http = Api();

        var token = await TokenAsync(http, Assertion(client, key, keyId: thumbprint, algorithm: SecurityAlgorithms.EcdsaSha384));

        token.Status.ShouldBe(HttpStatusCode.OK, token.Body);
        (await CallAsync(http, token.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task AnAssertion_IsCheckedAgainstEveryKeyOfItsApp_WhateverKeyIdItNames()
    {
        using var first = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var second = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var owner = await NewOwnerAsync();
        var client = await RegisterAsync(TestKeys.Certificate(first), approve: true, owner);
        await WithServiceAsync(s => s.AddKeysAsync(owner, client.Id, TestKeys.Certificate(second)));
        using var http = Api();

        // No key id, or one the app never registered: the signature still has to be one of the app's own keys'.
        foreach (var key in new[] { first, second })
        {
            var unnamed = await TokenAsync(http, Assertion(client, new ECDsaSecurityKey(key), SecurityAlgorithms.EcdsaSha256));
            unnamed.Status.ShouldBe(HttpStatusCode.OK, unnamed.Body);
            var misnamed = await TokenAsync(http, Assertion(client, key, keyId: "not-registered"));
            misnamed.Status.ShouldBe(HttpStatusCode.OK, misnamed.Body);
        }

        (await TokenAsync(http, Assertion(client, new ECDsaSecurityKey(stranger), SecurityAlgorithms.EcdsaSha256))).ShouldBeRefused();
        (await TokenAsync(http, Assertion(client, stranger, keyId: "not-registered"))).ShouldBeRefused();
    }

    [Theory]
    [InlineData(SecurityAlgorithms.RsaSha256)]
    [InlineData(SecurityAlgorithms.RsaSha384)]
    [InlineData(SecurityAlgorithms.RsaSha512)]
    [InlineData(SecurityAlgorithms.RsaSsaPssSha256)]
    [InlineData(SecurityAlgorithms.RsaSsaPssSha384)]
    [InlineData(SecurityAlgorithms.RsaSsaPssSha512)]
    public async Task AnRsaKey_SignsWithAnyOfItsAlgorithms(string algorithm)
    {
        using var key = RSA.Create(2048);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true);
        using var http = Api();

        var token = await TokenAsync(http, Assertion(client, new RsaSecurityKey(key) { KeyId = client.Keys[0].KeyId }, algorithm));

        token.Status.ShouldBe(HttpStatusCode.OK, token.Body);
    }

    [Fact]
    public async Task AnAppWaitingForApproval_GetsNoToken()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: false);
        using var http = Api();

        (await TokenAsync(http, Assertion(client, key))).ShouldBeRefused();
    }

    [Fact]
    public async Task ASuspendedApp_GetsNoToken_AndTheTokenItHoldsIsRefused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true);
        using var http = Api();
        var held = await TokenAsync(http, Assertion(client, key));
        held.Status.ShouldBe(HttpStatusCode.OK, held.Body);

        await WithServiceAsync(s => s.SuspendAsync(Staff, client.Id));

        (await TokenAsync(http, Assertion(client, key))).ShouldBeRefused();
        (await CallAsync(http, held.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        // Approved again, it works again.
        await WithServiceAsync(s => s.ApproveAsync(Staff, client.Id));
        (await TokenAsync(http, Assertion(client, key))).Status.ShouldBe(HttpStatusCode.OK);
        (await CallAsync(http, held.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task AnAssertionSignedWithAnotherKey_IsRefused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true);
        using var http = Api();

        (await TokenAsync(http, Assertion(client, other))).ShouldBeRefused();
        // Signed by a key registered for a different app.
        var stranger = await RegisterAsync(TestKeys.Certificate(other), approve: true);
        (await TokenAsync(http, Assertion(client, other, keyId: stranger.Keys[0].KeyId))).ShouldBeRefused();
    }

    [Theory]
    [InlineData("https://localhost/connect/token")]
    [InlineData("https://another.example/")]
    public async Task AnAssertionForAnotherAudience_IsRefused(string audience)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true);
        using var http = Api();

        (await TokenAsync(http, Assertion(client, key, audience: audience))).ShouldBeRefused();
    }

    [Fact]
    public async Task ARequestThatNamesAnotherHost_DoesNotMakeThatHostTheAudience()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true);
        using var http = app.Factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://another.example"), AllowAutoRedirect = false, HandleCookies = false,
        });
        const string there = "https://another.example/connect/token";

        // What an app signed for someone else is no use here, and neither is a proof made for them.
        (await TokenAsync(http, Assertion(client, key, audience: "https://another.example/"), dpop: Proof(TestDpop.Key, "POST", there))).ShouldBeRefused();
        (await TokenAsync(http, Assertion(client, key), dpop: Proof(TestDpop.Key, "POST", there))).ShouldBeRefused();
        (await TokenAsync(http, Assertion(client, key))).Status.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task AnExpiredAssertion_OrOneValidForTooLong_IsRefused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true);
        using var http = Api();

        (await TokenAsync(http, Assertion(client, key, expires: DateTime.UtcNow.AddMinutes(-10)))).ShouldBeRefused();
        (await TokenAsync(http, Assertion(client, key, expires: DateTime.UtcNow.AddHours(1)))).ShouldBeRefused();
        (await TokenAsync(http, Assertion(client, key, expires: DateTime.UtcNow.AddMinutes(4)))).Status.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task AnAssertionSentTwice_IsRefusedTheSecondTime()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true);
        using var http = Api();
        var assertion = Assertion(client, key);

        (await TokenAsync(http, assertion)).Status.ShouldBe(HttpStatusCode.OK);
        (await TokenAsync(http, assertion)).ShouldBeRefused();
        // The same identifier in a newly signed assertion is the same replay.
        var identifier = Guid.NewGuid().ToString("N");
        (await TokenAsync(http, Assertion(client, key, identifier: identifier))).Status.ShouldBe(HttpStatusCode.OK);
        (await TokenAsync(http, Assertion(client, key, identifier: identifier))).ShouldBeRefused();
    }

    [Fact]
    public async Task AnAssertionWithoutAnIdentifier_OrOfTheWrongType_IsRefused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true);
        using var http = Api();

        (await TokenAsync(http, Assertion(client, key, identifier: ""))).ShouldBeRefused();
        (await TokenAsync(http, Assertion(client, key, type: "JWT"))).ShouldBeRefused();
        (await TokenAsync(http, Assertion(client, key, subject: "someone-else"))).ShouldBeRefused();
    }

    [Fact]
    public async Task ARequestWithoutAnAssertion_IsRefused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true);
        using var http = Api();

        (await PostTokenAsync(http, new()
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = client.ClientId,
            ["scope"] = Services.ApiAccess.ApiAccess.IssueScope,
        })).ShouldBeRefused();
        (await PostTokenAsync(http, new()
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = client.ClientId,
            ["client_secret"] = client.ClientId,
        })).ShouldBeRefused();
        (await PostTokenAsync(http, new()
        {
            ["grant_type"] = "password",
            ["username"] = PortalApp.BootstrapAdmin,
            ["password"] = PortalApp.Password,
        })).ShouldBeRefused();
    }

    [Fact]
    public async Task ATokenAskedForWithADpopProof_IsBoundToItsKey()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var dpop = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true);
        using var http = Api();

        var token = await TokenAsync(http, Assertion(client, key), dpop: Proof(dpop, "POST", TokenUrl));

        token.Status.ShouldBe(HttpStatusCode.OK, token.Body);
        token.Json.GetProperty("token_type").GetString().ShouldBe("DPoP");
        var held = token.AccessToken;

        // With a new proof from the same key for this request, it works, time after time.
        (await CallAsync(http, held, "DPoP", Proof(dpop, "GET", ProfilesUrl, held))).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await CallAsync(http, held, "DPoP", Proof(dpop, "GET", ProfilesUrl, held))).StatusCode.ShouldBe(HttpStatusCode.OK);
        // The query is not part of the address a proof names.
        (await CallAsync(http, held, "DPoP", Proof(dpop, "GET", ProfilesUrl + "?a=b#c", held))).StatusCode.ShouldBe(HttpStatusCode.OK);

        // A call with no token, or with something that is no token of the portal's, is told to come with DPoP.
        var none = await http.GetAsync(Profiles);
        none.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        none.Headers.WwwAuthenticate.ShouldAllBe(challenge => challenge.Scheme == "DPoP");
        none.Headers.WwwAuthenticate.ToString().ShouldContain("algs=\"ES256 ");
        var unknown = await CallAsync(http, "not-a-token", "DPoP");
        unknown.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        unknown.Headers.WwwAuthenticate.ShouldAllBe(challenge => challenge.Scheme == "DPoP");
        unknown.Headers.WwwAuthenticate.ToString().ShouldContain("algs=\"ES256 ");

        // A copied token is no use as a plain Bearer token, without a proof, or with another key's proof.
        var bearer = await CallAsync(http, held, "Bearer");
        bearer.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        bearer.Headers.WwwAuthenticate.ToString().ShouldStartWith("DPoP error=\"invalid_token\"");
        bearer.Headers.WwwAuthenticate.ToString().ShouldContain("algs=\"ES256 ");
        bearer.Content.Headers.ContentType?.MediaType.ShouldBe("application/problem+json");
        (await ShouldBeAnInvalidProofAsync(await CallAsync(http, held, "DPoP", NoProof))).ShouldContain("one DPoP proof");
        (await ShouldBeAnInvalidProofAsync(await CallAsync(http, held, "DPoP", Proof(other, "GET", ProfilesUrl, held)))).ShouldContain("different key");

        // A proof is for one request: this method, this address, this token, now, once.
        await ShouldBeAnInvalidProofAsync(await CallAsync(http, held, "DPoP", Proof(dpop, "POST", ProfilesUrl, held)));
        await ShouldBeAnInvalidProofAsync(await CallAsync(http, held, "DPoP", Proof(dpop, "GET", "https://localhost/api/v1/certificates", held)));
        await ShouldBeAnInvalidProofAsync(await CallAsync(http, held, "DPoP", Proof(dpop, "GET", "https://another.example/api/v1/profiles", held)));
        await ShouldBeAnInvalidProofAsync(await CallAsync(http, held, "DPoP", Proof(dpop, "GET", ProfilesUrl)));
        await ShouldBeAnInvalidProofAsync(await CallAsync(http, held, "DPoP", Proof(dpop, "GET", ProfilesUrl, held + "x")));
        await ShouldBeAnInvalidProofAsync(await CallAsync(http, held, "DPoP", Proof(dpop, "GET", ProfilesUrl, held, issuedAt: DateTime.UtcNow.AddMinutes(-5))));
        await ShouldBeAnInvalidProofAsync(await CallAsync(http, held, "DPoP", Proof(dpop, "GET", ProfilesUrl, held, issuedAt: DateTime.UtcNow.AddMinutes(5))));
        await ShouldBeAnInvalidProofAsync(await CallAsync(http, held, "DPoP", Proof(dpop, "GET", ProfilesUrl, held, type: "JWT")));
        await ShouldBeAnInvalidProofAsync(await CallAsync(http, held, "DPoP", Proof(dpop, "GET", ProfilesUrl, held, identifier: "")));
        var once = Proof(dpop, "GET", ProfilesUrl, held);
        (await CallAsync(http, held, "DPoP", once)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await ShouldBeAnInvalidProofAsync(await CallAsync(http, held, "DPoP", once))).ShouldContain("used before");
    }

    [Fact]
    public async Task TheTokenEndpoint_RefusesABadDpopProof()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var dpop = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true);
        using var http = Api();

        async Task RefusedAsync(string proof)
        {
            var reply = await TokenAsync(http, Assertion(client, key), dpop: proof);
            reply.Status.ShouldBe(HttpStatusCode.BadRequest, reply.Body);
            reply.Json.GetProperty("error").GetString().ShouldBe("invalid_dpop_proof");
            reply.Json.TryGetProperty("access_token", out _).ShouldBeFalse();
        }

        await RefusedAsync("not-a-jwt");
        await RefusedAsync(Proof(dpop, "GET", TokenUrl));
        await RefusedAsync(Proof(dpop, "POST", "https://localhost/connect/other"));
        await RefusedAsync(Proof(dpop, "POST", TokenUrl, type: "JWT"));
        await RefusedAsync(Proof(dpop, "POST", TokenUrl, issuedAt: DateTime.UtcNow.AddMinutes(-5)));
        await RefusedAsync(Proof(dpop, "POST", TokenUrl, identifier: ""));
        await RefusedAsync(Proof(dpop, "POST", TokenUrl, withPrivateKey: true));
        // Signed by one key, carrying another's public key.
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await RefusedAsync(Proof(dpop, "POST", TokenUrl, publicKeyOf: other));
        // A proof gets one token.
        var once = Proof(dpop, "POST", TokenUrl);
        (await TokenAsync(http, Assertion(client, key), dpop: once)).Status.ShouldBe(HttpStatusCode.OK);
        await RefusedAsync(once);
    }

    [Fact]
    public async Task WithoutAProof_NoTokenIsGiven_AndAnUnboundTokenIsNotTaken()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true);
        using var http = Api();

        var none = await TokenAsync(http, Assertion(client, key), dpop: NoProof);
        none.Status.ShouldBe(HttpStatusCode.BadRequest, none.Body);
        none.Json.GetProperty("error").GetString().ShouldBe("invalid_dpop_proof");
        none.Json.TryGetProperty("access_token", out _).ShouldBeFalse();

        // A portal with ApiAccess:RequireDpop switched off still gives plain Bearer tokens, and takes them.
        await using var lenient = app.Factory.WithWebHostBuilder(host => host.UseSetting("ApiAccess:RequireDpop", "false"));
        using var optional = lenient.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false,
            HandleCookies = false,
        });
        var unbound = await TokenAsync(optional, Assertion(client, key), dpop: NoProof);
        unbound.Status.ShouldBe(HttpStatusCode.OK, unbound.Body);
        unbound.Json.GetProperty("token_type").GetString().ShouldBe("Bearer");
        (await CallAsync(optional, unbound.AccessToken, "Bearer")).StatusCode.ShouldBe(HttpStatusCode.OK);
        // It is not bound to any key, so it is not taken under the DPoP scheme.
        var asDpop = await CallAsync(optional, unbound.AccessToken, "DPoP");
        asDpop.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        asDpop.Headers.WwwAuthenticate.ToString().ShouldStartWith("DPoP error=\"invalid_token\"");
        // There a token bound to a key works as well.
        var bound = await TokenAsync(optional, Assertion(client, key));
        (await CallAsync(optional, bound.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.OK);

        // The portal as it comes does not take the unbound token.
        var refused = await CallAsync(http, unbound.AccessToken, "Bearer");
        refused.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        refused.Headers.WwwAuthenticate.ToString().ShouldStartWith("DPoP error=\"invalid_token\"");
    }

    [Fact]
    public async Task TheServerMetadata_ListsTheDpopAlgorithms()
    {
        using var http = Api();

        var metadata = JsonDocument.Parse(await http.GetStringAsync("/.well-known/oauth-authorization-server")).RootElement;

        metadata.GetProperty("dpop_signing_alg_values_supported").EnumerateArray().Select(a => a.GetString())
            .ShouldBe(Dpop.Algorithms);
        metadata.GetProperty("token_endpoint_auth_methods_supported").EnumerateArray().Select(a => a.GetString())
            .ShouldBe(["private_key_jwt"]);
    }

    [Fact]
    public async Task TheApi_RefusesACallWithoutAToken_WithAStatusAndNoPage()
    {
        using var http = Api();

        var none = await http.GetAsync(Profiles);
        none.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await none.Content.ReadAsStringAsync()).ShouldNotContain("<html", Case.Insensitive);

        (await CallAsync(http, "not-a-token")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ATokenWithoutTheScope_CannotCallTheApi()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true);
        using var http = Api();

        var token = await PostTokenAsync(http, new()
        {
            ["grant_type"] = "client_credentials",
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = Assertion(client, key),
        });
        token.Status.ShouldBe(HttpStatusCode.OK, token.Body);

        (await CallAsync(http, token.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        // A scope the portal does not have is refused outright.
        (await TokenAsync(http, Assertion(client, key), scope: "everything")).ShouldBeRefused();
    }

    [Fact]
    public async Task AKeyPastItsExpiry_GetsNoToken_AndItsReplacementDoes()
    {
        using var old = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var replacement = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var owner = await NewOwnerAsync();
        var expires = DateTimeOffset.UtcNow.AddDays(20);
        var client = await RegisterAsync(TestKeys.Certificate(old, expires), approve: true, owner);
        client.Keys.ShouldHaveSingleItem().ExpiresAt.ShouldBe(expires.UtcDateTime, TimeSpan.FromSeconds(1));
        using var http = Api();
        (await TokenAsync(http, Assertion(client, old))).Status.ShouldBe(HttpStatusCode.OK);

        // Time passes: the key's expiry is behind us.
        var lapsed = DateTime.UtcNow.AddDays(-2);
        using (var scope = app.Factory.Services.CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<PortalDbContext>().ApiClientKeys
                .Where(k => k.ApiClientId == client.Id)
                .ExecuteUpdateAsync(k => k.SetProperty(x => x.ExpiresAt, lapsed));
        }

        var refused = await TokenAsync(http, Assertion(client, old));
        refused.ShouldBeRefused();
        refused.Json.GetProperty("error").GetString().ShouldBe("invalid_client");
        refused.Json.GetProperty("error_description").GetString()!.ShouldContain($"expired on {lapsed:yyyy-MM-dd}");
        // The same without a key identifier in the assertion.
        (await TokenAsync(http, Assertion(client, new ECDsaSecurityKey(old), SecurityAlgorithms.EcdsaSha256)))
            .Json.GetProperty("error_description").GetString()!.ShouldContain("expired on");

        // The owner adds a new key: it works, the old one still does not.
        await WithServiceAsync(s => s.AddKeysAsync(owner, client.Id, TestKeys.Certificate(replacement)));
        var mine = (await WithServiceAsync(s => s.ListMineAsync(owner))).ShouldHaveSingleItem();
        var again = await TokenAsync(http, Assertion(client, replacement, keyId: mine.Keys[1].KeyId));
        again.Status.ShouldBe(HttpStatusCode.OK, again.Body);
        (await TokenAsync(http, Assertion(client, old))).ShouldBeRefused();
    }

    [Fact]
    public async Task AKeyWithNoExpiry_OrOneTooFarAway_IsNotRegistered()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var owner = await NewOwnerAsync();

        (await Should.ThrowAsync<ApiClientException>(() => WithServiceAsync(s => s.RegisterAsync(owner, "My app", key.ExportSubjectPublicKeyInfoPem()))))
            .Message.ShouldContain("does not say when it expires");
        (await Should.ThrowAsync<ApiClientException>(() => WithServiceAsync(s =>
                s.RegisterAsync(owner, "My app", TestKeys.Certificate(key, DateTimeOffset.UtcNow.AddDays(400))))))
            .Message.ShouldContain("more than one year away");
        (await WithServiceAsync(s => s.ListMineAsync(owner))).ShouldBeEmpty();
    }

    [Fact]
    public async Task AKeyCanBeReplaced_WithoutAGap()
    {
        using var first = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var second = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var owner = await NewOwnerAsync();
        var client = await RegisterAsync(TestKeys.Certificate(first), approve: true, owner);
        using var http = Api();

        await WithServiceAsync(s => s.AddKeysAsync(owner, client.Id, TestKeys.Certificate(second)));
        (await TokenAsync(http, Assertion(client, first))).Status.ShouldBe(HttpStatusCode.OK);
        var withSecond = await TokenAsync(http, Assertion(client, second, algorithm: SecurityAlgorithms.EcdsaSha384));
        withSecond.Status.ShouldBe(HttpStatusCode.OK, withSecond.Body);

        await WithServiceAsync(s => s.RemoveKeyAsync(owner, client.Id, client.Keys[0].Id));
        (await TokenAsync(http, Assertion(client, first))).ShouldBeRefused();
        (await TokenAsync(http, Assertion(client, second, algorithm: SecurityAlgorithms.EcdsaSha384))).Status.ShouldBe(HttpStatusCode.OK);

        // The only key left stays until its replacement is there.
        var mine = (await WithServiceAsync(s => s.ListMineAsync(owner))).ShouldHaveSingleItem();
        var last = mine.Keys.ShouldHaveSingleItem();
        (await Should.ThrowAsync<ApiClientException>(() => WithServiceAsync(s => s.RemoveKeyAsync(owner, client.Id, last.Id))))
            .Message.ShouldContain("only key");
    }

    [Fact]
    public async Task Registration_TakesPublicKeysOnly_AndWaitsForStaff()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var owner = await NewOwnerAsync();

        (await Should.ThrowAsync<ApiClientException>(() => WithServiceAsync(s => s.RegisterAsync(owner, "My app", key.ExportPkcs8PrivateKeyPem()))))
            .Message.ShouldContain("private key");
        await Should.ThrowAsync<ApiClientException>(() => WithServiceAsync(s => s.RegisterAsync(owner, " ", TestKeys.Certificate(key))));
        (await WithServiceAsync(s => s.ListMineAsync(owner))).ShouldBeEmpty();

        var certificate = TestKeys.Certificate(key);
        var client = await WithServiceAsync(s => s.RegisterAsync(owner, "  My app ", certificate));

        client.Name.ShouldBe("My app");
        client.Status.ShouldBe(ApiClientStatus.Pending);
        client.ClientId.ShouldStartWith("api-");
        client.DecidedBy.ShouldBeNull();
        // Nothing private was kept.
        client.Keys.ShouldHaveSingleItem().KeyJson.ShouldNotContain("\"d\"");
        (await Should.ThrowAsync<ApiClientException>(() => WithServiceAsync(s => s.AddKeysAsync(owner, client.Id, certificate))))
            .Message.ShouldContain("already has that key");
    }

    [Fact]
    public async Task AKeyUploadedAgainWithAnotherExpiry_TakesThatExpiry()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var owner = await NewOwnerAsync();
        var client = await RegisterAsync(TestKeys.Certificate(key, DateTimeOffset.UtcNow.AddDays(10)), approve: true, owner);
        var later = DateTimeOffset.UtcNow.AddDays(300);

        // The same key in a new certificate, together with a key the app does not have yet.
        var change = await WithServiceAsync(s => s.AddKeysAsync(owner, client.Id,
            TestKeys.Certificate(key, later) + "\n" + TestKeys.Certificate(other)));

        change.ShouldBe((1, 1));
        var keys = (await WithServiceAsync(s => s.ListMineAsync(owner))).ShouldHaveSingleItem().Keys;
        keys.Count.ShouldBe(2);
        keys[0].Id.ShouldBe(client.Keys[0].Id);
        keys[0].KeyId.ShouldBe(client.Keys[0].KeyId);
        keys[0].ExpiresAt.ShouldBe(later.UtcDateTime, TimeSpan.FromSeconds(1));
        // Each key keeps what was uploaded for it, and the first now holds the newer certificate.
        keys[0].Uploaded!.ShouldStartWith("-----BEGIN CERTIFICATE-----");
        keys[0].Uploaded.ShouldNotBe(client.Keys[0].Uploaded);
        keys[1].Uploaded!.ShouldStartWith("-----BEGIN CERTIFICATE-----");
        using var http = Api();
        (await TokenAsync(http, Assertion(client, key))).Status.ShouldBe(HttpStatusCode.OK);
        (await app.AuditEventsAsync(owner.Identity!.Name!)).ShouldContain(e => e.Detail!.Contains("new expiry for"));
    }

    [Fact]
    public async Task OnlyTheOwner_ManagesAnAppsKeys_AndOnlyStaffDecide()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var intruderKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var owner = await NewOwnerAsync();
        var intruder = await NewOwnerAsync();
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true, owner);

        await Should.ThrowAsync<ApiClientException>(() => WithServiceAsync(s => s.AddKeysAsync(intruder, client.Id, TestKeys.Certificate(intruderKey))));
        await Should.ThrowAsync<ApiClientException>(() => WithServiceAsync(s => s.RemoveKeyAsync(intruder, client.Id, client.Keys[0].Id)));
        await Should.ThrowAsync<UnauthorizedAccessException>(() => WithServiceAsync(s => s.ApproveAsync(owner, client.Id)));
        await Should.ThrowAsync<UnauthorizedAccessException>(() => WithServiceAsync(s => s.SuspendAsync(owner, client.Id)));
        await Should.ThrowAsync<UnauthorizedAccessException>(() => WithServiceAsync(s => s.ListAllAsync(owner)));
        (await WithServiceAsync(s => s.ListMineAsync(intruder))).ShouldBeEmpty();

        using var http = Api();
        (await TokenAsync(http, Assertion(client, intruderKey))).ShouldBeRefused();
        (await TokenAsync(http, Assertion(client, key))).Status.ShouldBe(HttpStatusCode.OK);
        (await WithServiceAsync(s => s.ListAllAsync(Staff))).ShouldContain(l => l.Client.ClientId == client.ClientId && l.Owner == owner.Identity!.Name);
    }

    [Fact]
    public async Task EveryChange_GoesToTheAuditTrail()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var second = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var owner = await NewOwnerAsync();
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: true, owner);
        await WithServiceAsync(s => s.AddKeysAsync(owner, client.Id, TestKeys.Certificate(second)));
        await WithServiceAsync(s => s.RemoveKeyAsync(owner, client.Id, client.Keys[0].Id));
        await WithServiceAsync(s => s.SuspendAsync(Staff, client.Id));

        var events = await app.AuditEventsAsync(owner.Identity!.Name!);

        events.Select(e => e.Action).ShouldBe(
        [
            PortalAuditActions.ApiClientRegistered,
            PortalAuditActions.ApiClientApproved,
            PortalAuditActions.ApiClientKeyAdded,
            PortalAuditActions.ApiClientKeyRemoved,
            PortalAuditActions.ApiClientSuspended,
        ]);
        events.ShouldAllBe(e => e.Detail!.Contains(client.ClientId));
        events[1].Actor.ShouldBe(Staff.Identity!.Name);
    }

    [Fact]
    public async Task ThePages_AreForSignedInAccounts_AndTheStaffPageForStaff()
    {
        using var anonymous = app.Browser();
        (await Browser.GetAsync(anonymous, "/api-access")).Url.AbsolutePath.ShouldBe("/Account/Login");
        (await Browser.GetAsync(anonymous, "/ra/api-clients")).Url.AbsolutePath.ShouldBe("/Account/Login");

        var email = $"api-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        using var browser = app.Browser();
        await Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });

        var mine = await Browser.GetAsync(browser, "/api-access");
        mine.Url.AbsolutePath.ShouldBe("/api-access");
        mine.Html.ShouldContain("API Access");
        // With no app yet, the page says how it works and leads to the page that registers one.
        mine.Html.ShouldContain("Register your first app");
        mine.Html.ShouldContain("href=\"api-access/new\"");
        (await Browser.GetAsync(browser, "/api-access/new")).Html.ShouldContain("openssl req -x509");
        (await Browser.GetAsync(browser, "/ra/api-clients")).Url.AbsolutePath.ShouldBe("/Account/AccessDenied");

        // With an app registered, the page lists it with its client identifier and key.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var client = await RegisterAsync(TestKeys.Certificate(key), approve: false,
            Principal((await app.FindUserAsync(email))!.Id, email));
        var listed = await Browser.GetAsync(browser, "/api-access");
        listed.Html.ShouldContain(client.ClientId);
        listed.Html.ShouldContain($"href=\"api-access/{client.Id}\"");
        listed.Html.ShouldNotContain("Register your first app");

        // The app's own page has its key, and what was uploaded for it.
        var own = await Browser.GetAsync(browser, $"/api-access/{client.Id}");
        own.Html.ShouldContain(client.ClientId);
        own.Html.ShouldContain("EC P-256");
        own.Html.ShouldContain("Waiting for staff to approve it");
        own.Html.ShouldContain("-----BEGIN CERTIFICATE-----");

        // Another account's app is not shown.
        var stranger = await RegisterAsync(TestKeys.Certificate(key), approve: false);
        var others = await Browser.GetAsync(browser, $"/api-access/{stranger.Id}");
        others.Html.ShouldContain("not one of yours");
        others.Html.ShouldNotContain(stranger.ClientId);
    }

    // ---- helpers ----

    private static ClaimsPrincipal Staff { get; } = Principal("staff-id", "ra@example.test", "RA");

    private static ClaimsPrincipal Principal(string id, string name, params string[] roles) => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.NameIdentifier, id), new Claim(ClaimTypes.Name, name), .. roles.Select(r => new Claim(ClaimTypes.Role, r))],
        "test", ClaimTypes.Name, ClaimTypes.Role));

    private async Task<ClaimsPrincipal> NewOwnerAsync()
    {
        var email = $"owner-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        return Principal((await app.FindUserAsync(email))!.Id, email);
    }

    private async Task<ApiClient> RegisterAsync(string publicKey, bool approve, ClaimsPrincipal? owner = null)
    {
        owner ??= await NewOwnerAsync();
        var client = await WithServiceAsync(s => s.RegisterAsync(owner, "Test app", publicKey));
        if (approve)
            await WithServiceAsync(s => s.ApproveAsync(Staff, client.Id));
        return client;
    }

    private async Task<T> WithServiceAsync<T>(Func<ApiClientService, Task<T>> work)
    {
        using var scope = app.Factory.Services.CreateScope();
        return await work(scope.ServiceProvider.GetRequiredService<ApiClientService>());
    }

    private Task WithServiceAsync(Func<ApiClientService, Task> work) =>
        WithServiceAsync(async s => { await work(s); return true; });

    private const string TokenUrl = "https://localhost/connect/token";
    private const string ProfilesUrl = "https://localhost/api/v1/profiles";

    /// <summary>For <c>dpop</c>: send no proof. Left out, a proof from <see cref="TestDpop.Key"/> is sent.</summary>
    private const string NoProof = "";

    private static string Proof(
        ECDsa key, string method, string url, string? accessToken = null, string? type = null, DateTime? issuedAt = null,
        string? identifier = null, bool withPrivateKey = false, ECDsa? publicKeyOf = null) =>
        TestDpop.Proof(key, method, url, accessToken, type, issuedAt, identifier, withPrivateKey, publicKeyOf);

    /// <summary>A 401 that names DPoP and says the proof is the problem; returns the reason given.</summary>
    private static async Task<string> ShouldBeAnInvalidProofAsync(HttpResponseMessage response)
    {
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized, body);
        response.Headers.WwwAuthenticate.ToString().ShouldStartWith("DPoP error=\"invalid_dpop_proof\"");
        var problem = JsonDocument.Parse(body).RootElement;
        problem.GetProperty("code").GetString().ShouldBe("invalid-dpop-proof");
        return problem.GetProperty("title").GetString()!;
    }

    /// <summary>An app's HTTP client: no cookies, no redirects.</summary>
    private HttpClient Api() => app.Factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = false,
        HandleCookies = false,
    });

    private static string Assertion(
        ApiClient client, ECDsa key, string? keyId = null, string algorithm = SecurityAlgorithms.EcdsaSha256,
        string audience = Audience, DateTime? expires = null, string? identifier = null, string? type = null, string? subject = null) =>
        Assertion(client, new ECDsaSecurityKey(key) { KeyId = keyId ?? client.Keys.FirstOrDefault()?.KeyId }, algorithm,
            audience, expires, identifier, type, subject);

    private static string Assertion(
        ApiClient client, SecurityKey key, string algorithm,
        string audience = Audience, DateTime? expires = null, string? identifier = null, string? type = null, string? subject = null)
    {
        var claims = new Dictionary<string, object> { ["sub"] = subject ?? client.ClientId };
        if ((identifier ?? Guid.NewGuid().ToString("N")) is { Length: > 0 } jti)
            claims["jti"] = jti;
        var end = expires ?? DateTime.UtcNow.AddMinutes(2);
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = client.ClientId,
            Audience = audience,
            Claims = claims,
            IssuedAt = end.AddMinutes(-3),
            Expires = end,
            TokenType = type ?? "client-authentication+jwt",
            // A new key object per token: the handler caches signers by key.
            SigningCredentials = new SigningCredentials(key, algorithm) { CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false } },
        });
    }

    private static Task<TokenReply> TokenAsync(
        HttpClient http, string assertion, string scope = Services.ApiAccess.ApiAccess.IssueScope, string? dpop = null) =>
        PostTokenAsync(http, new()
        {
            ["grant_type"] = "client_credentials",
            ["scope"] = scope,
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = assertion,
        }, dpop);

    private static async Task<TokenReply> PostTokenAsync(HttpClient http, Dictionary<string, string> form, string? dpop = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, Services.ApiAccess.ApiAccess.TokenPath) { Content = new FormUrlEncodedContent(form) };
        if ((dpop ?? Proof(TestDpop.Key, "POST", TokenUrl)) is { Length: > 0 } proof)
            request.Headers.Add("DPoP", proof);
        using var response = await http.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();
        return new TokenReply(response.StatusCode, body);
    }

    /// <summary>Calls the API the way an app does: the token under the DPoP scheme with a proof for the call.</summary>
    private static async Task<HttpResponseMessage> CallAsync(HttpClient http, string token, string scheme = "DPoP", string? dpop = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Profiles);
        request.Headers.Authorization = new AuthenticationHeaderValue(scheme, token);
        dpop ??= scheme == "DPoP" ? Proof(TestDpop.Key, "GET", ProfilesUrl, token) : NoProof;
        if (dpop.Length > 0)
            request.Headers.Add("DPoP", dpop);
        return await http.SendAsync(request);
    }

    private sealed record TokenReply(HttpStatusCode Status, string Body)
    {
        public JsonElement Json => JsonDocument.Parse(Body).RootElement;
        public string AccessToken => Json.GetProperty("access_token").GetString()!;

        /// <summary>An OAuth error answer, and no token.</summary>
        public void ShouldBeRefused()
        {
            ((int)Status).ShouldBeInRange(400, 401, Body);
            Json.TryGetProperty("error", out _).ShouldBeTrue(Body);
            Json.TryGetProperty("access_token", out _).ShouldBeFalse(Body);
        }
    }
}
