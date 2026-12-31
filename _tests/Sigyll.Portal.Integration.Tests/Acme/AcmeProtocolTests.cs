#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Portal.Services.Acme;

namespace Sigyll.Portal.Integration.Tests.Acme;

/// <summary>
/// What the ACME server demands of every request (RFC 8555 section 6): the directory and nonces, the request
/// signature, the URL and nonce it must carry, how the key is named, and external account binding on newAccount.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class AcmeProtocolTests(PortalApp app, AcmeHostFixture fixture) : IClassFixture<AcmeHostFixture>
{
    private readonly AcmeHost _host = fixture.Host;

    private async Task<string> NewUserAsync()
    {
        var email = $"acme-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        return email;
    }

    private async Task<TestAcmeClient> BoundClientAsync()
    {
        var credential = await _host.CreateCredentialAsync(await NewUserAsync());
        var client = await _host.ClientAsync();
        (await client.NewAccountAsync(client.ExternalAccountBinding(credential.KeyId, credential.MacKey)))
            .Status.ShouldBe(HttpStatusCode.Created);
        return client;
    }

    private static void ShouldCarryAcmeHeaders(AcmeReply reply)
    {
        reply.Nonce.ShouldNotBeNullOrEmpty();
        reply.Headers.GetValues("Link").ShouldContain("<https://localhost/acme/directory>;rel=\"index\"");
    }

    [Fact]
    public async Task TheAcmeServer_IsOff_UnlessEnabled()
    {
        using var http = app.Factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost") });

        (await http.GetAsync("/acme/directory")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        var nonce = await http.SendAsync(new HttpRequestMessage(HttpMethod.Head, "/acme/new-nonce"));
        nonce.StatusCode.ShouldBe(HttpStatusCode.NotFound);
        nonce.Headers.Contains("Replay-Nonce").ShouldBeFalse();
        // A POST is answered exactly as one to a path the portal has never had.
        var post = await http.PostAsync("/acme/new-account", new StringContent("{}"));
        var nowhere = await http.PostAsync("/no-such-path/new-account", new StringContent("{}"));
        post.StatusCode.ShouldBe(nowhere.StatusCode);
        post.IsSuccessStatusCode.ShouldBeFalse();
        (await post.Content.ReadAsStringAsync()).ShouldNotContain("urn:ietf:params:acme");
        post.Headers.Contains("Replay-Nonce").ShouldBeFalse();
    }

    [Fact]
    public async Task TheDirectory_ListsTheResources_AndSaysBindingIsRequired()
    {
        using var http = _host.Http();
        var response = await http.GetAsync("/acme/directory");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        response.Headers.GetValues("Replay-Nonce").Single().ShouldNotBeNullOrEmpty();
        response.Headers.GetValues("Link").ShouldContain("<https://localhost/acme/directory>;rel=\"index\"");

        var directory = JsonNode.Parse(await response.Content.ReadAsStringAsync())!;
        directory["newNonce"]!.GetValue<string>().ShouldBe("https://localhost/acme/new-nonce");
        directory["newAccount"]!.GetValue<string>().ShouldBe("https://localhost/acme/new-account");
        directory["newOrder"]!.GetValue<string>().ShouldBe("https://localhost/acme/new-order");
        directory["meta"]!["externalAccountRequired"]!.GetValue<bool>().ShouldBeTrue();
    }

    [Fact]
    public async Task NewNonce_AnswersHeadAndGet_WithADifferentNonceEachTime()
    {
        using var http = _host.Http();
        var head = await http.SendAsync(new HttpRequestMessage(HttpMethod.Head, "/acme/new-nonce"));
        head.StatusCode.ShouldBe(HttpStatusCode.OK);
        head.Headers.CacheControl!.NoStore.ShouldBeTrue();
        var get = await http.GetAsync("/acme/new-nonce");
        get.StatusCode.ShouldBe(HttpStatusCode.NoContent);

        var first = head.Headers.GetValues("Replay-Nonce").Single();
        var second = get.Headers.GetValues("Replay-Nonce").Single();
        first.ShouldNotBe(second);
        first.ShouldMatch("^[A-Za-z0-9_-]{20,}$");
    }

    [Fact]
    public async Task ANonce_WorksOnce_AndNotAfterItExpires_AndARefusalCarriesAFreshOne()
    {
        using var client = await BoundClientAsync();

        var unknown = await client.PostAsync(client.AccountUrl!, null, new Bend { Nonce = "bm90LWEtbm9uY2UtdGhpcy1zZXJ2ZXItaXNzdWVk" });
        unknown.Status.ShouldBe(HttpStatusCode.BadRequest);
        unknown.Problem.ShouldBe("badNonce");
        ShouldCarryAcmeHeaders(unknown);

        // The nonce a refusal carries is good for the retry, once.
        var retried = await client.PostAsync(client.AccountUrl!, null, new Bend { Nonce = unknown.Nonce });
        retried.Status.ShouldBe(HttpStatusCode.OK);
        var replayed = await client.PostAsync(client.AccountUrl!, null, new Bend { Nonce = unknown.Nonce });
        replayed.Problem.ShouldBe("badNonce");
        replayed.Nonce.ShouldNotBe(unknown.Nonce);

        // A request that fails for another reason has still spent its nonce.
        var nonce = await client.NewNonceAsync();
        (await client.PostAsync(client.AccountUrl!, null, new Bend { Nonce = nonce, BreakSignature = true })).Problem.ShouldBe("malformed");
        (await client.PostAsync(client.AccountUrl!, null, new Bend { Nonce = nonce })).Problem.ShouldBe("badNonce");

        var expiring = await client.NewNonceAsync();
        await _host.WithDbAsync(db => db.AcmeNonces.Where(n => n.Value == expiring)
            .ExecuteUpdateAsync(set => set.SetProperty(n => n.ExpiresAt, DateTime.UtcNow.AddSeconds(-1))));
        (await client.PostAsync(client.AccountUrl!, null, new Bend { Nonce = expiring })).Problem.ShouldBe("badNonce");

        (await client.PostAsync(client.AccountUrl!, null, new Bend { Nonce = "" })).Problem.ShouldBe("badNonce");
    }

    [Fact]
    public async Task ARequest_MustNameTheUrlItWasSentTo()
    {
        using var client = await BoundClientAsync();

        var reply = await client.PostAsync(client.Url("newOrder"), """{"identifiers":[{"type":"dns","value":"a.example.org"}]}""",
            new Bend { Url = client.AccountUrl });
        reply.Status.ShouldBe(HttpStatusCode.Forbidden);
        reply.Problem.ShouldBe("unauthorized");
        ShouldCarryAcmeHeaders(reply);

        (await client.PostAsync(client.AccountUrl!, null, new Bend { Url = client.AccountUrl!.Replace("https://", "http://") }))
            .Problem.ShouldBe("unauthorized");
        (await client.PostAsync(client.AccountUrl!, null, new Bend { Url = client.AccountUrl + "?x=1" })).Problem.ShouldBe("unauthorized");
    }

    [Fact]
    public async Task TheKey_IsSentAsJwkOnNewAccount_AndNamedByKidEverywhereElse()
    {
        using var client = await BoundClientAsync();

        // jwk where kid is required.
        var withJwk = await client.PostAsync(client.Url("newOrder"),
            """{"identifiers":[{"type":"dns","value":"a.example.org"}]}""", new Bend { SwapKeyReference = true });
        withJwk.Status.ShouldBe(HttpStatusCode.BadRequest);
        withJwk.Problem.ShouldBe("malformed");
        (await client.PostAsync(client.AccountUrl!, null, new Bend { SwapKeyReference = true })).Problem.ShouldBe("malformed");

        // kid where jwk is required.
        var accountUrl = client.AccountUrl!;
        var withKid = await client.PostAsync(client.Url("newAccount"), """{"onlyReturnExisting":true}""");
        withKid.Problem.ShouldBe("malformed");

        // A kid that is no account of this server, or not an account URL at all.
        client.AccountUrl = "https://localhost/acme/acct/" + Guid.NewGuid().ToString("N");
        var unknown = await client.PostAsync(client.AccountUrl, null);
        unknown.Status.ShouldBe(HttpStatusCode.BadRequest);
        unknown.Problem.ShouldBe("accountDoesNotExist");
        client.AccountUrl = "https://elsewhere.example/acme/acct/" + accountUrl.Split('/')[^1];
        (await client.PostAsync(accountUrl, null)).Problem.ShouldBe("malformed");
    }

    [Fact]
    public async Task TheSignature_MustVerify_WithAnAcceptedAlgorithm_AndAnotherAccountsKeyDoesNotCount()
    {
        using var client = await BoundClientAsync();
        using var intruder = await _host.ClientAsync();

        (await client.PostAsync(client.AccountUrl!, null, new Bend { BreakSignature = true })).Problem.ShouldBe("malformed");

        // Signed by a different key, naming the first account.
        intruder.AccountUrl = client.AccountUrl;
        var forged = await intruder.PostAsync(client.AccountUrl!, null);
        forged.Status.ShouldBe(HttpStatusCode.BadRequest);
        forged.Problem.ShouldBe("malformed");
        (await intruder.PostAsync(client.Url("newOrder"), """{"identifiers":[{"type":"dns","value":"a.example.org"}]}"""))
            .Problem.ShouldBe("malformed");

        foreach (var alg in new[] { "HS256", "none", "ES512", "RS384" })
        {
            var reply = await client.PostAsync(client.AccountUrl!, null, new Bend { Alg = alg });
            reply.Status.ShouldBe(HttpStatusCode.BadRequest, alg);
            reply.Problem.ShouldBe("badSignatureAlgorithm", alg);
            reply.Json!["algorithms"]!.AsArray().Select(a => a!.GetValue<string>()).ShouldBe(["ES256", "ES384", "RS256"]);
        }

        // An algorithm the server accepts, but not for this key.
        (await client.PostAsync(client.AccountUrl!, null, new Bend { Alg = "RS256" })).Problem.ShouldBe("badSignatureAlgorithm");
    }

    [Fact]
    public async Task AccountKeys_AreP256_P384_OrRsaOfAtLeast2048Bits()
    {
        await using var relaxed = new AcmeHost(app, options => options.RequireExternalAccountBinding = false);

        using var small = await relaxed.ClientAsync(RSA.Create(1024));
        var refused = await small.NewAccountAsync();
        refused.Status.ShouldBe(HttpStatusCode.BadRequest);
        refused.Problem.ShouldBe("badPublicKey");

        using var p521 = await relaxed.ClientAsync(ECDsa.Create(ECCurve.NamedCurves.nistP521));
        (await p521.PostAsync(p521.Url("newAccount"), "{}", new Bend { Alg = "ES256" })).Problem.ShouldBe("badPublicKey");

        using var p384 = await relaxed.ClientAsync(ECDsa.Create(ECCurve.NamedCurves.nistP384));
        (await p384.NewAccountAsync()).Status.ShouldBe(HttpStatusCode.Created);
        using var rsa = await relaxed.ClientAsync(RSA.Create(2048));
        (await rsa.NewAccountAsync()).Status.ShouldBe(HttpStatusCode.Created);
    }

    [Fact]
    public async Task Requests_AreJoseJson_AndResourcesAreNotReadWithGet()
    {
        using var client = await BoundClientAsync();

        var wrongType = await client.PostAsync(client.AccountUrl!, null, new Bend { ContentType = "application/json" });
        wrongType.Status.ShouldBe(HttpStatusCode.UnsupportedMediaType);
        wrongType.Problem.ShouldBe("malformed");
        ShouldCarryAcmeHeaders(wrongType);

        using var http = _host.Http();
        var notJws = await http.PostAsync(client.AccountUrl, new StringContent("not json",
            new System.Net.Http.Headers.MediaTypeHeaderValue("application/jose+json")));
        notJws.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await notJws.Content.ReadAsStringAsync()).ShouldContain("urn:ietf:params:acme:error:malformed");

        // A plain GET reads nothing: the portal answers it with its not-found page.
        foreach (var url in new[] { client.AccountUrl!, client.Url("newOrder") })
        {
            var get = await http.GetAsync(url);
            get.StatusCode.ShouldBeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
            (await get.Content.ReadAsStringAsync()).ShouldNotContain("\"status\"");
        }
    }

    [Fact]
    public async Task NewAccount_NeedsAnExternalAccountBinding_ThatVerifies()
    {
        var credential = await _host.CreateCredentialAsync(await NewUserAsync());
        using var client = await _host.ClientAsync();

        var missing = await client.NewAccountAsync();
        missing.Status.ShouldBe(HttpStatusCode.Forbidden);
        missing.Problem.ShouldBe("externalAccountRequired");
        (await client.NewAccountAsync(onlyReturnExisting: true)).Problem.ShouldBe("accountDoesNotExist");

        // The wrong MAC key, an unknown key identifier, a binding made for another URL, and one made over another key.
        var wrongKey = TestAcmeClient.B64(RandomNumberGenerator.GetBytes(32));
        var wrongMac = await client.NewAccountAsync(client.ExternalAccountBinding(credential.KeyId, wrongKey));
        wrongMac.Status.ShouldBe(HttpStatusCode.Forbidden);
        wrongMac.Problem.ShouldBe("unauthorized");
        var unknownKid = await client.NewAccountAsync(client.ExternalAccountBinding("no-such-key-id", credential.MacKey));
        unknownKid.Problem.ShouldBe("unauthorized");
        unknownKid.Text("detail").ShouldBe(wrongMac.Text("detail"));
        (await client.NewAccountAsync(client.ExternalAccountBinding(credential.KeyId, credential.MacKey, client.Url("newOrder"))))
            .Problem.ShouldBe("malformed");
        using var otherKey = await _host.ClientAsync();
        (await client.NewAccountAsync(otherKey.ExternalAccountBinding(credential.KeyId, credential.MacKey))).Problem.ShouldBe("malformed");
        client.AccountUrl.ShouldBeNull();

        // None of that used the credential up.
        var created = await client.NewAccountAsync(client.ExternalAccountBinding(credential.KeyId, credential.MacKey));
        created.Status.ShouldBe(HttpStatusCode.Created, created.Body);
        created.Location.ShouldStartWith("https://localhost/acme/acct/");
        created.Text("status").ShouldBe("valid");

        // Asking again with the same key returns the same account.
        var again = await client.NewAccountAsync();
        again.Status.ShouldBe(HttpStatusCode.OK);
        again.Location.ShouldBe(created.Location);
    }

    [Fact]
    public async Task ACredential_BindsOneAccount_AndNotAfterItExpires()
    {
        var credential = await _host.CreateCredentialAsync(await NewUserAsync());
        using var first = await _host.ClientAsync();
        using var second = await _host.ClientAsync();

        (await first.NewAccountAsync(first.ExternalAccountBinding(credential.KeyId, credential.MacKey))).Status.ShouldBe(HttpStatusCode.Created);
        var reused = await second.NewAccountAsync(second.ExternalAccountBinding(credential.KeyId, credential.MacKey));
        reused.Status.ShouldBe(HttpStatusCode.Forbidden);
        reused.Problem.ShouldBe("unauthorized");

        var shortLived = await _host.CreateCredentialAsync(await NewUserAsync(), lifetime: TimeSpan.FromMilliseconds(1));
        await Task.Delay(50);
        (await second.NewAccountAsync(second.ExternalAccountBinding(shortLived.KeyId, shortLived.MacKey))).Problem.ShouldBe("unauthorized");
    }

    /// <summary>A credential the portal can no longer read is refused like one it does not have.</summary>
    [Fact]
    public async Task ACredentialThatCannotBeRead_IsRefusedLikeOneThatDoesNotExist()
    {
        var credential = await _host.CreateCredentialAsync(await NewUserAsync());
        await _host.WithDbAsync(db => db.AcmeExternalAccountKeys.Where(k => k.KeyId == credential.KeyId)
            .ExecuteUpdateAsync(set => set.SetProperty(k => k.ProtectedMacKey, Convert.ToBase64String(new byte[64]))));
        using var client = await _host.ClientAsync();

        var unreadable = await client.NewAccountAsync(client.ExternalAccountBinding(credential.KeyId, credential.MacKey));
        var unknown = await client.NewAccountAsync(client.ExternalAccountBinding("no-such-key", credential.MacKey));

        unreadable.Problem.ShouldBe("unauthorized", unreadable.Body);
        (unreadable.Status, unreadable.Body).ShouldBe((unknown.Status, unknown.Body));
    }

    [Fact]
    public async Task ACredential_IsCreatedByStaffOnly_AndItsMacKeyIsNotStoredInTheClear()
    {
        var email = await NewUserAsync();
        var credential = await _host.CreateCredentialAsync(email);

        var stored = await _host.WithDbAsync(db => db.AcmeExternalAccountKeys.AsNoTracking().SingleAsync(k => k.KeyId == credential.KeyId));
        stored.ProtectedMacKey.ShouldNotBeNullOrEmpty();
        stored.ProtectedMacKey.ShouldNotContain(credential.MacKey);
        var macKey = System.Buffers.Text.Base64Url.DecodeFromChars(credential.MacKey);
        macKey.Length.ShouldBe(32);
        Convert.FromBase64String(stored.ProtectedMacKey).AsSpan().IndexOf(macKey).ShouldBe(-1);
        stored.BoundAt.ShouldBeNull();

        // Once bound, even the protected copy is gone.
        using var client = await _host.ClientAsync();
        (await client.NewAccountAsync(client.ExternalAccountBinding(credential.KeyId, credential.MacKey))).Status.ShouldBe(HttpStatusCode.Created);
        stored = await _host.WithDbAsync(db => db.AcmeExternalAccountKeys.AsNoTracking().SingleAsync(k => k.KeyId == credential.KeyId));
        stored.ProtectedMacKey.ShouldBeNull();
        stored.BoundAt.ShouldNotBeNull();

        await _host.WithServicesAsync(async services =>
        {
            var service = services.GetRequiredService<AcmeExternalAccountService>();
            var userId = services.GetRequiredService<Sigyll.Portal.Data.PortalDbContext>().Users.Single(u => u.Email == email).Id;
            await Should.ThrowAsync<UnauthorizedAccessException>(() => service.CreateAsync(AcmeHost.Principal(email), userId));
            await Should.ThrowAsync<UnauthorizedAccessException>(() => service.CreateAsync(AcmeHost.Principal(email, "Requester"), userId));
            await Should.ThrowAsync<UnauthorizedAccessException>(() => service.CreateAsync(new System.Security.Claims.ClaimsPrincipal(), userId));
            await Should.ThrowAsync<UnauthorizedAccessException>(() => service.RevokeAsync(AcmeHost.Principal(email), credential.KeyId));
            await Should.ThrowAsync<InvalidOperationException>(() => service.CreateAsync(AcmeHost.Principal("ra@example.test", "RA"), "no-such-user"));
            return 0;
        });
    }
}
