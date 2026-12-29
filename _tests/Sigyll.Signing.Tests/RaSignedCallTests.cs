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
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Contracts;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.CaCall;
using Xunit;

namespace Sigyll.Signing.Tests;

/// <summary>A clock a test moves by hand.</summary>
internal sealed class HandClock(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;
    public override DateTimeOffset GetUtcNow() => Now;
}

internal static class CallKeys
{
    public static ECDsa New() => ECDsa.Create(ECCurve.NamedCurves.nistP256);

    /// <summary>A certificate the key signed itself, the form the portal hands over.</summary>
    public static string CertificatePem(ECDsa key, DateTimeOffset notAfter, DateTimeOffset? notBefore = null)
    {
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=Test portal call key", key, HashAlgorithmName.SHA256);
        using var cert = request.CreateSelfSigned(notBefore ?? notAfter.AddDays(-30), notAfter);
        return cert.ExportCertificatePem();
    }

    public static string WithoutArmor(string pem) =>
        string.Concat(pem.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith("-----")));
}

/// <summary>The token itself: what the CA takes and what it refuses.</summary>
public class RaCallTokenTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);
    private const string Path = "/api/ra/issue";
    private static readonly byte[] Body = "{\"profileName\":\"Client\"}"u8.ToArray();

    private static string Sign(ECDsa key, string audience = "sigyll-ca", string method = "POST", string path = Path,
        byte[]? body = null, DateTimeOffset? at = null) =>
        RaCallToken.Create(key, RaCallKey.KeyIdOf(key), "sigyll-portal", audience, method, path, body ?? Body, at ?? Now);

    private static RaCallTokenCheck Check(string token, ECDsa key, string method = "POST", string path = Path,
        byte[]? body = null, DateTimeOffset? at = null) =>
        RaCallToken.Verify(token, key, "sigyll-ca", method, path, RaCallToken.HashBody(body ?? Body), at ?? Now);

    [Fact]
    public void ATokenForThisRequest_IsTaken()
    {
        using var key = CallKeys.New();
        var check = Check(Sign(key), key);

        check.Ok.ShouldBeTrue(check.Problem);
        check.Issuer.ShouldBe("sigyll-portal");
        check.TokenId.ShouldNotBeNullOrWhiteSpace();
        check.ExpiresAt.ShouldBe(Now + RaCallToken.Lifetime);
        RaCallToken.KeyIdOf(Sign(key)).ShouldBe(RaCallKey.KeyIdOf(key));
    }

    [Fact]
    public void EveryTokenHasItsOwnId()
    {
        using var key = CallKeys.New();
        Check(Sign(key), key).TokenId.ShouldNotBe(Check(Sign(key), key).TokenId);
    }

    [Fact]
    public void AnotherKeysSignature_IsRefused()
    {
        using var key = CallKeys.New();
        using var other = CallKeys.New();
        Check(Sign(other), key).Problem.ShouldBe("its signature is not this key's");
    }

    [Fact]
    public void AnExpiredToken_IsRefused_ButASmallClockDifferenceIsNot()
    {
        using var key = CallKeys.New();
        var token = Sign(key);

        Check(token, key, at: Now + RaCallToken.Lifetime + TimeSpan.FromSeconds(20)).Ok.ShouldBeTrue();
        Check(token, key, at: Now + RaCallToken.Lifetime + RaCallToken.ClockSkew + TimeSpan.FromSeconds(1))
            .Problem!.ShouldStartWith("it expired at");
    }

    [Fact]
    public void ATokenDatedAhead_IsRefused()
    {
        using var key = CallKeys.New();
        Check(Sign(key, at: Now.AddMinutes(5)), key).Problem!.ShouldContain("ahead of this clock");
    }

    [Fact]
    public void AnotherAudience_IsRefused()
    {
        using var key = CallKeys.New();
        Check(Sign(key, audience: "some-other-ca"), key).Problem.ShouldBe("it is for 'some-other-ca', not 'sigyll-ca'");
    }

    [Fact]
    public void AChangedBody_IsRefused()
    {
        using var key = CallKeys.New();
        Check(Sign(key), key, body: "{\"profileName\":\"Server\"}"u8.ToArray()).Problem.ShouldBe("it was signed for another body");
    }

    [Fact]
    public void AnotherPath_IsRefused_AndSoIsAnotherQuery()
    {
        using var key = CallKeys.New();
        Check(Sign(key), key, path: "/api/ra/client/issue").Problem.ShouldBe("it was signed for another path");
        Check(Sign(key), key, path: Path + "?all=true").Problem.ShouldBe("it was signed for another path");
    }

    [Fact]
    public void AnotherMethod_IsRefused()
    {
        using var key = CallKeys.New();
        Check(Sign(key), key, method: "GET").Problem.ShouldBe("it was signed for another method");
    }

    [Fact]
    public void AChangedClaim_BreaksTheSignature()
    {
        using var key = CallKeys.New();
        var parts = Sign(key).Split('.');
        var claims = Encoding.UTF8.GetString(System.Buffers.Text.Base64Url.DecodeFromChars(parts[1]))
            .Replace("/api/ra/issue", "/api/ra/other");
        var forged = $"{parts[0]}.{System.Buffers.Text.Base64Url.EncodeToString(Encoding.UTF8.GetBytes(claims))}.{parts[2]}";

        Check(forged, key, path: "/api/ra/other").Problem.ShouldBe("its signature is not this key's");
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-a-token")]
    [InlineData("a.b.c")]
    [InlineData("eyJhbGciOiJub25lIn0.e30.")]
    public void SomethingElse_IsRefused(string token)
    {
        using var key = CallKeys.New();
        RaCallToken.KeyIdOf(token).ShouldBeNull();
        Check(token, key).Ok.ShouldBeFalse();
    }
}

/// <summary>Reading the public half from each form it is handed over in.</summary>
public class RaCallKeyTests
{
    private static readonly DateTimeOffset Expires = new(2027, 6, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void EveryForm_GivesTheSameKeyId()
    {
        using var key = CallKeys.New();
        var id = RaCallKey.KeyIdOf(key);
        var cert = CallKeys.CertificatePem(key, Expires);
        var spki = key.ExportSubjectPublicKeyInfoPem();
        var jwk = RaCallKey.PublicJwk(key, Expires);

        RaCallKey.Parse(cert).KeyId.ShouldBe(id);
        RaCallKey.Parse(CallKeys.WithoutArmor(cert)).KeyId.ShouldBe(id);
        RaCallKey.Parse(spki).KeyId.ShouldBe(id);
        RaCallKey.Parse(CallKeys.WithoutArmor(spki)).KeyId.ShouldBe(id);
        RaCallKey.Parse(jwk).KeyId.ShouldBe(id);
        RaCallKey.Parse("{\"keys\":[" + jwk + "]}").KeyId.ShouldBe(id);
        RaCallKey.Parse("  \r\n" + cert.Replace("\n", "\r\n") + "\r\n ").KeyId.ShouldBe(id);
    }

    [Fact]
    public void TheExpiry_ComesFromTheCertificateOrTheJwk_AndABareKeyHasNone()
    {
        using var key = CallKeys.New();

        RaCallKey.Parse(CallKeys.CertificatePem(key, Expires)).ExpiresAt.ShouldBe(Expires.UtcDateTime);
        RaCallKey.Parse(CallKeys.WithoutArmor(CallKeys.CertificatePem(key, Expires))).ExpiresAt.ShouldBe(Expires.UtcDateTime);
        RaCallKey.Parse(RaCallKey.PublicJwk(key, Expires)).ExpiresAt.ShouldBe(Expires.UtcDateTime);
        RaCallKey.Parse(RaCallKey.PublicJwk(key)).ExpiresAt.ShouldBeNull();
        RaCallKey.Parse(key.ExportSubjectPublicKeyInfoPem()).ExpiresAt.ShouldBeNull();
    }

    [Fact]
    public void TheKeyReadBack_ChecksWhatTheKeySigned()
    {
        using var key = CallKeys.New();
        using var read = RaCallKey.Parse(CallKeys.CertificatePem(key, Expires)).Open();
        var data = "signed"u8.ToArray();

        read.Algorithm.ShouldBe(RaCallAlgorithms.Es256);
        read.Verify(data, key.SignData(data, HashAlgorithmName.SHA256)).ShouldBeTrue();
    }

    [Fact]
    public void APrivateKey_IsRefused_InEveryForm()
    {
        using var key = CallKeys.New();
        var p = key.ExportParameters(true);
        var privateJwk = RaCallKey.PublicJwk(key).TrimEnd('}') + ",\"d\":\"" + System.Buffers.Text.Base64Url.EncodeToString(p.D!) + "\"}";

        Should.Throw<FormatException>(() => RaCallKey.Parse(key.ExportPkcs8PrivateKeyPem())).Message.ShouldContain("private key");
        Should.Throw<FormatException>(() => RaCallKey.Parse(key.ExportECPrivateKeyPem())).Message.ShouldContain("private key");
        Should.Throw<FormatException>(() => RaCallKey.Parse(privateJwk)).Message.ShouldContain("private half");
    }

    [Fact]
    public void AnotherKindOfKey_IsRefused()
    {
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var rsa = RSA.Create(2048);

        Should.Throw<FormatException>(() => RaCallKey.Parse(p384.ExportSubjectPublicKeyInfoPem()));
        Should.Throw<FormatException>(() => RaCallKey.Parse(rsa.ExportSubjectPublicKeyInfoPem()));
        Should.Throw<FormatException>(() => RaCallKey.Parse("{\"kty\":\"RSA\",\"n\":\"AQAB\",\"e\":\"AQAB\"}"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("   ")]
    [InlineData("hello")]
    [InlineData("{\"keys\":[]}")]
    [InlineData("{ not json")]
    public void Nonsense_IsRefused(string? pasted) => Should.Throw<FormatException>(() => RaCallKey.Parse(pasted));
}

/// <summary>Registering and revoking the keys, and deciding who a call is from.</summary>
public class RaCallerKeyTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);
    private const string Catalog = "/api/ra/catalog";
    private static readonly string NoBody = RaCallToken.HashBody([]);

    private readonly TestDbContextFactory _db = new();
    private readonly HandClock _clock = new(Start);

    private RaCallerKeyService Keys(IOperatorContext? who = null) =>
        new(_db, who ?? TestOperators.Full, new AuditTrail(_db, who ?? TestOperators.Full), _clock);

    private RaCallAuthenticator Authenticator(params (string Name, ECDsa Key)[] configured) =>
        new(_db, RaCallerSettings.From(null,
            configured.Select(c => new RaConfiguredCallerKey { Name = c.Name, PublicKey = c.Key.ExportSubjectPublicKeyInfoPem() }),
            sharedKeyAccepted: false), _clock);

    private string Token(ECDsa key, string path = Catalog) =>
        RaCallToken.Create(key, RaCallKey.KeyIdOf(key), "sigyll-portal", RaCallToken.DefaultAudience, "GET", path, [], _clock.Now);

    private string Cert(ECDsa key, int days = 365) => CallKeys.CertificatePem(key, _clock.Now.AddDays(days), _clock.Now.AddMinutes(-5));

    [Fact]
    public async Task ARegisteredKey_SignsACallTheCaTakes_AndTheUseIsNoted()
    {
        using var key = CallKeys.New();
        var registered = await Keys().RegisterAsync("  Portal at example  ", Cert(key));

        registered.Name.ShouldBe("Portal at example");
        registered.KeyId.ShouldBe(RaCallKey.KeyIdOf(key));
        registered.LastUsedAt.ShouldBeNull();

        var check = await Authenticator().AuthenticateAsync(Token(key), "GET", Catalog, NoBody);

        check.Accepted.ShouldBeTrue(check.Problem);
        check.CallerName.ShouldBe("Portal at example");
        check.KeyId.ShouldBe(registered.KeyId);
        (await Keys().GetAllAsync()).Single().LastUsedAt.ShouldBe(_clock.Now.UtcDateTime);
    }

    [Fact]
    public async Task AKeyNobodyRegistered_IsRefused()
    {
        using var known = CallKeys.New();
        using var stranger = CallKeys.New();
        await Keys().RegisterAsync("Portal", Cert(known));

        var check = await Authenticator().AuthenticateAsync(Token(stranger), "GET", Catalog, NoBody);

        check.Accepted.ShouldBeFalse();
        check.Problem.ShouldBe("its key is not registered here");
    }

    [Fact]
    public async Task ATokenNamingARegisteredKey_ButSignedByAnother_IsRefused()
    {
        using var known = CallKeys.New();
        using var stranger = CallKeys.New();
        await Keys().RegisterAsync("Portal", Cert(known));
        var forged = RaCallToken.Create(stranger, RaCallKey.KeyIdOf(known), "sigyll-portal", RaCallToken.DefaultAudience,
            "GET", Catalog, [], _clock.Now);

        (await Authenticator().AuthenticateAsync(forged, "GET", Catalog, NoBody)).Problem.ShouldBe("its signature is not this key's");
    }

    [Fact]
    public async Task ATokenUsedTwice_IsRefusedTheSecondTime()
    {
        using var key = CallKeys.New();
        await Keys().RegisterAsync("Portal", Cert(key));
        var authenticator = Authenticator();
        var token = Token(key);

        (await authenticator.AuthenticateAsync(token, "GET", Catalog, NoBody)).Accepted.ShouldBeTrue();
        var again = await authenticator.AuthenticateAsync(token, "GET", Catalog, NoBody);

        again.Accepted.ShouldBeFalse();
        again.Problem.ShouldBe("it was used before");
        (await authenticator.AuthenticateAsync(Token(key), "GET", Catalog, NoBody)).Accepted.ShouldBeTrue();
    }

    [Fact]
    public async Task ManyCalls_AreAllTaken_AndEachOnlyOnce()
    {
        using var key = CallKeys.New();
        await Keys().RegisterAsync("Portal", Cert(key));
        var authenticator = Authenticator();
        var tokens = new List<string>();
        for (var i = 0; i < 600; i++)
        {
            _clock.Now = _clock.Now.AddSeconds(1);
            tokens.Add(Token(key));
            (await authenticator.AuthenticateAsync(tokens[^1], "GET", Catalog, NoBody)).Accepted.ShouldBeTrue();
        }

        // The newest is still in memory; the oldest is past its time, which refuses it on its own.
        (await authenticator.AuthenticateAsync(tokens[^1], "GET", Catalog, NoBody)).Problem.ShouldBe("it was used before");
        (await authenticator.AuthenticateAsync(tokens[0], "GET", Catalog, NoBody)).Problem!.ShouldStartWith("it expired at");
    }

    [Fact]
    public async Task ARevokedKey_IsRefusedFromTheNextCall()
    {
        using var key = CallKeys.New();
        var registered = await Keys().RegisterAsync("Portal", Cert(key));
        var authenticator = Authenticator();
        (await authenticator.AuthenticateAsync(Token(key), "GET", Catalog, NoBody)).Accepted.ShouldBeTrue();

        await Keys().RevokeAsync(registered.Id);
        var check = await authenticator.AuthenticateAsync(Token(key), "GET", Catalog, NoBody);

        check.Accepted.ShouldBeFalse();
        check.Problem!.ShouldStartWith("the key 'Portal' was revoked at");
    }

    [Fact]
    public async Task AKeyPastItsDate_IsRefused()
    {
        using var key = CallKeys.New();
        await Keys().RegisterAsync("Portal", Cert(key, days: 10));
        var authenticator = Authenticator();
        (await authenticator.AuthenticateAsync(Token(key), "GET", Catalog, NoBody)).Accepted.ShouldBeTrue();

        _clock.Now = _clock.Now.AddDays(11);
        var check = await authenticator.AuthenticateAsync(Token(key), "GET", Catalog, NoBody);

        check.Accepted.ShouldBeFalse();
        check.Problem!.ShouldStartWith("the key 'Portal' expired at");
    }

    [Fact]
    public async Task TwoKeysAtOnce_BothSign_AndRevokingOneLeavesTheOther()
    {
        using var current = CallKeys.New();
        using var next = CallKeys.New();
        var first = await Keys().RegisterAsync("Portal (current)", Cert(current, days: 20));
        await Keys().RegisterAsync("Portal (next)", RaCallKey.PublicJwk(next, _clock.Now.AddDays(365)));
        var authenticator = Authenticator();

        (await authenticator.AuthenticateAsync(Token(current), "GET", Catalog, NoBody)).CallerName.ShouldBe("Portal (current)");
        (await authenticator.AuthenticateAsync(Token(next), "GET", Catalog, NoBody)).CallerName.ShouldBe("Portal (next)");

        await Keys().RevokeAsync(first.Id);

        (await authenticator.AuthenticateAsync(Token(current), "GET", Catalog, NoBody)).Accepted.ShouldBeFalse();
        (await authenticator.AuthenticateAsync(Token(next), "GET", Catalog, NoBody)).Accepted.ShouldBeTrue();
    }

    [Fact]
    public async Task AKeyFromTheSettings_SignsWithoutBeingRegistered()
    {
        using var key = CallKeys.New();
        var check = await Authenticator(("Portal (this run)", key)).AuthenticateAsync(Token(key), "GET", Catalog, NoBody);

        check.Accepted.ShouldBeTrue(check.Problem);
        check.CallerName.ShouldBe("Portal (this run)");
    }

    [Fact]
    public void ABadKeyInTheSettings_StopsTheStart()
    {
        Should.Throw<InvalidOperationException>(() => RaCallerSettings.From(null,
            [new RaConfiguredCallerKey { Name = "Portal", PublicKey = "not a key" }], false));
    }

    [Fact]
    public async Task AKeyThatDoesNotSayWhenItExpires_IsNotRegistered()
    {
        using var key = CallKeys.New();
        var ex = await Should.ThrowAsync<RaCallerKeyException>(() => Keys().RegisterAsync("Portal", key.ExportSubjectPublicKeyInfoPem()));
        ex.Message.ShouldContain("expire");
    }

    [Fact]
    public async Task AKeyGoodForLongerThanAYear_IsNotRegistered_AndNeitherIsOneAlreadyExpired()
    {
        using var key = CallKeys.New();

        await Should.ThrowAsync<RaCallerKeyException>(() => Keys().RegisterAsync("Portal", Cert(key, days: 400)));
        await Should.ThrowAsync<RaCallerKeyException>(() =>
            Keys().RegisterAsync("Portal", RaCallKey.PublicJwk(key, _clock.Now.AddDays(800))));
        await Should.ThrowAsync<RaCallerKeyException>(() =>
            Keys().RegisterAsync("Portal", CallKeys.CertificatePem(key, _clock.Now.AddDays(-1), _clock.Now.AddDays(-30))));
        (await Keys().GetAllAsync()).ShouldBeEmpty();
    }

    [Fact]
    public async Task TheSameKeyTwice_IsRefused_EvenAfterItWasRevoked()
    {
        using var key = CallKeys.New();
        var registered = await Keys().RegisterAsync("Portal", Cert(key));

        await Should.ThrowAsync<RaCallerKeyException>(() => Keys().RegisterAsync("Portal again", RaCallKey.PublicJwk(key, _clock.Now.AddDays(30))));
        await Keys().RevokeAsync(registered.Id);
        await Should.ThrowAsync<RaCallerKeyException>(() => Keys().RegisterAsync("Portal again", Cert(key)));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("  ")]
    public async Task AKeyNeedsAName(string? name)
    {
        using var key = CallKeys.New();
        await Should.ThrowAsync<RaCallerKeyException>(() => Keys().RegisterAsync(name, Cert(key)));
    }

    [Fact]
    public async Task WhatIsPasted_MustBeAKey()
    {
        var ex = await Should.ThrowAsync<RaCallerKeyException>(() => Keys().RegisterAsync("Portal", "hello"));
        ex.Message.ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    public async Task RegisteringAndRevoking_AreInTheAuditTrail()
    {
        using var key = CallKeys.New();
        var registered = await Keys().RegisterAsync("Portal", Cert(key));
        await Keys().RevokeAsync(registered.Id);

        await using var db = _db.CreateDbContext();
        var events = await db.AuditEvents.OrderBy(e => e.Id).ToListAsync();
        events.Select(e => e.Action).ShouldBe([AuditActions.RaCallerKeyRegistered, AuditActions.RaCallerKeyRevoked]);
        events.ShouldAllBe(e => e.EntityType == "RaCallerKey" && e.EntityId == registered.Id && e.EntityName == "Portal");
    }

    [Fact]
    public async Task OnlyAnAdministrator_ManagesTheKeys()
    {
        using var key = CallKeys.New();
        var operatorOnly = TestOperators.With(Permission.View, Permission.Operate);

        await Should.ThrowAsync<Exception>(() => Keys(operatorOnly).RegisterAsync("Portal", Cert(key)));
        await Should.ThrowAsync<Exception>(() => Keys(operatorOnly).GetAllAsync());
        await Should.ThrowAsync<Exception>(() => Keys(TestOperators.Anonymous).RevokeAsync(1));
        (await Keys().GetAllAsync()).ShouldBeEmpty();
    }
}

/// <summary>
/// The portal's own client, signing with the portal's signer, against the check the CA runs. The handler stands
/// where the CA's RA API does and decides the way it does: a signed call first, the shared key only if the CA
/// still takes one.
/// </summary>
public class CaApiClientSignedCallTests
{
    private const string SharedKey = "a-shared-key-for-this-test-only";

    private sealed class CaSide(RaCallAuthenticator authenticator, RaCallerSettings settings, string? sharedKey) : HttpMessageHandler
    {
        public List<(string? AcceptedBy, string? Problem, bool SentSharedKey, bool SentToken)> Calls { get; } = [];
        public Func<byte[], byte[]>? Tamper { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(ct);
            if (Tamper is not null) body = Tamper(body);
            var token = request.Headers.TryGetValues(RaCallToken.Header, out var t) ? t.Single() : null;
            var shared = request.Headers.TryGetValues("X-RA-ApiKey", out var s) ? s.Single() : null;

            var check = token is null ? null : await authenticator.AuthenticateAsync(token, request.Method.Method,
                request.RequestUri!.PathAndQuery, RaCallToken.HashBody(body), ct);
            var admission = settings.Admit(check, shared, sharedKey);
            var acceptedBy = admission.By;
            Calls.Add((acceptedBy, admission.TokenProblem, shared is not null, token is not null));

            if (acceptedBy is null) return new HttpResponseMessage(HttpStatusCode.Unauthorized);
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = request.Method == HttpMethod.Get
                    ? JsonContent.Create(new CatalogResponse())
                    : JsonContent.Create(new IssuanceApiResult()),
            };
            response.Headers.Add(RaCallToken.AcceptedByHeader, acceptedBy);
            return response;
        }
    }

    private readonly TestDbContextFactory _db = new();

    private (CaApiClient Client, CaSide Ca) Create(ECDsa? portalKey, ECDsa? registeredAtCa, string? caSharedKey = null,
        string? portalSharedKey = null, bool signedOnly = false, bool caSignedCallsOnly = false)
    {
        var settings = RaCallerSettings.From(null,
            registeredAtCa is null ? [] : [new RaConfiguredCallerKey { Name = "Portal", PublicKey = registeredAtCa.ExportSubjectPublicKeyInfoPem() }],
            RaCallerSettings.TakesSharedKey(useMtls: false, caSignedCallsOnly, caSharedKey));
        var ca = new CaSide(new RaCallAuthenticator(_db, settings), settings, caSharedKey);
        var options = Options.Create(new PortalOptions
        {
            RaApiKey = portalSharedKey,
            CaCall = { PrivateKey = portalKey?.ExportPkcs8PrivateKeyPem(), SignedOnly = signedOnly },
        });
        var signer = new CaCallSigner(new ServiceCollection().BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(),
            options, new CaCallKeyProtector(new EphemeralDataProtectionProvider()), TimeProvider.System,
            NullLogger<CaCallSigner>.Instance);
        return (new CaApiClient(new HttpClient(ca) { BaseAddress = new Uri("https://ca.test") }, options,
            portalKey is null ? null : signer), ca);
    }

    [Fact]
    public async Task TheClientsCalls_AreSigned_AndTheCaTakesThem_WithNoSharedKeyAnywhere()
    {
        using var key = CallKeys.New();
        var (client, ca) = Create(key, key);

        (await client.GetCatalogAsync()).ShouldNotBeNull();
        await client.IssueAsync(new IssuanceApiRequest { CsrPem = "csr", ProfileId = "prof_client", TrustDomainId = "td_example", RequesterRef = "user:1" });
        (await client.GetCatalogAsync()).ShouldNotBeNull();

        ca.Calls.Count.ShouldBe(3);
        ca.Calls.ShouldAllBe(c => c.AcceptedBy == RaCallToken.BySignedCall && c.SentToken && !c.SentSharedKey);
    }

    [Fact]
    public async Task ABodyChangedOnTheWay_IsRefused()
    {
        using var key = CallKeys.New();
        var (client, ca) = Create(key, key);
        ca.Tamper = body => Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(body).Replace("prof_client", "prof_server"));

        // An empty 401 is not a result the client can read; what matters here is that the CA refused it.
        await Should.ThrowAsync<Exception>(() => client.IssueAsync(
            new IssuanceApiRequest { CsrPem = "csr", ProfileId = "prof_client", TrustDomainId = "td_example", RequesterRef = "user:1" }));

        ca.Calls.Single().Problem.ShouldBe("it was signed for another body");
    }

    [Fact]
    public async Task AKeyTheCaDoesNotKnow_IsRefused()
    {
        using var key = CallKeys.New();
        using var other = CallKeys.New();
        var (client, ca) = Create(key, other);

        await Should.ThrowAsync<HttpRequestException>(() => client.GetCatalogAsync());

        ca.Calls.Single().Problem.ShouldBe("its key is not registered here");
    }

    [Fact]
    public async Task WhileBothSidesStillHoldTheSharedKey_ASignedCallIsWhatLetsItIn()
    {
        using var key = CallKeys.New();
        var (client, ca) = Create(key, key, caSharedKey: SharedKey, portalSharedKey: SharedKey);

        await client.GetCatalogAsync();

        ca.Calls.Single().ShouldBe((RaCallToken.BySignedCall, null, true, true));
    }

    [Fact]
    public async Task APortalWithNoKeyYet_StillGetsInWithTheSharedKey_WhileTheCaTakesOne()
    {
        var (client, ca) = Create(null, null, caSharedKey: SharedKey, portalSharedKey: SharedKey);

        await client.GetCatalogAsync();

        ca.Calls.Single().ShouldBe((RaCallToken.BySharedKey, null, true, false));
    }

    [Fact]
    public async Task TheSharedKey_IsRefused_OnceTheCaNoLongerTakesOne()
    {
        var (client, ca) = Create(null, null, caSharedKey: null, portalSharedKey: SharedKey);

        await Should.ThrowAsync<HttpRequestException>(() => client.GetCatalogAsync());

        ca.Calls.Single().AcceptedBy.ShouldBeNull();
    }

    [Fact]
    public async Task TheSharedKey_IsRefused_WhenTheCaIsSetToSignedCallsOnly_ThoughItStillHoldsOne()
    {
        var (client, ca) = Create(null, null, caSharedKey: SharedKey, portalSharedKey: SharedKey, caSignedCallsOnly: true);

        await Should.ThrowAsync<HttpRequestException>(() => client.GetCatalogAsync());

        ca.Calls.Single().AcceptedBy.ShouldBeNull();
    }

    [Fact]
    public async Task AWrongSharedKey_IsRefused()
    {
        var (client, ca) = Create(null, null, caSharedKey: SharedKey, portalSharedKey: SharedKey + "x");

        await Should.ThrowAsync<HttpRequestException>(() => client.GetCatalogAsync());

        ca.Calls.Single().AcceptedBy.ShouldBeNull();
    }

    [Fact]
    public async Task ARefusedToken_StillGetsInOnTheSharedKey_AndTheCaSaysWhyTheTokenFailed()
    {
        using var key = CallKeys.New();
        using var other = CallKeys.New();
        var (client, ca) = Create(key, other, caSharedKey: SharedKey, portalSharedKey: SharedKey);

        await client.GetCatalogAsync();

        ca.Calls.Single().ShouldBe((RaCallToken.BySharedKey, "its key is not registered here", true, true));
    }

    [Theory]
    [InlineData(false, false, "key", true)]
    [InlineData(false, false, null, false)]
    [InlineData(false, false, "", false)]
    [InlineData(false, true, "key", false)]
    [InlineData(true, false, "key", false)]
    public void TheSharedKey_IsTakenOnlyWhileOneIsConfigured(bool useMtls, bool signedCallsOnly, string? key, bool taken) =>
        RaCallerSettings.TakesSharedKey(useMtls, signedCallsOnly, key).ShouldBe(taken);

    [Fact]
    public async Task SignedOnly_SendsNoSharedKey_WhateverTheSettingsHold()
    {
        using var key = CallKeys.New();
        var (client, ca) = Create(key, key, portalSharedKey: SharedKey, signedOnly: true);

        await client.GetCatalogAsync();

        ca.Calls.Single().ShouldBe((RaCallToken.BySignedCall, null, false, true));
    }

    [Fact]
    public async Task TheProbe_SendsTheTokenAlone_AndSaysHowTheCaTookIt()
    {
        using var key = CallKeys.New();
        var (client, ca) = Create(key, key, caSharedKey: SharedKey, portalSharedKey: SharedKey);
        var keyId = RaCallKey.KeyIdOf(key);

        var probe = await client.ProbeAsync((method, path, body) =>
            RaCallToken.Create(key, keyId, "sigyll-portal", RaCallToken.DefaultAudience, method, path, body.Span, DateTimeOffset.UtcNow));

        probe.Status.ShouldBe(HttpStatusCode.OK);
        probe.AcceptedBy.ShouldBe(RaCallToken.BySignedCall);
        ca.Calls.Single().SentSharedKey.ShouldBeFalse();
    }
}
