#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Contracts;
using Xunit;

namespace Sigyll.Signing.Tests;

/// <summary>
/// A call token signed with either kind of key, ES256 or ML-DSA: what the CA takes, and that a key is never taken
/// under an algorithm other than its own. The tests that need a real ML-DSA key return early on a machine whose
/// cryptography library has none; the rest run everywhere.
/// </summary>
public class RaCallAlgorithmTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);
    private const string Catalog = "/api/ra/catalog";
    private static readonly string NoBody = RaCallToken.HashBody([]);

    private readonly TestDbContextFactory _db = new();
    private readonly HandClock _clock = new(Start);

    private static RaCallerSettings Settings(params string[] algorithms) =>
        RaCallerSettings.From(null, null, sharedKeyAccepted: false, algorithms);

    private RaCallerKeyService Keys(RaCallerSettings? settings = null) =>
        new(_db, TestOperators.Full, new AuditTrail(_db, TestOperators.Full), _clock, settings ?? Settings());

    private RaCallAuthenticator Authenticator(RaCallerSettings? settings = null) => new(_db, settings ?? Settings(), _clock);

    private string Token(RaCallSigningKey key) =>
        RaCallToken.Create(key, key.KeyId, "sigyll-portal", RaCallToken.DefaultAudience, "GET", Catalog, [], _clock.Now);

    private string Cert(RaCallSigningKey key) =>
        key.SelfSignedCertificatePem("CN=Test portal call key", _clock.Now.AddMinutes(-5), _clock.Now.AddDays(365));

    /// <summary>A token whose header says what the test wants, signed for real by <paramref name="key"/>.</summary>
    private string Saying(string algorithm, string keyId, RaCallSigningKey key)
    {
        var real = Token(key).Split('.');
        var header = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(
            $$"""{"alg":"{{algorithm}}","typ":"{{RaCallToken.Type}}","kid":"{{keyId}}"}"""));
        var signed = $"{header}.{real[1]}";
        return $"{signed}.{Base64Url.EncodeToString(key.Sign(Encoding.ASCII.GetBytes(signed)))}";
    }

    // ── Everywhere ──

    [Fact]
    public void TheListOfAlgorithms_DefaultsToEs256AndMlDsa65_AndRefusesANameItDoesNotKnow()
    {
        Settings().AllowedAlgorithms.ShouldBe([RaCallAlgorithms.Es256, RaCallAlgorithms.MlDsa65]);
        Settings("ML-DSA-87", " ES256 ").AllowedAlgorithms.ShouldBe(["ML-DSA-87", "ES256"]);
        Should.Throw<InvalidOperationException>(() => Settings("RS256")).Message.ShouldContain("Ra:CallAlgorithms");
        Should.Throw<InvalidOperationException>(() => Settings("none"));
    }

    [Fact]
    public void ATokenNamingAnAlgorithmNobodyKnows_IsNotACallToken()
    {
        using var key = RaCallSigningKey.Generate(RaCallAlgorithms.Es256);

        RaCallToken.HeaderOf(Saying("none", key.KeyId, key)).ShouldBeNull();
        RaCallToken.HeaderOf(Saying("HS256", key.KeyId, key)).ShouldBeNull();
        RaCallToken.HeaderOf(Token(key)).ShouldBe((RaCallAlgorithms.Es256, key.KeyId));
    }

    [Fact]
    public void AKey_IsNeverCheckedUnderAnotherAlgorithm()
    {
        using var key = RaCallSigningKey.Generate(RaCallAlgorithms.Es256);
        var token = Saying(RaCallAlgorithms.MlDsa65, key.KeyId, key);

        var check = RaCallToken.Verify(token, key, RaCallToken.DefaultAudience, "GET", Catalog, NoBody, _clock.Now);

        check.Ok.ShouldBeFalse();
        check.Problem.ShouldBe("it says it is signed with ML-DSA-65, and its key is an ES256 key");
    }

    [Fact]
    public async Task ACallNamingAnotherAlgorithmThanItsRegisteredKeys_IsRefused()
    {
        using var key = RaCallSigningKey.Generate(RaCallAlgorithms.Es256);
        await Keys().RegisterAsync("Portal", Cert(key));

        var check = await Authenticator().AuthenticateAsync(Saying(RaCallAlgorithms.MlDsa65, key.KeyId, key), "GET", Catalog, NoBody);

        check.Accepted.ShouldBeFalse();
        check.Problem.ShouldBe("it says it is signed with ML-DSA-65, and the key 'Portal' is an ES256 key");
        (await Authenticator().AuthenticateAsync(Token(key), "GET", Catalog, NoBody)).Accepted.ShouldBeTrue();
    }

    [Fact]
    public async Task AnAlgorithmOffTheList_IsRefused_WhateverItsKey()
    {
        using var key = RaCallSigningKey.Generate(RaCallAlgorithms.Es256);
        await Keys().RegisterAsync("Portal", Cert(key));
        var postQuantumOnly = Settings(RaCallAlgorithms.MlDsa65);

        // The key stands and the signature is good; ES256 is simply no longer taken.
        var check = await Authenticator(postQuantumOnly).AuthenticateAsync(Token(key), "GET", Catalog, NoBody);
        check.Accepted.ShouldBeFalse();
        check.Problem.ShouldBe("it is signed with ES256, which this CA does not take (Ra:CallAlgorithms)");

        // And a token that claims an algorithm the default list leaves out is refused before its key is looked up.
        var claimed = await Authenticator().AuthenticateAsync(Saying(RaCallAlgorithms.MlDsa87, key.KeyId, key), "GET", Catalog, NoBody);
        claimed.Problem.ShouldBe("it is signed with ML-DSA-87, which this CA does not take (Ra:CallAlgorithms)");

        // Nor is a key of an algorithm off the list registered.
        using var another = RaCallSigningKey.Generate(RaCallAlgorithms.Es256);
        (await Should.ThrowAsync<RaCallerKeyException>(() => Keys(postQuantumOnly).RegisterAsync("Portal (next)", Cert(another))))
            .Message.ShouldContain("ES256");
    }

    [Fact]
    public async Task AKeyRegisteredBeforeKeysRecordedTheirAlgorithm_StillSigns()
    {
        using var ec = CallKeys.New();
        await using (var db = _db.CreateDbContext())
        {
            // As the row was before the column: nothing says ES256 but the default.
            db.RaCallerKeys.Add(new RaCallerKey
            {
                Name = "Portal", KeyId = RaCallKey.KeyIdOf(ec), PublicKeyPem = ec.ExportSubjectPublicKeyInfoPem(), CreatedBy = "admin",
                CreatedAt = _clock.Now.UtcDateTime, ExpiresAt = _clock.Now.AddDays(200).UtcDateTime,
            });
            await db.SaveChangesAsync();
        }
        var token = RaCallToken.Create(ec, RaCallKey.KeyIdOf(ec), "sigyll-portal", RaCallToken.DefaultAudience, "GET", Catalog, [], _clock.Now);

        var check = await Authenticator().AuthenticateAsync(token, "GET", Catalog, NoBody);

        check.Accepted.ShouldBeTrue(check.Problem);
        (await Keys().GetAllAsync()).Single().Algorithm.ShouldBe(RaCallAlgorithms.Es256);
    }

    [Fact]
    public void AnAlgorithmThisMachineLacks_IsSaidPlainly_NeverSwappedForAnother()
    {
        RaCallAlgorithms.Unavailable(RaCallAlgorithms.Es256).ShouldBeNull();
        RaCallAlgorithms.Unavailable("RS256").ShouldNotBeNull();
        if (MLDsa.IsSupported)
        {
            RaCallAlgorithms.Unavailable(RaCallAlgorithms.MlDsa65).ShouldBeNull();
            return;
        }
        RaCallAlgorithms.Unavailable(RaCallAlgorithms.MlDsa65)!.ShouldContain("ML-DSA");
        Should.Throw<PlatformNotSupportedException>(() => RaCallSigningKey.Generate(RaCallAlgorithms.MlDsa65));
    }

    // ── With a real ML-DSA key ──

    [Theory]
    [InlineData(RaCallAlgorithms.MlDsa44)]
    [InlineData(RaCallAlgorithms.MlDsa65)]
    [InlineData(RaCallAlgorithms.MlDsa87)]
    public void AnMlDsaToken_IsTaken_AndATamperedOneIsNot(string algorithm)
    {
        if (!MLDsa.IsSupported) return;   // not on this platform's crypto library
        using var key = RaCallSigningKey.Generate(algorithm);
        var token = Token(key);

        RaCallToken.HeaderOf(token).ShouldBe((algorithm, key.KeyId));
        var check = RaCallToken.Verify(token, key, RaCallToken.DefaultAudience, "GET", Catalog, NoBody, _clock.Now);
        check.Ok.ShouldBeTrue(check.Problem);

        RaCallToken.Verify(token, key, RaCallToken.DefaultAudience, "GET", "/api/ra/other", NoBody, _clock.Now)
            .Problem.ShouldBe("it was signed for another path");
        using var stranger = RaCallSigningKey.Generate(algorithm);
        RaCallToken.Verify(token, stranger, RaCallToken.DefaultAudience, "GET", Catalog, NoBody, _clock.Now)
            .Problem.ShouldBe("its signature is not this key's");
        using var ec = RaCallSigningKey.Generate(RaCallAlgorithms.Es256);
        RaCallToken.Verify(token, ec, RaCallToken.DefaultAudience, "GET", Catalog, NoBody, _clock.Now)
            .Problem.ShouldBe($"it says it is signed with {algorithm}, and its key is an ES256 key");
    }

    [Fact]
    public void AnMlDsaKey_ReadsFromEveryForm_AsTheSameKeyAndAlgorithm()
    {
        if (!MLDsa.IsSupported) return;
        using var key = RaCallSigningKey.Generate(RaCallAlgorithms.MlDsa65);
        var expires = _clock.Now.AddDays(365);
        var cert = Cert(key);
        var jwk = key.PublicJwk(expires);

        jwk.ShouldContain("\"kty\":\"AKP\"");
        jwk.ShouldContain("\"alg\":\"ML-DSA-65\"");
        jwk.ShouldNotContain("priv");
        foreach (var form in new[] { cert, CallKeys.WithoutArmor(cert), key.PublicKeyPem(), CallKeys.WithoutArmor(key.PublicKeyPem()), jwk, "{\"keys\":[" + jwk + "]}" })
        {
            var read = RaCallKey.Parse(form);
            read.KeyId.ShouldBe(key.KeyId);
            read.Algorithm.ShouldBe(RaCallAlgorithms.MlDsa65);
        }
        RaCallKey.Parse(cert).ExpiresAt.ShouldBe(expires.UtcDateTime);
        RaCallKey.Parse(jwk).ExpiresAt.ShouldBe(expires.UtcDateTime);

        using var readBack = RaCallKey.Parse(cert).Open();
        var data = "signed"u8.ToArray();
        readBack.Verify(data, key.Sign(data)).ShouldBeTrue();
    }

    [Fact]
    public void AnMlDsaPrivateKey_IsNotTakenForAPublicOne_AndIsKeptAsItsSeed()
    {
        if (!MLDsa.IsSupported) return;
        using var key = RaCallSigningKey.Generate(RaCallAlgorithms.MlDsa65);
        var seed = key.ExportPrivate();

        seed.Length.ShouldBe(32);
        var privateJwk = key.PublicJwk().TrimEnd('}') + ",\"priv\":\"" + Base64Url.EncodeToString(seed) + "\"}";
        Should.Throw<FormatException>(() => RaCallKey.Parse(privateJwk)).Message.ShouldContain("private half");

        using var reopened = RaCallSigningKey.OpenPrivate(RaCallAlgorithms.MlDsa65, seed);
        reopened.KeyId.ShouldBe(key.KeyId);
        var data = "signed"u8.ToArray();
        key.Verify(data, reopened.Sign(data)).ShouldBeTrue();

        using var mlDsa = MLDsa.ImportMLDsaPrivateSeed(MLDsaAlgorithm.MLDsa65, seed);
        using var fromPkcs8 = RaCallSigningKey.ReadPrivate(mlDsa.ExportPkcs8PrivateKeyPem());
        fromPkcs8.Algorithm.ShouldBe(RaCallAlgorithms.MlDsa65);
        fromPkcs8.KeyId.ShouldBe(key.KeyId);
        Should.Throw<FormatException>(() => RaCallKey.Parse(mlDsa.ExportPkcs8PrivateKeyPem())).Message.ShouldContain("private key");
    }

    [Fact]
    public async Task ARegisteredMlDsaKey_SignsACallTheCaTakes_BesideAnEs256Key()
    {
        if (!MLDsa.IsSupported) return;
        using var classical = RaCallSigningKey.Generate(RaCallAlgorithms.Es256);
        using var postQuantum = RaCallSigningKey.Generate(RaCallAlgorithms.MlDsa65);
        await Keys().RegisterAsync("Portal", Cert(classical));
        var registered = await Keys().RegisterAsync("Portal (post-quantum)", postQuantum.PublicJwk(_clock.Now.AddDays(365)));

        registered.Algorithm.ShouldBe(RaCallAlgorithms.MlDsa65);
        registered.KeyId.ShouldBe(postQuantum.KeyId);
        var authenticator = Authenticator();

        var first = await authenticator.AuthenticateAsync(Token(postQuantum), "GET", Catalog, NoBody);
        first.Accepted.ShouldBeTrue(first.Problem);
        first.CallerName.ShouldBe("Portal (post-quantum)");
        (await authenticator.AuthenticateAsync(Token(classical), "GET", Catalog, NoBody)).CallerName.ShouldBe("Portal");

        // The ML-DSA key's id under an ES256 header, signed by an EC key: the key's own algorithm decides.
        var crossed = await authenticator.AuthenticateAsync(Saying(RaCallAlgorithms.Es256, postQuantum.KeyId, classical), "GET", Catalog, NoBody);
        crossed.Problem.ShouldBe("it says it is signed with ES256, and the key 'Portal (post-quantum)' is an ML-DSA-65 key");
    }

    [Fact]
    public async Task AnMlDsaKeyOfAStrengthOffTheList_IsNotRegistered_UntilTheSettingsNameIt()
    {
        if (!MLDsa.IsSupported) return;
        using var key = RaCallSigningKey.Generate(RaCallAlgorithms.MlDsa87);

        (await Should.ThrowAsync<RaCallerKeyException>(() => Keys().RegisterAsync("Portal", Cert(key))))
            .Message.ShouldContain("ML-DSA-87");

        var wider = Settings(RaCallAlgorithms.Es256, RaCallAlgorithms.MlDsa65, RaCallAlgorithms.MlDsa87);
        (await Keys(wider).RegisterAsync("Portal", Cert(key))).Algorithm.ShouldBe(RaCallAlgorithms.MlDsa87);
        (await Authenticator(wider).AuthenticateAsync(Token(key), "GET", Catalog, NoBody)).Accepted.ShouldBeTrue();
        (await Authenticator().AuthenticateAsync(Token(key), "GET", Catalog, NoBody)).Accepted.ShouldBeFalse();
    }

    [Fact]
    public void AKeyNamedInTheSettings_MustBeOfAnAlgorithmOnTheList()
    {
        if (!MLDsa.IsSupported) return;
        using var key = RaCallSigningKey.Generate(RaCallAlgorithms.MlDsa65);
        var named = new[] { new RaConfiguredCallerKey { Name = "Portal", PublicKey = key.PublicKeyPem() } };

        RaCallerSettings.From(null, named, sharedKeyAccepted: false).ConfiguredKeys.Single().Key.Algorithm.ShouldBe(RaCallAlgorithms.MlDsa65);
        Should.Throw<InvalidOperationException>(() => RaCallerSettings.From(null, named, sharedKeyAccepted: false, [RaCallAlgorithms.Es256]))
            .Message.ShouldContain("ML-DSA-65");
    }
}
