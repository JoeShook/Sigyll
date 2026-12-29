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
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Contracts;

namespace Sigyll.Integration.Tests;

/// <summary>
/// Calls to the RA API signed the way the portal signs them (<see cref="RaCallToken.Create"/>, the code the
/// portal's client runs), against the CA as it starts in production, over PostgreSQL with the Flyway schema. The
/// run's CA still holds a shared key, as a deployment does while it moves over; these calls do not send it unless
/// the test says so.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class RaSignedCallPostgresTests(SigyllApp app)
{
    private const string Catalog = "/api/ra/catalog";

    /// <summary>A caller with no shared key and no cookies.</summary>
    private HttpClient Caller()
    {
        var client = app.RaClient();
        client.DefaultRequestHeaders.Remove("X-RA-ApiKey");
        return client;
    }

    private static string CertificatePem(ECDsa key, int days = 365)
    {
        var request = new CertificateRequest("CN=Test portal call key", key, HashAlgorithmName.SHA256);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(days));
        return cert.ExportCertificatePem();
    }

    private Task<T> AsAdminAsync<T>(Func<RaCallerKeyService, Task<T>> work) => app.WithServicesAsync(async services =>
    {
        services.GetRequiredService<OperatorContext>().RunAs(OperatorIdentity.System("ra-signed-call-tests", Permission.Administer));
        return await work(services.GetRequiredService<RaCallerKeyService>());
    });

    private async Task<(ECDsa Key, RaCallerKey Registered)> RegisterAsync(string name)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var registered = await AsAdminAsync(keys => keys.RegisterAsync($"{name} {Guid.NewGuid():N}"[..Math.Min(60, name.Length + 33)], CertificatePem(key)));
        return (key, registered);
    }

    private static HttpRequestMessage Signed(ECDsa key, HttpMethod method, string path, byte[]? body = null,
        string audience = RaCallToken.DefaultAudience, string? signedPath = null, byte[]? signedBody = null, DateTimeOffset? at = null)
    {
        var request = new HttpRequestMessage(method, path);
        if (body is not null)
            request.Content = new ByteArrayContent(body) { Headers = { ContentType = new("application/json") } };
        request.Headers.Add(RaCallToken.Header, RaCallToken.Create(key, RaCallKey.KeyIdOf(key), RaCallToken.DefaultIssuer, audience,
            method.Method, signedPath ?? path, signedBody ?? body ?? [], at ?? DateTimeOffset.UtcNow));
        return request;
    }

    private static string? AcceptedBy(HttpResponseMessage response) =>
        response.Headers.TryGetValues(RaCallToken.AcceptedByHeader, out var by) ? by.Single() : null;

    private static byte[] IssueBody(string profile = "prof_no-such-profile") => JsonSerializer.SerializeToUtf8Bytes(
        new IssuanceApiRequest { CsrPem = "not a csr", ProfileId = profile, TrustDomainId = "td_no-such-trust-domain", RequesterRef = "test" },
        JsonSerializerOptions.Web);

    [Fact]
    public async Task ASignedCall_GetsIn_WithNoSharedKey_AndTheKeysUseIsNoted()
    {
        var (key, registered) = await RegisterAsync("Portal");
        using var _ = key;
        using var caller = Caller();

        using var response = await caller.SendAsync(Signed(key, HttpMethod.Get, Catalog));

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        AcceptedBy(response).ShouldBe(RaCallToken.BySignedCall);
        (await response.Content.ReadFromJsonAsync<CatalogResponse>()).ShouldNotBeNull();

        var stored = (await AsAdminAsync(keys => keys.GetAllAsync())).Single(k => k.Id == registered.Id);
        stored.KeyId.ShouldBe(RaCallKey.KeyIdOf(key));
        stored.LastUsedAt.ShouldNotBeNull();
        stored.CreatedBy.ShouldBe("ra-signed-call-tests");
        (await app.AuditEventsAsync(registered.Name)).Select(e => e.Action).ShouldBe([AuditActions.RaCallerKeyRegistered]);
    }

    [Fact]
    public async Task ACallWithNothing_IsRefused()
    {
        using var caller = Caller();
        (await caller.GetAsync(Catalog)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ASignedCallWithABody_GetsIn_AndTheEndpointReadsTheBodyAfterTheCheck()
    {
        var (key, _) = await RegisterAsync("Portal");
        using var __ = key;
        using var caller = Caller();

        using var response = await caller.SendAsync(Signed(key, HttpMethod.Post, "/api/ra/issue", IssueBody()));

        // The request names nothing this CA has, so it is not issued; it was let in and read, which is the point.
        response.StatusCode.ShouldNotBe(HttpStatusCode.Unauthorized);
        AcceptedBy(response).ShouldBe(RaCallToken.BySignedCall);
        var result = await response.Content.ReadFromJsonAsync<IssuanceApiResult>();
        result.ShouldNotBeNull();
        result.Success.ShouldBeFalse();
        result.Error.ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    public async Task ABodyOtherThanTheOneSigned_IsRefused()
    {
        var (key, _) = await RegisterAsync("Portal");
        using var __ = key;
        using var caller = Caller();

        using var response = await caller.SendAsync(
            Signed(key, HttpMethod.Post, "/api/ra/issue", IssueBody("Another profile"), signedBody: IssueBody()));

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ATokenForAnotherPathMethodOrAudience_IsRefused()
    {
        var (key, _) = await RegisterAsync("Portal");
        using var __ = key;
        using var caller = Caller();

        (await caller.SendAsync(Signed(key, HttpMethod.Post, "/api/ra/issue", IssueBody(), signedPath: "/api/ra/client/issue")))
            .StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await caller.SendAsync(Signed(key, HttpMethod.Get, Catalog + "?x=1", signedPath: Catalog)))
            .StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await caller.SendAsync(Signed(key, HttpMethod.Get, Catalog, audience: "another-ca")))
            .StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await caller.SendAsync(Signed(key, HttpMethod.Get, Catalog, at: DateTimeOffset.UtcNow.AddMinutes(-10))))
            .StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await caller.SendAsync(Signed(key, HttpMethod.Get, Catalog))).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task TheSameTokenAgain_IsRefused()
    {
        var (key, _) = await RegisterAsync("Portal");
        using var __ = key;
        using var caller = Caller();
        var token = Signed(key, HttpMethod.Get, Catalog).Headers.GetValues(RaCallToken.Header).Single();

        HttpRequestMessage WithToken()
        {
            var request = new HttpRequestMessage(HttpMethod.Get, Catalog);
            request.Headers.Add(RaCallToken.Header, token);
            return request;
        }

        (await caller.SendAsync(WithToken())).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await caller.SendAsync(WithToken())).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task AKeyTheCaDoesNotHold_IsRefused()
    {
        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var caller = Caller();

        (await caller.SendAsync(Signed(stranger, HttpMethod.Get, Catalog))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ARevokedKey_IsRefusedFromTheNextCall_AndTheRevocationIsAudited()
    {
        var (key, registered) = await RegisterAsync("Portal");
        using var _ = key;
        using var caller = Caller();
        (await caller.SendAsync(Signed(key, HttpMethod.Get, Catalog))).StatusCode.ShouldBe(HttpStatusCode.OK);

        await AsAdminAsync(async keys => { await keys.RevokeAsync(registered.Id); return true; });

        (await caller.SendAsync(Signed(key, HttpMethod.Get, Catalog))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await app.AuditEventsAsync(registered.Name)).Select(e => e.Action)
            .ShouldBe([AuditActions.RaCallerKeyRegistered, AuditActions.RaCallerKeyRevoked]);
        var stored = (await AsAdminAsync(keys => keys.GetAllAsync())).Single(k => k.Id == registered.Id);
        stored.RevokedAt.ShouldNotBeNull();
        stored.RevokedBy.ShouldBe("ra-signed-call-tests");
    }

    [Fact]
    public async Task AKeyPastItsDate_IsRefused()
    {
        var (key, registered) = await RegisterAsync("Portal");
        using var _ = key;
        using var caller = Caller();
        (await caller.SendAsync(Signed(key, HttpMethod.Get, Catalog))).StatusCode.ShouldBe(HttpStatusCode.OK);

        await app.ExecuteSqlAsync($"""UPDATE sigil."RaCallerKeys" SET "ExpiresAt" = now() - INTERVAL '1 minute' WHERE "Id" = {registered.Id}""");

        (await caller.SendAsync(Signed(key, HttpMethod.Get, Catalog))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task TwoKeysAtOnce_BothGetIn()
    {
        var (current, _) = await RegisterAsync("Portal current");
        var (next, _) = await RegisterAsync("Portal next");
        using var _a = current;
        using var _b = next;
        using var caller = Caller();

        (await caller.SendAsync(Signed(current, HttpMethod.Get, Catalog))).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await caller.SendAsync(Signed(next, HttpMethod.Get, Catalog))).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await caller.SendAsync(Signed(current, HttpMethod.Get, Catalog))).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task TheSameKey_IsNotRegisteredTwice_InPostgres()
    {
        var (key, _) = await RegisterAsync("Portal");
        using var __ = key;

        await Should.ThrowAsync<RaCallerKeyException>(() => AsAdminAsync(keys => keys.RegisterAsync("Portal again", CertificatePem(key))));
    }

    [Fact]
    public async Task TheSharedKey_StillGetsIn_WhileThisCaHoldsOne_AndTheAnswerSaysSo()
    {
        using var caller = app.RaClient();

        using var response = await caller.GetAsync(Catalog);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        AcceptedBy(response).ShouldBe(RaCallToken.BySharedKey);
        response.Headers.Contains(RaCallToken.TokenProblemHeader).ShouldBeFalse();
    }

    [Fact]
    public async Task WithBoth_TheSignedCallIsWhatCounts_AndARefusedTokenFallsBackToTheSharedKeyWithTheReason()
    {
        var (key, _) = await RegisterAsync("Portal");
        using var __ = key;
        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var caller = app.RaClient();

        using var signed = await caller.SendAsync(Signed(key, HttpMethod.Get, Catalog));
        AcceptedBy(signed).ShouldBe(RaCallToken.BySignedCall);

        using var fallback = await caller.SendAsync(Signed(stranger, HttpMethod.Get, Catalog));
        fallback.StatusCode.ShouldBe(HttpStatusCode.OK);
        AcceptedBy(fallback).ShouldBe(RaCallToken.BySharedKey);
        fallback.Headers.GetValues(RaCallToken.TokenProblemHeader).Single().ShouldBe("its key is not registered here");
    }

    [Fact]
    public async Task AWrongSharedKey_IsRefused()
    {
        using var caller = Caller();
        caller.DefaultRequestHeaders.Add("X-RA-ApiKey", new string('0', 64));

        (await caller.GetAsync(Catalog)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ThisCa_SaysItStillTakesTheSharedKey_AndWouldNotWithoutOne()
    {
        var settings = await app.WithServicesAsync(services => Task.FromResult(services.GetRequiredService<RaCallerSettings>()));

        settings.SharedKeyAccepted.ShouldBeTrue();
        settings.Audience.ShouldBe(RaCallToken.DefaultAudience);
        // The same CA with the shared key taken away, or set to signed calls only, refuses it; the check each
        // call goes through is this one.
        (settings with { SharedKeyAccepted = false }).Admit(null, app.RaApiKey, app.RaApiKey).Admitted.ShouldBeFalse();
        settings.Admit(null, app.RaApiKey, app.RaApiKey).By.ShouldBe(RaCallToken.BySharedKey);
        RaCallerSettings.TakesSharedKey(useMtls: false, signedCallsOnly: true, app.RaApiKey).ShouldBeFalse();
        RaCallerSettings.TakesSharedKey(useMtls: false, signedCallsOnly: false, null).ShouldBeFalse();
    }
}
