#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Sigyll.Contracts;
using Sigyll.Portal.Components.Pages.Ra;
using Sigyll.Portal.Integration.Tests.ApiAccess;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.CaCall;

namespace Sigyll.Portal.Integration.Tests.CaConnection;

/// <summary>
/// The portal's key for its calls to the CA, from making one to replacing it, over PostgreSQL with the Flyway
/// schema. A stand-in holds the CA's side: it takes only a call signed with a key someone pasted into it, read
/// and checked with the code the CA runs (<see cref="RaCallKey.Parse"/>, <see cref="RaCallToken.Verify"/>).
/// </summary>
[Collection(PortalAppCollection.Name)]
public sealed class CaCallKeyTests : IAsyncLifetime
{
    /// <summary>The CA's RA API, as far as getting in goes.</summary>
    private sealed class CaTakingSignedCalls : HttpMessageHandler
    {
        private readonly ConcurrentDictionary<string, RaCallKey> _registered = new();
        private readonly ConcurrentDictionary<string, bool> _seen = new();

        /// <summary>The key id of each call, in order; null for a call that carried no token.</summary>
        public List<string?> Calls { get; } = [];

        /// <summary>The token of each call, in order; null for a call that carried none.</summary>
        public List<string?> Tokens { get; } = [];

        /// <summary>What an admin does on the CA's Portal keys page: pastes the public half.</summary>
        public RaCallKey Register(string pasted)
        {
            var key = RaCallKey.Parse(pasted);
            _registered[key.KeyId] = key;
            return key;
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(ct);
            var token = request.Headers.TryGetValues(RaCallToken.Header, out var t) ? t.Single() : null;
            var keyId = token is null ? null : RaCallToken.KeyIdOf(token);
            Calls.Add(keyId);
            Tokens.Add(token);
            request.Headers.Contains("X-RA-ApiKey").ShouldBeFalse("this portal holds no shared key");

            if (keyId is null || !_registered.TryGetValue(keyId, out var registered))
                return new HttpResponseMessage(HttpStatusCode.Unauthorized);
            using var key = registered.Open();
            var check = RaCallToken.Verify(token!, key, RaCallToken.DefaultAudience, request.Method.Method,
                request.RequestUri!.PathAndQuery, RaCallToken.HashBody(body), DateTimeOffset.UtcNow);
            if (!check.Ok || !_seen.TryAdd(check.TokenId!, true))
                return new HttpResponseMessage(HttpStatusCode.Unauthorized);

            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new CatalogResponse()) };
            response.Headers.Add(RaCallToken.AcceptedByHeader, RaCallToken.BySignedCall);
            return response;
        }
    }

    private static readonly ClaimsPrincipal Admin = ApiIssuanceHost.Principal("admin-id", "admin@example.test", "PortalAdmin");

    private readonly PortalApp _app;
    private readonly CaTakingSignedCalls _ca = new();
    private readonly WebApplicationFactory<Program> _portal;

    public CaCallKeyTests(PortalApp app)
    {
        _app = app;
        _portal = app.Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddHttpClient<CaApiClient>().ConfigurePrimaryHttpMessageHandler(() => _ca)));
        _ = _portal.Server;
    }

    public Task InitializeAsync() => ClearAsync();

    public async Task DisposeAsync()
    {
        await ClearAsync();
        await _portal.DisposeAsync();
    }

    private Task ClearAsync() => _app.ExecuteSqlAsync("""DELETE FROM portal."CaCallKeys" """);

    private async Task<T> WithAsync<TService, T>(Func<TService, Task<T>> work) where TService : notnull
    {
        using var scope = _portal.Services.CreateScope();
        return await work(scope.ServiceProvider.GetRequiredService<TService>());
    }

    private Task<T> Keys<T>(Func<CaCallKeyService, Task<T>> work) => WithAsync(work);

    private Task Keys(Func<CaCallKeyService, Task> work) => WithAsync<CaCallKeyService, bool>(async s => { await work(s); return true; });

    /// <summary>One of the portal's ordinary calls to the CA; the key id it was signed with, null when unsigned.</summary>
    private async Task<(bool Ok, string? KeyId)> CallCaAsync()
    {
        var ok = await WithAsync<CaApiClient, bool>(async ca =>
        {
            try { return await ca.GetCatalogAsync() is not null; }
            catch (HttpRequestException) { return false; }
        });
        return (ok, _ca.Calls[^1]);
    }

    [Fact]
    public async Task AKey_IsMade_Registered_Verified_PutInUse_AndThenReplaced()
    {
        (await Keys(s => s.GetAsync(Admin))).Keys.ShouldBeEmpty();
        (await CallCaAsync()).ShouldBe((false, null));   // nothing to sign with yet, and this CA takes nothing else

        // 1. Make a key. Both public forms name the same key and say when it expires: within the year the CA allows.
        var made = await Keys(s => s.MakeKeyAsync(Admin));
        made.InUse.ShouldBeFalse();
        made.CreatedBy.ShouldBe("admin@example.test");
        made.PublicPem.ShouldStartWith("-----BEGIN CERTIFICATE-----");
        var fromPem = RaCallKey.Parse(made.PublicPem);
        var fromJwk = RaCallKey.Parse(made.PublicJwk);
        fromPem.KeyId.ShouldBe(made.KeyId);
        fromJwk.KeyId.ShouldBe(made.KeyId);
        fromPem.ExpiresAt.ShouldNotBeNull();
        (fromPem.ExpiresAt.Value - DateTime.UtcNow).ShouldBeInRange(TimeSpan.FromDays(364), TimeSpan.FromDays(365.1));
        (fromJwk.ExpiresAt!.Value - fromPem.ExpiresAt.Value).Duration().ShouldBeLessThan(TimeSpan.FromSeconds(2));
        made.PublicJwk.ShouldNotContain("\"d\"");

        // 2. Before the CA has it, Verify says the CA refused; the portal's ordinary calls stay unsigned.
        var before = await Keys(s => s.VerifyAsync(Admin, made.Id));
        before.Ok.ShouldBeFalse();
        before.Text.ShouldContain("not registered there yet");
        (await CallCaAsync()).KeyId.ShouldBeNull();

        // 3. Paste it at the CA, then Verify: a call signed with the waiting key, and nothing else.
        _ca.Register(made.PublicPem);
        var after = await Keys(s => s.VerifyAsync(Admin, made.Id));
        after.ShouldBe(new CaCallCheck(true, "The CA took a call signed with this key."));

        // 4. Put it in use: every call is signed from here on.
        await Keys(s => s.UseKeyAsync(Admin, made.Id));
        (await CallCaAsync()).ShouldBe((true, made.KeyId));
        (await CallCaAsync()).ShouldBe((true, made.KeyId));
        var view = await Keys(s => s.GetAsync(Admin));
        view.Keys.Single().InUse.ShouldBeTrue();
        view.SetByDeployment.ShouldBeFalse();
        view.SharedKeySent.ShouldBeFalse();

        // 5. The key in use is never deleted, only replaced.
        await Should.ThrowAsync<CaCallKeyException>(() => Keys(s => s.RemoveKeyAsync(Admin, made.Id)));

        // 6. Roll: a new key waits beside the one in use, which keeps signing until the switch.
        var next = await Keys(s => s.MakeKeyAsync(Admin));
        next.KeyId.ShouldNotBe(made.KeyId);
        (await Keys(s => s.GetAsync(Admin))).Keys.Select(k => (k.KeyId, k.InUse)).ShouldBe([(made.KeyId, true), (next.KeyId, false)]);
        (await CallCaAsync()).ShouldBe((true, made.KeyId));
        (await Keys(s => s.VerifyAsync(Admin, next.Id))).Ok.ShouldBeFalse();

        _ca.Register(next.PublicJwk);   // the other form this time
        (await Keys(s => s.VerifyAsync(Admin, next.Id))).Ok.ShouldBeTrue();
        await Keys(s => s.UseKeyAsync(Admin, next.Id));

        (await CallCaAsync()).ShouldBe((true, next.KeyId));
        (await Keys(s => s.GetAsync(Admin))).Keys.Select(k => (k.KeyId, k.InUse)).ShouldBe([(next.KeyId, true)]);

        (await _app.AuditEventsAsync("admin@example.test")).Select(e => e.Action).Where(a => a.StartsWith("ca-call-key."))
            .TakeLast(4).ShouldBe([PortalAuditActions.CaCallKeyMade, PortalAuditActions.CaCallKeyInUse,
                PortalAuditActions.CaCallKeyMade, PortalAuditActions.CaCallKeyInUse]);
    }

    [Fact]
    public async Task AWaitingKey_CanBeDeleted_AndMakingAnotherReplacesIt()
    {
        var first = await Keys(s => s.MakeKeyAsync(Admin));
        var second = await Keys(s => s.MakeKeyAsync(Admin));

        (await Keys(s => s.GetAsync(Admin))).Keys.Select(k => k.KeyId).ShouldBe([second.KeyId]);
        await Should.ThrowAsync<CaCallKeyException>(() => Keys(s => s.VerifyAsync(Admin, first.Id)));

        await Keys(s => s.RemoveKeyAsync(Admin, second.Id));

        (await Keys(s => s.GetAsync(Admin))).Keys.ShouldBeEmpty();
        (await CallCaAsync()).KeyId.ShouldBeNull();
    }

    [Fact]
    public async Task AnMlDsaKey_IsMade_Registered_Verified_AndSignsEveryCall()
    {
        var view = await Keys(s => s.GetAsync(Admin));
        view.Algorithms.Select(a => a.Algorithm).ShouldBe([RaCallAlgorithms.Es256, RaCallAlgorithms.MlDsa65]);
        (await Keys(s => s.MakeKeyAsync(Admin))).Algorithm.ShouldBe(RaCallAlgorithms.Es256);   // unless said

        if (!System.Security.Cryptography.MLDsa.IsSupported)
        {
            // Said plainly, and no other kind of key made in its place.
            view.Algorithms.Single(a => a.Algorithm == RaCallAlgorithms.MlDsa65).Unavailable.ShouldNotBeNull();
            await ClearAsync();
            (await Should.ThrowAsync<CaCallKeyException>(() => Keys(s => s.MakeKeyAsync(Admin, RaCallAlgorithms.MlDsa65))))
                .Message.ShouldContain("No key was made");
            (await Keys(s => s.GetAsync(Admin))).Keys.ShouldBeEmpty();
            return;
        }

        var made = await Keys(s => s.MakeKeyAsync(Admin, RaCallAlgorithms.MlDsa65));
        made.Algorithm.ShouldBe(RaCallAlgorithms.MlDsa65);
        made.PublicPem.ShouldStartWith("-----BEGIN CERTIFICATE-----");
        made.PublicJwk.ShouldContain("\"kty\":\"AKP\"");
        made.PublicJwk.ShouldNotContain("priv");
        foreach (var form in new[] { made.PublicPem, made.PublicJwk })
        {
            var read = RaCallKey.Parse(form);
            read.KeyId.ShouldBe(made.KeyId);
            read.Algorithm.ShouldBe(RaCallAlgorithms.MlDsa65);
            (read.ExpiresAt!.Value - DateTime.UtcNow).ShouldBeInRange(TimeSpan.FromDays(364), TimeSpan.FromDays(365.1));
        }

        // Only the seed is kept, encrypted: neither a key nor a PEM as stored.
        var stored = await WithAsync<Data.PortalDbContext, Data.Entities.CaCallKey>(db => Task.FromResult(db.CaCallKeys.Single(k => k.Id == made.Id)));
        stored.Algorithm.ShouldBe(RaCallAlgorithms.MlDsa65);
        stored.ProtectedPrivateKey.ShouldNotContain("PRIVATE KEY");
        Should.Throw<FormatException>(() => RaCallKey.Parse(stored.ProtectedPrivateKey));

        (await Keys(s => s.VerifyAsync(Admin, made.Id))).Ok.ShouldBeFalse();
        _ca.Register(made.PublicJwk).Algorithm.ShouldBe(RaCallAlgorithms.MlDsa65);
        (await Keys(s => s.VerifyAsync(Admin, made.Id))).ShouldBe(new CaCallCheck(true, "The CA took a call signed with this key."));

        await Keys(s => s.UseKeyAsync(Admin, made.Id));
        (await CallCaAsync()).ShouldBe((true, made.KeyId));
        (await CallCaAsync()).ShouldBe((true, made.KeyId));
        RaCallToken.HeaderOf(_ca.Tokens[^1]!)!.Value.Algorithm.ShouldBe(RaCallAlgorithms.MlDsa65);
    }

    [Fact]
    public async Task AKeyIsMadeOnlyAsAnAlgorithmOnOffer()
    {
        await Should.ThrowAsync<CaCallKeyException>(() => Keys(s => s.MakeKeyAsync(Admin, "RS256")));
        await Should.ThrowAsync<CaCallKeyException>(() => Keys(s => s.MakeKeyAsync(Admin, RaCallAlgorithms.MlDsa44)));
        (await Keys(s => s.GetAsync(Admin))).Keys.ShouldBeEmpty();
    }

    [Fact]
    public async Task ThePrivateHalf_IsStoredProtected_NotAsAKey()
    {
        var made = await Keys(s => s.MakeKeyAsync(Admin));

        var stored = await WithAsync<Data.PortalDbContext, string>(db =>
            Task.FromResult(db.CaCallKeys.Single(k => k.Id == made.Id).ProtectedPrivateKey));

        stored.ShouldNotBeNullOrWhiteSpace();
        stored.ShouldNotContain("PRIVATE KEY");
        Should.Throw<FormatException>(() => RaCallKey.Parse(stored));
    }

    [Fact]
    public async Task OnlyAPortalAdmin_SetsUpTheConnection()
    {
        var staff = ApiIssuanceHost.Staff;
        var nobody = new ClaimsPrincipal(new ClaimsIdentity());

        await Should.ThrowAsync<UnauthorizedAccessException>(() => Keys(s => s.GetAsync(staff)));
        await Should.ThrowAsync<UnauthorizedAccessException>(() => Keys(s => s.MakeKeyAsync(staff)));
        await Should.ThrowAsync<UnauthorizedAccessException>(() => Keys(s => s.MakeKeyAsync(nobody)));
        await Should.ThrowAsync<UnauthorizedAccessException>(() => Keys(s => s.UseKeyAsync(staff, 1)));
        await Should.ThrowAsync<UnauthorizedAccessException>(() => Keys(s => s.RemoveKeyAsync(staff, 1)));
        await Should.ThrowAsync<UnauthorizedAccessException>(() => Keys(s => s.VerifyAsync(staff, 1)));
        (await Keys(s => s.GetAsync(Admin))).Keys.ShouldBeEmpty();

        typeof(Components.Pages.Ra.CaConnection).GetCustomAttributes(typeof(AuthorizeAttribute), true)
            .Cast<AuthorizeAttribute>().Single().Roles.ShouldBe("PortalAdmin");
    }

    [Fact]
    public async Task ThePage_SendsSomeoneNotSignedIn_ToSignIn()
    {
        using var browser = _portal.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false,
        });

        using var response = await browser.GetAsync("/ra/ca-connection");

        response.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        response.Headers.Location!.ToString().ShouldContain("/Account/Login");
    }
}
