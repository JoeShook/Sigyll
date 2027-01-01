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
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Integration.Tests.Acme;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.ApiAccess;
using CertificateRequest = System.Security.Cryptography.X509Certificates.CertificateRequest;

namespace Sigyll.Portal.Integration.Tests.ApiAccess;

/// <summary>
/// The portal over the shared test database with a stand-in for the CA's RA API, so a test can see what the portal
/// asked of the CA and decide what the CA answers.
/// </summary>
public sealed class ApiIssuanceHost : IAsyncDisposable
{
    private readonly PortalApp _app;
    private readonly WebApplicationFactory<Program> _factory;
    private readonly List<int> _organizations = [];

    public ApiIssuanceHost(PortalApp app, Action<ApiIssuanceLimits>? limits = null)
    {
        _app = app;
        _factory = app.Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.AddHttpClient<CaApiClient>().ConfigurePrimaryHttpMessageHandler(() => Ca);
            if (limits is not null)
                services.Configure(limits);
        }));
        _ = _factory.Server;
    }

    public FakeIssuingCa Ca { get; } = new();

    /// <summary>A browser on this portal: keeps cookies, follows redirects.</summary>
    public HttpClient Browser() => _factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = true,
        HandleCookies = true,
    });

    /// <summary>The portal reads the catalog again now, not when its copy runs out.</summary>
    public Task CatalogChangedAsync() =>
        WithAsync<CatalogService>(catalog => { catalog.Invalidate(); return Task.CompletedTask; });

    /// <summary>The CA changes what the trust domain offers to these profiles, all by id, and the portal reads the catalog again now.</summary>
    public Task CaOffersAsync(string trustDomainId, params string[] profileIds)
    {
        Ca.OfferedProfiles[trustDomainId] = [.. profileIds];
        return CatalogChangedAsync();
    }

    /// <summary>
    /// The CA's client profile allows <paramref name="keys"/>, the first its default, and the portal reads the
    /// catalog again now. With none, the CA says nothing about keys, as one from before profiles listed them.
    /// </summary>
    public Task CaAllowsKeysAsync(params string[] keys)
    {
        var profile = Ca.Profiles.Single(p => p.Id == FakeIssuingCa.ClientProfileId);
        profile.AllowedKeys = keys.Length == 0 ? null : [.. keys];
        profile.DefaultKey = profile.AllowedKeys?[0];
        return CatalogChangedAsync();
    }

    /// <summary>
    /// The CA merges one profile into another, both by id: the first is gone, and the other answers to its id and is
    /// offered where it was. The portal reads the catalog again now.
    /// </summary>
    public Task CaMergesProfileAsync(string fromId, string intoId)
    {
        var from = Ca.Profiles.Single(p => p.Id == fromId);
        var into = Ca.Profiles.Single(p => p.Id == intoId);
        Ca.Profiles.Remove(from);
        into.FormerIds.AddRange([from.Id!, .. from.FormerIds]);
        foreach (var offered in Ca.OfferedProfiles.Values)
        {
            if (offered.Remove(fromId) && !offered.Contains(intoId))
                offered.Add(intoId);
        }
        return CatalogChangedAsync();
    }

    /// <summary>The CA renames a profile, whose id stays, and the portal reads the catalog again now.</summary>
    public Task CaRenamesProfileAsync(string id, string to)
    {
        Ca.Profiles.Single(p => p.Id == id).Name = to;
        return CatalogChangedAsync();
    }

    /// <summary>The CA renames a trust domain, whose id stays, and the portal reads the catalog again now.</summary>
    public Task CaRenamesTrustDomainAsync(string id, string to)
    {
        Ca.TrustDomains.Single(t => t.Id == id).Name = to;
        return CatalogChangedAsync();
    }

    /// <summary>The CA changes a recipe, which makes it the next version, and the portal reads the catalog again now.</summary>
    public Task CaChangesRecipeAsync(string id, Action<CatalogRecipe> change)
    {
        var recipe = Ca.Recipes.Single(r => r.Id == id);
        FakeIssuingCa.Stamp(recipe);
        change(recipe);
        recipe.Version++;
        recipe.ChangedAt = DateTime.UtcNow;
        return CatalogChangedAsync();
    }

    /// <summary>The CA renames a recipe, whose id stays, and the portal reads the catalog again now.</summary>
    public Task CaRenamesRecipeAsync(string id, string to)
    {
        Ca.Recipes.Single(r => r.Id == id).Name = to;
        return CatalogChangedAsync();
    }

    /// <summary>The CA changes which recipes the trust domain offers, all by id, and the portal reads the catalog again now.</summary>
    public Task CaOffersRecipesAsync(string trustDomainId, params string[] recipeIds)
    {
        Ca.OfferedRecipes[trustDomainId] = [.. recipeIds];
        return CatalogChangedAsync();
    }

    /// <summary>
    /// Waits until this portal has given older rows their ids, which it does once when it starts. A test that makes
    /// such rows waits first, so that what fills them is what the test calls.
    /// </summary>
    public Task ReferenceIdsFilledAsync() =>
        _factory.Services.GetServices<IHostedService>().OfType<ReferenceIds>().Single().ExecuteTask!.WaitAsync(TimeSpan.FromSeconds(20));

    public static ClaimsPrincipal Staff { get; } = Principal("staff-id", "ra@example.test", "RA");
    public static ClaimsPrincipal Admin { get; } = Principal("admin-id", "admin@example.test", "PortalAdmin");

    public static ClaimsPrincipal Principal(string id, string name, params string[] roles) => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.NameIdentifier, id), new Claim(ClaimTypes.Name, name), .. roles.Select(r => new Claim(ClaimTypes.Role, r))],
        "test", ClaimTypes.Name, ClaimTypes.Role));

    public async Task<T> WithAsync<TService, T>(Func<TService, Task<T>> work) where TService : notnull
    {
        using var scope = _factory.Services.CreateScope();
        return await work(scope.ServiceProvider.GetRequiredService<TService>());
    }

    public Task WithAsync<TService>(Func<TService, Task> work) where TService : notnull =>
        WithAsync<TService, bool>(async s => { await work(s); return true; });

    /// <summary>
    /// A registered, approved app holding a token, granted each of <paramref name="grants"/>
    /// (trust domain, profile), both by id.
    /// </summary>
    public Task<TestApiClient> ClientAsync(params (string TrustDomainId, string ProfileId)[] grants) => ClientAsync(null, grants);

    /// <summary>
    /// The same, registered for <paramref name="organization"/>, whose staff-added member its owner is; with null,
    /// for no organization.
    /// </summary>
    public async Task<TestApiClient> ClientAsync(Organization? organization, params (string TrustDomainId, string ProfileId)[] grants)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (client, email) = await RegisterAsync(key, organization, grants);
        return await TokenAsync(client, email, key);
    }

    /// <summary>An approved app gets a token with its <paramref name="key"/>, and holds it from then on.</summary>
    public async Task<TestApiClient> TokenAsync(ApiClient client, string email, ECDsa key)
    {
        // No cookies, no redirects; every request carries a DPoP proof, as the API asks.
        var dpop = new TestDpop.Handler(TestDpop.Key);
        var http = _factory.CreateDefaultClient(new Uri("https://localhost"), dpop);
        using var reply = await http.PostAsync(Services.ApiAccess.ApiAccess.TokenPath, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["scope"] = Services.ApiAccess.ApiAccess.IssueScope,
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = Assertion(client, key),
        }));
        var body = await reply.Content.ReadAsStringAsync();
        reply.StatusCode.ShouldBe(HttpStatusCode.OK, body);
        dpop.AccessToken = JsonDocument.Parse(body).RootElement.GetProperty("access_token").GetString();
        return new TestApiClient(client, email, http);
    }

    /// <summary>
    /// An app registered with <paramref name="key"/> as a self-signed certificate, approved, and granted each of
    /// <paramref name="grants"/>. It holds no token: that is for whoever has the key to get.
    /// </summary>
    public Task<(ApiClient Client, string OwnerEmail)> RegisterAsync(ECDsa key, params (string TrustDomainId, string ProfileId)[] grants) =>
        RegisterAsync(key, null, grants);

    /// <summary>
    /// The same, registered for <paramref name="organization"/> in the order people do it: staff add the owner to the
    /// organization, and the owner then registers the app for it. With null, for no organization.
    /// </summary>
    public async Task<(ApiClient Client, string OwnerEmail)> RegisterAsync(
        ECDsa key, Organization? organization, params (string TrustDomainId, string ProfileId)[] grants)
    {
        var (owner, email) = await PersonAsync();
        if (organization is not null)
            await AddMemberAsync(organization, email);
        var client = await WithAsync<ApiClientService, ApiClient>(s => s.RegisterAsync(owner, "Test app", TestKeys.Certificate(key), organization?.Id));
        await WithAsync<ApiClientService>(s => s.ApproveAsync(Staff, client.Id));
        foreach (var (trustDomainId, profileId) in grants)
            await WithAsync<ApiClientService>(s => s.GrantAsync(Staff, client.Id, trustDomainId, profileId));
        return (client, email);
    }

    /// <summary>Someone with an account and no role, as they are when signed in.</summary>
    public async Task<(ClaimsPrincipal Person, string Email)> PersonAsync()
    {
        var email = $"owner-{Guid.NewGuid():N}@example.test";
        await _app.CreateUserAsync(email);
        return (Principal((await _app.FindUserAsync(email))!.Id, email), email);
    }

    /// <summary>
    /// A new organization as staff set one up, with nobody in it yet: authorized for the trust domain with this id,
    /// or for none with null, and for each exchange purpose. It is deleted with this portal.
    /// </summary>
    public async Task<Organization> OrganizationAsync(string? trustDomainId, params string[] exchangePurposes)
    {
        var organization = await WithAsync<OrganizationService, Organization>(s => s.CreateAsync(Staff, $"Clinic {Guid.NewGuid():N}"));
        _organizations.Add(organization.Id);
        if (trustDomainId is not null)
            await AuthorizeAsync(organization, trustDomainId);
        foreach (var code in exchangePurposes)
            await WithAsync<ExchangePurposeService>(s => s.AuthorizeAsync(Staff, organization.Id, code));
        return organization;
    }

    /// <summary>Staff let the organization request from the trust domain with this id.</summary>
    public Task AuthorizeAsync(Organization organization, string trustDomainId) =>
        WithAsync<OrganizationService>(s => s.AuthorizeTrustDomainAsync(Staff, organization.Id, trustDomainId));

    /// <summary>Staff take the trust domain with this id from the organization.</summary>
    public async Task WithdrawAsync(Organization organization, string trustDomainId)
    {
        var held = (await ListedAsync(organization)).Organization.TrustDomains.Single(t => t.TrustDomainId == trustDomainId);
        await WithAsync<OrganizationService>(s => s.WithdrawTrustDomainAsync(Staff, organization.Id, held.Id));
    }

    /// <summary>Staff enable or disable the organization.</summary>
    public Task EnableAsync(Organization organization, bool enabled) =>
        WithAsync<OrganizationService>(s => s.SetEnabledAsync(Staff, organization.Id, enabled));

    /// <summary>Staff put the account in the organization.</summary>
    public Task AddMemberAsync(Organization organization, string email) =>
        WithAsync<OrganizationService>(s => s.AddMemberAsync(Staff, organization.Id, email));

    /// <summary>Staff take the account out of the organization.</summary>
    public async Task RemoveMemberAsync(Organization organization, string email)
    {
        var member = (await ListedAsync(organization)).Members.Single(m => m.Account == email);
        await WithAsync<OrganizationService>(s => s.RemoveMemberAsync(Staff, organization.Id, member.MembershipId));
    }

    /// <summary>The organization as the staff page lists it.</summary>
    public async Task<OrganizationListing> ListedAsync(Organization organization) =>
        (await WithAsync<OrganizationService, List<OrganizationListing>>(s => s.ListAsync(Staff))).Single(l => l.Organization.Id == organization.Id);

    /// <summary>An HTTP client on this portal that adds nothing of its own: no cookies, no redirects, no proofs.</summary>
    public HttpClient Plain() => _factory.CreateDefaultClient(new Uri("https://localhost"));

    private static string Assertion(ApiClient client, ECDsa key)
    {
        var end = DateTime.UtcNow.AddMinutes(2);
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = client.ClientId,
            Audience = "https://localhost/",
            Claims = new Dictionary<string, object> { ["sub"] = client.ClientId, ["jti"] = Guid.NewGuid().ToString("N") },
            IssuedAt = end.AddMinutes(-3),
            Expires = end,
            TokenType = "client-authentication+jwt",
            SigningCredentials = new SigningCredentials(new ECDsaSecurityKey(key) { KeyId = client.Keys[0].KeyId }, SecurityAlgorithms.EcdsaSha256)
            {
                CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false },
            },
        });
    }

    public async ValueTask DisposeAsync()
    {
        if (_organizations.Count > 0)
            await WithAsync<PortalDbContext>(db => db.Organizations.Where(o => _organizations.Contains(o.Id)).ExecuteDeleteAsync());
        await _factory.DisposeAsync();
    }
}

/// <summary>An approved app with its token on <see cref="Http"/>.</summary>
public sealed record TestApiClient(ApiClient Client, string OwnerEmail, HttpClient Http)
{
    public const string Certificates = "/api/v1/certificates";

    public async Task<ApiReply> GetAsync(string path) => await ApiReply.ReadAsync(await Http.GetAsync(path));

    public async Task<ApiReply> PostAsync(string path, object? body, string? idempotencyKey = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path);
        if (body is not null)
            request.Content = JsonContent.Create(body);
        if (idempotencyKey is not null)
            request.Headers.TryAddWithoutValidation("Idempotency-Key", idempotencyKey);
        return await ApiReply.ReadAsync(await Http.SendAsync(request));
    }

    public Task<ApiReply> OrderAsync(object body, string? idempotencyKey = null) => PostAsync(Certificates, body, idempotencyKey);
}

/// <summary>What the API answered.</summary>
public sealed record ApiReply(HttpStatusCode Status, string Body, HttpResponseHeaders Headers, string? ContentType)
{
    public JsonElement Json => JsonDocument.Parse(Body).RootElement;

    public string? Text(string property) =>
        Json.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    public static async Task<ApiReply> ReadAsync(HttpResponseMessage response)
    {
        using (response)
            return new ApiReply(response.StatusCode, await response.Content.ReadAsStringAsync(), response.Headers,
                response.Content.Headers.ContentType?.MediaType);
    }

    /// <summary>An RFC 9457 problem with this status and code.</summary>
    public ApiReply ShouldBeProblem(HttpStatusCode status, string code)
    {
        Status.ShouldBe(status, Body);
        ContentType.ShouldBe("application/problem+json", Body);
        Text("code").ShouldBe(code, Body);
        Text("type").ShouldBe("urn:sigyll:problem:" + code);
        Json.GetProperty("status").GetInt32().ShouldBe((int)status);
        Text("title").ShouldNotBeNullOrEmpty();
        return this;
    }
}

/// <summary>
/// Stands in for the CA's RA API for API clients: a catalog of three trust domains (one makes keys, one makes keys
/// and puts the root in the P12, one takes CSRs only) and two profiles, issuance under a root and an intermediate
/// made for the test run, and revocation by serial number. Like the real one it goes by the ids it is sent; a
/// request without them is refused, whatever names it carries. An order that does not say which client it is for and
/// which exchange purposes the client is authorized for is refused too, and so is a name with any other purpose. A
/// recipe run is held to the same, before any of its certificates is made.
/// </summary>
public sealed class FakeIssuingCa : HttpMessageHandler
{
    public const string SoftwareTrust = "Software Trust";
    public const string RootTrust = "Root Trust";
    public const string CsrTrust = "Csr Trust";
    public const string ClientProfile = "Client";
    public const string ServerProfile = "TLS Server";

    public const string SoftwareTrustId = "td_software-trust";
    public const string RootTrustId = "td_root-trust";
    public const string CsrTrustId = "td_csr-trust";
    public const string ClientProfileId = "prof_client";
    public const string ServerProfileId = "prof_tls-server";
    public const string TestSetId = "rcp_client-test-set";
    public const string UntrustedSetId = "rcp_untrusted-issuer-set";

    public const int MaxValidityDays = 365;

    private readonly ECDsa _intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ConcurrentDictionary<string, DateTime> _revoked = new();
    private readonly ConcurrentDictionary<string, string> _issuedTo = new();
    private readonly ConcurrentDictionary<string, string?> _issuedFor = new();

    public FakeIssuingCa()
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=Test Root", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        Root = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));

        var intermediateRequest = new CertificateRequest("CN=Test Issuing CA", _intermediateKey, HashAlgorithmName.SHA256);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        using var publicOnly = intermediateRequest.Create(Root, DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(2), RandomNumberGenerator.GetBytes(12));
        Intermediate = publicOnly.CopyWithPrivateKey(_intermediateKey);
    }

    public X509Certificate2 Root { get; }
    public X509Certificate2 Intermediate { get; }

    /// <summary>Every issuance request received, oldest first.</summary>
    public ConcurrentQueue<ClientIssuanceApiRequest> Requests { get; } = new();

    /// <summary>Every revocation request received, oldest first.</summary>
    public ConcurrentQueue<ClientRevocationApiRequest> Revocations { get; } = new();

    /// <summary>The trust domains the CA has. What each offers is in <see cref="OfferedProfiles"/> and <see cref="OfferedRecipes"/>.</summary>
    public List<CatalogTrustDomain> TrustDomains { get; } =
    [
        new CatalogTrustDomain { Id = SoftwareTrustId, Name = SoftwareTrust, Enabled = true, ApiSoftwareP12 = true },
        new CatalogTrustDomain { Id = RootTrustId, Name = RootTrust, Enabled = true, ApiSoftwareP12 = true, ApiP12IncludesRoot = true },
        new CatalogTrustDomain { Id = CsrTrustId, Name = CsrTrust, Enabled = true },
    ];

    /// <summary>The profiles the CA has. The client one says nothing about keys, as an older CA's does not, until a test says otherwise.</summary>
    public List<CatalogProfile> Profiles { get; } =
    [
        new CatalogProfile
        {
            Id = ClientProfileId, Name = ClientProfile, Description = "Client certificates", CertificateType = "EndEntityClient",
            AllowedSanTypes = "URI;DNS", ValidityDays = MaxValidityDays,
        },
        new CatalogProfile { Id = ServerProfileId, Name = ServerProfile, CertificateType = "EndEntityServer", AllowedSanTypes = "DNS", ValidityDays = 90 },
    ];

    /// <summary>The profiles each trust domain offers, all by id. A trust domain that is not here offers none.</summary>
    public ConcurrentDictionary<string, List<string>> OfferedProfiles { get; } = new(
        new[] { SoftwareTrustId, RootTrustId, CsrTrustId }.Select(id => KeyValuePair.Create(id, new List<string> { ClientProfileId, ServerProfileId })));

    /// <summary>The trust domain a request means: the one with the id it carries.</summary>
    private CatalogTrustDomain? TrustDomainOf(string? id) => TrustDomains.FirstOrDefault(t => t.Id == id);

    /// <summary>The profile a request means: the one with the id it carries, or the one that was merged into.</summary>
    private CatalogProfile? ProfileOf(string? id) =>
        id is null ? null : Profiles.FirstOrDefault(p => p.Id == id) ?? Profiles.FirstOrDefault(p => p.FormerIds.Contains(id));

    /// <summary>The catalog as it is now: what is offered where, by id.</summary>
    private CatalogResponse Catalog()
    {
        foreach (var trustDomain in TrustDomains)
        {
            trustDomain.ProfileIds = OfferedProfiles.GetValueOrDefault(trustDomain.Id!) ?? [];
            trustDomain.RecipeIds = OfferedRecipes.GetValueOrDefault(trustDomain.Id!) ?? [];
        }
        foreach (var entry in Recipes.SelectMany(r => r.Entries))
            entry.ProfileName = ProfileOf(entry.ProfileId)!.Name;
        return new CatalogResponse
        {
            TrustDomains = TrustDomains,
            Recipes = [.. Recipes.Where(r => OfferedRecipes.Values.Any(ids => ids.Contains(r.Id!))).Select(Stamp)],
            Profiles = Profiles,
        };
    }

    /// <summary>As the CA says it of a name whose type the profile does not list.</summary>
    private static string? UnlistedName(CatalogProfile profile, IEnumerable<ApiSanEntry> names)
    {
        var listed = (profile.AllowedSanTypes ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries);
        var unlisted = names.Where(n => listed.Length > 0 && !listed.Contains(n.Type, StringComparer.OrdinalIgnoreCase)).ToList();
        return unlisted.Count == 0 ? null
            : $"Certificate Profile '{profile.Name}' takes only names of type {string.Join(", ", listed)}. Not allowed: {string.Join(", ", unlisted.Select(n => $"{n.Type}:{n.Value}"))}.";
    }

    public static string NotOffered(string profile, string trustDomain) =>
        $"Certificate Profile '{profile}' is not offered in Trust Domain '{trustDomain}'. Add it in the trust domain's settings.";

    public const string TestSet = "Client test set";
    public const string UntrustedSet = "Untrusted issuer set";
    public const string UntrustedDescription = "The certificate is signed by a CA made for it and thrown away.";

    /// <summary>The id of the entry that was first labelled <paramref name="label"/>. Relabelling an entry leaves its id as it is.</summary>
    public static string EntryId(string label) => "rce_" + label;

    /// <summary>The recipes the CA has. None is offered anywhere until a test puts it in <see cref="OfferedRecipes"/>.</summary>
    public List<CatalogRecipe> Recipes { get; } =
    [
        new CatalogRecipe
        {
            Id = TestSetId, Name = TestSet, Description = "Client certificates that work and some that should be refused.",
            Entries =
            [
                new CatalogRecipeEntry { Id = EntryId("good-ec"), Label = "good-ec", Description = "A good one.", ProfileId = ClientProfileId, ProfileName = ClientProfile, KeyAlgorithm = "ECDSA-P256", ValidityDays = 30 },
                new CatalogRecipeEntry { Id = EntryId("good-rsa"), Label = "good-rsa", ProfileId = ClientProfileId, ProfileName = ClientProfile, KeyAlgorithm = "RSA-2048", ValidityDays = MaxValidityDays },
                new CatalogRecipeEntry
                {
                    Id = EntryId("revoked"), Label = "revoked", Description = "Revoked as soon as it is made.", ProfileId = ClientProfileId, ProfileName = ClientProfile, KeyAlgorithm = "ECDSA-P256",
                    ValidityDays = 30, Fault = "revoked", FaultDescription = "The certificate is revoked straight after it is issued.",
                },
                new CatalogRecipeEntry
                {
                    Id = EntryId("expired"), Label = "expired", ProfileId = ClientProfileId, ProfileName = ClientProfile, KeyAlgorithm = "ECDSA-P384",
                    ValidityDays = 30, Fault = "expired", FaultDescription = "The certificate's validity ended a day ago.",
                },
            ],
        },
    ];

    /// <summary>Added to <see cref="Recipes"/> by a test that wants a certificate no CA can revoke.</summary>
    public static CatalogRecipe UntrustedRecipe() => new()
    {
        Id = UntrustedSetId, Name = UntrustedSet, Description = "One that works and one from a CA no one trusts.",
        Entries =
        [
            new CatalogRecipeEntry { Id = EntryId("good"), Label = "good", ProfileId = ClientProfileId, ProfileName = ClientProfile, KeyAlgorithm = "ECDSA-P256", ValidityDays = 30 },
            new CatalogRecipeEntry
            {
                Id = EntryId("untrusted"), Label = "untrusted", ProfileId = ClientProfileId, ProfileName = ClientProfile, KeyAlgorithm = "ECDSA-P256", ValidityDays = 30,
                Fault = RecipeFaultCodes.Untrusted, FaultDescription = UntrustedDescription,
            },
        ],
    };

    /// <summary>The recipes each trust domain offers, all by id.</summary>
    public ConcurrentDictionary<string, List<string>> OfferedRecipes { get; } = new();

    /// <summary>Every withdrawal of an exchange purpose received, oldest first.</summary>
    public ConcurrentQueue<RevocationApiRequest> Withdrawals { get; } = new();

    /// <summary>Every run of a recipe received, oldest first.</summary>
    public ConcurrentQueue<RecipeRunApiRequest> RecipeRuns { get; } = new();

    /// <summary>
    /// Every list of names of the portal's organizations, apps and people sent, oldest first, whatever became of it.
    /// </summary>
    public ConcurrentQueue<RaPartiesApiRequest> NameLists { get; } = new();

    /// <summary>When set, the CA takes lists of names. Otherwise it is as one from before there were any: not found.</summary>
    public bool TakesNames { get; set; }

    /// <summary>The labels whose certificate the CA fails to issue in a run.</summary>
    public HashSet<string> FailLabels { get; } = [];

    /// <summary>When set, a run is refused with this reason before anything is issued.</summary>
    public string? RefuseRecipeWith { get; set; }

    /// <summary>When set, issuance is refused with this reason.</summary>
    public string? RefuseWith { get; set; }

    /// <summary>When set, the CA cannot be reached, except for its catalog: the portal has that from before.</summary>
    public bool Down { get; set; }

    /// <summary>When set, the catalog cannot be read either.</summary>
    public bool CatalogDown { get; set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var path = request.RequestUri!.AbsolutePath;
        if (path == "/api/ra/parties")
            NameLists.Enqueue((await request.Content!.ReadFromJsonAsync<RaPartiesApiRequest>(ct))!);
        if (path == "/api/ra/catalog" ? CatalogDown : Down)
            throw new HttpRequestException("The CA is down.");

        switch (path)
        {
            case "/api/ra/catalog":
                return Json(HttpStatusCode.OK, Catalog());

            case "/api/ra/issue-for-client":
                var issue = (await request.Content!.ReadFromJsonAsync<ClientIssuanceApiRequest>(ct))!;
                Requests.Enqueue(issue);
                if (RefuseWith is not null)
                    return Json(HttpStatusCode.BadRequest, ClientIssuanceApiResult.Failure(RefuseWith));
                if (string.IsNullOrWhiteSpace(issue.ClientRef) || string.IsNullOrWhiteSpace(issue.ClientId))
                    return Json(HttpStatusCode.BadRequest, ClientIssuanceApiResult.Failure("The order does not say which API client it is for (clientRef)."));
                if (issue.AuthorizedExchangePurposes is null)
                    return Json(HttpStatusCode.BadRequest, ClientIssuanceApiResult.Failure("The order does not say which exchange purposes the client is authorized for."));
                if (TrustDomainOf(issue.TrustDomainId) is not { } trustDomain || ProfileOf(issue.ProfileId) is not { } profile)
                    return Json(HttpStatusCode.BadRequest, ClientIssuanceApiResult.Failure(
                        $"There is no trust domain '{issue.TrustDomainId}' or no certificate profile '{issue.ProfileId}'."));
                if (OfferedProfiles.GetValueOrDefault(trustDomain.Id!)?.Contains(profile.Id!) != true)
                    return Json(HttpStatusCode.BadRequest, ClientIssuanceApiResult.Failure(NotOffered(profile.Name, trustDomain.Name)));
                if (UnlistedName(profile, issue.RequestedSans) is { } unlisted)
                    return Json(HttpStatusCode.Forbidden, new ClientIssuanceApiResult { Error = unlisted, Refused = true, NameTypeNotListed = true });
                if (issue.CsrPem is null && !trustDomain.ApiSoftwareP12)
                    return Json(HttpStatusCode.Forbidden, new ClientIssuanceApiResult
                    {
                        Error = "This trust domain does not make keys for API clients. Send a CSR.", Refused = true, NoServerMadeKeys = true,
                    });
                if (FakePurposeRule.Refusal(trustDomain, issue.RequestedSans, issue.AuthorizedExchangePurposes) is { } purpose)
                    return Json(HttpStatusCode.Forbidden, ClientIssuanceApiResult.Failure(purpose, refused: true));
                return Json(HttpStatusCode.OK, Issue(issue));

            case "/api/ra/run-recipe-for-client":
                var run = (await request.Content!.ReadFromJsonAsync<RecipeRunApiRequest>(ct))!;
                RecipeRuns.Enqueue(run);
                if (RefuseRecipeWith is not null)
                    return Json(HttpStatusCode.BadRequest, RecipeRunApiResult.Failure(RefuseRecipeWith));
                var recipe = Recipes.FirstOrDefault(r => r.Id == run.RecipeId);
                if (recipe is null || run.TrustDomainId is null || OfferedRecipes.GetValueOrDefault(run.TrustDomainId)?.Contains(recipe.Id!) != true)
                    return Json(HttpStatusCode.Forbidden, RecipeRunApiResult.Failure(
                        $"Recipe '{recipe?.Name ?? run.RecipeId}' is not offered in Trust Domain '{TrustDomainOf(run.TrustDomainId)?.Name}'. Offer it in the trust domain's settings.", refused: true));
                if (string.IsNullOrWhiteSpace(run.ClientRef) || string.IsNullOrWhiteSpace(run.ClientId))
                    return Json(HttpStatusCode.BadRequest, RecipeRunApiResult.Failure("The run does not say which API client it is for (clientRef)."));
                if (run.AuthorizedExchangePurposes is null)
                    return Json(HttpStatusCode.BadRequest, RecipeRunApiResult.Failure("The run does not say which exchange purposes the client is authorized for."));
                if (FakePurposeRule.Refusal(TrustDomainOf(run.TrustDomainId)!, run.RequestedSans, run.AuthorizedExchangePurposes) is { } names)
                    return Json(HttpStatusCode.Forbidden, new RecipeRunApiResult { Error = names, Refused = true, NamesRefused = true });
                return Json(HttpStatusCode.OK, Run(run, recipe));

            case "/api/ra/revoke-for-client":
                var revoke = (await request.Content!.ReadFromJsonAsync<ClientRevocationApiRequest>(ct))!;
                Revocations.Enqueue(revoke);
                if (_issuedTo.GetValueOrDefault(revoke.SerialNumber) != revoke.ClientId)
                    return Json(HttpStatusCode.BadRequest, ClientRevocationApiResult.Failure("The certificate with this serial number was not issued to this API client."));
                var now = DateTime.UtcNow;
                var at = _revoked.GetOrAdd(revoke.SerialNumber, now);
                return Json(HttpStatusCode.OK, new ClientRevocationApiResult { Success = true, AlreadyRevoked = at != now, RevokedAt = at });

            case "/api/ra/revoke-by-exchange-purpose":
                var withdrawn = (await request.Content!.ReadFromJsonAsync<RevocationApiRequest>(ct))!;
                Withdrawals.Enqueue(withdrawn);
                if (string.IsNullOrWhiteSpace(withdrawn.OrganizationId))
                    return Json(HttpStatusCode.BadRequest, RevocationApiResult.Failure("The request does not say which organization the exchange purpose was withdrawn from."));
                var bulk = new RevocationApiResult { Success = true };
                foreach (var serial in withdrawn.SerialNumbers)
                {
                    if (_issuedFor.TryGetValue(serial, out var issuedFor) && issuedFor is not null && issuedFor != withdrawn.OrganizationId)
                        bulk.Skipped[serial] = "It was issued for another organization.";
                    else if (!_revoked.TryAdd(serial, DateTime.UtcNow))
                        bulk.Skipped[serial] = "Already revoked.";
                    else
                        bulk.Revoked.Add(serial);
                }
                return Json(HttpStatusCode.OK, bulk);

            case "/api/ra/parties" when TakesNames:
                var list = NameLists.Last();
                return Json(HttpStatusCode.OK, new RaPartiesApiResult { Changed = list.Organizations.Count + list.Clients.Count + list.People.Count });

            default:
                return new HttpResponseMessage(HttpStatusCode.NotFound);
        }
    }

    /// <summary>What a real CA's fingerprint stands for, near enough: what the entry says.</summary>
    public static string Fingerprint(CatalogRecipeEntry entry) =>
        Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(
            $"{entry.Label}|{entry.ProfileId}|{entry.KeyAlgorithm}|{entry.ValidityDays}|{entry.Fault}")))[..16];

    /// <summary>Gives a recipe its first version and every entry its fingerprint as the entry is now.</summary>
    public static CatalogRecipe Stamp(CatalogRecipe recipe)
    {
        if (recipe.Version == 0) recipe.Version = 1;
        foreach (var entry in recipe.Entries)
            entry.Fingerprint = Fingerprint(entry);
        return recipe;
    }

    /// <summary>
    /// Runs a recipe as the CA does: the names of a faulted entry carry its label, and a revoked one is revoked at
    /// once. Only the entries the run names are made, unless the entries have no ids: such a CA is older than they
    /// are, does not see that the run names any, and makes them all.
    /// </summary>
    private RecipeRunApiResult Run(RecipeRunApiRequest run, CatalogRecipe recipe)
    {
        Stamp(recipe);
        var entries = recipe.Entries;
        if (recipe.Entries.All(e => e.Id is not null))
        {
            if (run.OnlyLabel is not null)
                return RecipeRunApiResult.Failure("One certificate of a recipe is asked for by its entry id.");
            if (run.OnlyEntryId is { } only)
                entries = [.. recipe.Entries.Where(e => e.Id == only)];
            else if (run.EntryIds is { } some)
                entries = [.. recipe.Entries.Where(e => some.Contains(e.Id!))];
            if (entries.Count < (run.OnlyEntryId is null ? run.EntryIds?.Count ?? 1 : 1))
                return RecipeRunApiResult.Failure($"Recipe '{recipe.Name}' does not have every entry the run names.", refused: run.OnlyEntryId is not null);
        }

        var result = new RecipeRunApiResult { Success = true, RecipeVersion = recipe.Version };
        foreach (var entry in entries)
        {
            // A certificate that replaces another already has its names.
            var names = entry.Fault is null || run.OnlyEntryId is not null
                ? run.RequestedSans
                : [.. run.RequestedSans.Select(s => new ApiSanEntry { Type = s.Type, Value = RecipeEntryNames.Faulted(s.Type, s.Value, entry.Label) })];
            var made = new RecipeRunEntryResult
            {
                EntryId = entry.Id, Label = entry.Label, Description = entry.Description, ProfileName = entry.ProfileName, Fault = entry.Fault, SubjectAltNames = names,
                Fingerprint = entry.Fingerprint,
            };
            result.Entries.Add(made);
            if (FailLabels.Contains(entry.Label))
            {
                made.Certificate = ClientIssuanceApiResult.Failure($"The CA could not sign '{entry.Label}'.");
                continue;
            }
            made.Certificate = Issue(new ClientIssuanceApiRequest
            {
                TrustDomainId = run.TrustDomainId, ProfileId = entry.ProfileId, ClientId = run.ClientId, KeyAlgorithm = entry.KeyAlgorithm,
                P12Password = run.P12Password, Subject = run.Subject, RequestedSans = names, ValidityDays = entry.ValidityDays, OrganizationId = run.OrganizationId,
            });
            if (entry.Fault == "revoked")
            {
                made.RevokedAt = _revoked.GetOrAdd(made.Certificate.SerialNumber!, DateTime.UtcNow);
                made.RevocationReason = 5;
            }
        }
        return result;
    }

    private ClientIssuanceApiResult Issue(ClientIssuanceApiRequest issue)
    {
        var name = new X500DistinguishedNameBuilder();
        name.AddCommonName(issue.Subject?.CommonName ?? issue.RequestedSans[0].Value);
        if (issue.Subject?.Organization is { Length: > 0 } organization)
            name.AddOrganizationName(organization);
        var subject = name.Build();

        PublicKey publicKey;
        Func<X509Certificate2, X509Certificate2>? attachKey = null;
        string keyAlgorithm;
        if (issue.CsrPem is not null)
        {
            var csr = CertificateRequest.LoadSigningRequestPem(issue.CsrPem, HashAlgorithmName.SHA256,
                CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
            publicKey = csr.PublicKey;
            if (issue.Subject is null && csr.SubjectName.RawData.Length > 2)
                subject = csr.SubjectName;
            keyAlgorithm = "from-csr";
        }
        else
        {
            keyAlgorithm = issue.KeyAlgorithm!.ToUpperInvariant();
            if (keyAlgorithm.StartsWith("RSA-"))
            {
                var rsa = RSA.Create(int.Parse(keyAlgorithm[4..]));
                publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(rsa.ExportSubjectPublicKeyInfo(), out _);
                attachKey = c => c.CopyWithPrivateKey(rsa);
            }
            else if (keyAlgorithm.StartsWith("ECDSA-"))
            {
                var ec = ECDsa.Create(keyAlgorithm switch
                {
                    "ECDSA-P256" => ECCurve.NamedCurves.nistP256,
                    "ECDSA-P384" => ECCurve.NamedCurves.nistP384,
                    "ECDSA-P521" => ECCurve.NamedCurves.nistP521,
                    _ => throw new ArgumentException($"Unknown key '{keyAlgorithm}'."),
                });
                publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(ec.ExportSubjectPublicKeyInfo(), out _);
                attachKey = c => c.CopyWithPrivateKey(ec);
            }
            else
            {
                var mlDsa = MLDsa.GenerateKey(keyAlgorithm switch
                {
                    "ML-DSA-44" => MLDsaAlgorithm.MLDsa44,
                    "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
                    _ => MLDsaAlgorithm.MLDsa87,
                });
                publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(mlDsa.ExportSubjectPublicKeyInfo(), out _);
                attachKey = c => c.CopyWithPrivateKey(mlDsa);
            }
        }

        var leafRequest = new CertificateRequest(subject, publicKey, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var entry in issue.RequestedSans)
        {
            if (entry.Type == "dns") san.AddDnsName(entry.Value);
            else san.AddUri(new Uri(entry.Value));
        }
        leafRequest.CertificateExtensions.Add(san.Build());
        using var leaf = leafRequest.Create(Intermediate.SubjectName, X509SignatureGenerator.CreateForECDsa(_intermediateKey),
            DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(issue.ValidityDays ?? MaxValidityDays),
            RandomNumberGenerator.GetBytes(12));
        _issuedTo[leaf.SerialNumber] = issue.ClientId;
        _issuedFor[leaf.SerialNumber] = issue.OrganizationId;

        string? p12 = null;
        if (attachKey is not null)
        {
            using var withKey = attachKey(leaf);
            var contents = new X509Certificate2Collection { withKey, Intermediate.CopyPublicOnly() };
            if (TrustDomainOf(issue.TrustDomainId)!.ApiP12IncludesRoot)
                contents.Add(Root);
            p12 = Convert.ToBase64String(contents.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, issue.P12Password));
        }

        return new ClientIssuanceApiResult
        {
            Success = true,
            CertificatePem = leaf.ExportCertificatePem(),
            ChainPem = Intermediate.ExportCertificatePem() + "\n" + Root.ExportCertificatePem(),
            SerialNumber = leaf.SerialNumber,
            Thumbprint = leaf.Thumbprint,
            Subject = leaf.Subject,
            KeyAlgorithm = keyAlgorithm,
            NotBefore = leaf.NotBefore.ToUniversalTime(),
            NotAfter = leaf.NotAfter.ToUniversalTime(),
            Pkcs12Base64 = p12,
        };
    }

    private static HttpResponseMessage Json<T>(HttpStatusCode status, T body) => new(status) { Content = JsonContent.Create(body) };
}

internal static class CertificateCopies
{
    /// <summary>The certificate without whatever private key the original carries.</summary>
    public static X509Certificate2 CopyPublicOnly(this X509Certificate2 certificate) =>
        X509CertificateLoader.LoadCertificate(certificate.RawData);
}
