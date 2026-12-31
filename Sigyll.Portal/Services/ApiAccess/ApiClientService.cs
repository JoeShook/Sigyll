#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Buffers.Text;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using static OpenIddict.Abstractions.OpenIddictConstants;
using Sigyll.Portal.Services.Staff;

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>Something an owner or staff asked for that cannot be done. The message is written for them.</summary>
public sealed class ApiClientException(string message, bool holdsPrivateKey = false) : Exception(message)
{
    /// <summary>Whether an uploaded key was refused because it holds private key material.</summary>
    public bool HoldsPrivateKey { get; } = holdsPrivateKey;
}

/// <summary>An API client as staff see it: with the account that owns it.</summary>
public sealed record ApiClientListing(ApiClient Client, string Owner);

/// <summary>
/// API clients: a portal account registers an app and its public keys, staff approve or suspend it, and only an
/// approved app is known to the token endpoint. Every change goes to the audit trail.
/// </summary>
/// <remarks>
/// Each call does its work in a scope of its own, so a page that stays open for a long time never acts on a copy
/// of a client that someone else has changed since.
/// </remarks>
public class ApiClientService(IServiceScopeFactory scopes, StaffAuthority authority)
{
    public const int MaxClientsPerAccount = 10;
    public const int MaxKeysPerClient = 5;
    public const int MaxNameLength = 100;

    /// <summary>The owner's own clients, newest first.</summary>
    public async Task<List<ApiClient>> ListMineAsync(ClaimsPrincipal owner, CancellationToken ct = default)
    {
        var (userId, _) = DemandSignedIn(owner);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        return await db.ApiClients.AsNoTracking()
            .Include(c => c.Keys.OrderBy(k => k.Id))
            .Include(c => c.Grants.OrderBy(g => g.TrustDomainName).ThenBy(g => g.ProfileName))
            .Include(c => c.RecipeGrants.OrderBy(g => g.TrustDomainName).ThenBy(g => g.RecipeName))
            .Where(c => c.OwnerUserId == userId)
            .OrderByDescending(c => c.Id)
            .ToListAsync(ct);
    }

    /// <summary>Every client, those waiting for a decision first. Staff only.</summary>
    public async Task<List<ApiClientListing>> ListAllAsync(ClaimsPrincipal staff, CancellationToken ct = default)
    {
        DemandStaff(staff);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var clients = await db.ApiClients.AsNoTracking()
            .Include(c => c.Keys.OrderBy(k => k.Id))
            .Include(c => c.Grants.OrderBy(g => g.TrustDomainName).ThenBy(g => g.ProfileName))
            .Include(c => c.RecipeGrants.OrderBy(g => g.TrustDomainName).ThenBy(g => g.RecipeName))
            .Include(c => c.Organization!).ThenInclude(o => o.ExchangePurposes)
            .OrderBy(c => c.Status == ApiClientStatus.Pending ? 0 : 1).ThenByDescending(c => c.Id)
            .ToListAsync(ct);
        var ownerIds = clients.Select(c => c.OwnerUserId).Distinct().ToList();
        var owners = await db.Users.AsNoTracking()
            .Where(u => ownerIds.Contains(u.Id))
            .ToDictionaryAsync(u => u.Id, u => u.UserName ?? u.Email ?? u.Id, ct);
        return [.. clients.Select(c => new ApiClientListing(c, owners.GetValueOrDefault(c.OwnerUserId, "(deleted account)")))];
    }

    /// <summary>
    /// Registers an app for the signed-in account with its first public key. It waits for staff: until it is
    /// approved it cannot get a token.
    /// </summary>
    public async Task<ApiClient> RegisterAsync(ClaimsPrincipal owner, string? name, string? keyText, CancellationToken ct = default)
    {
        var (userId, actor) = DemandSignedIn(owner);
        name = name?.Trim();
        if (string.IsNullOrEmpty(name))
            throw new ApiClientException("Give the app a name.");
        if (name.Length > MaxNameLength)
            throw new ApiClientException($"The name can be at most {MaxNameLength} characters.");
        var keys = ParseKeys(keyText);
        if (keys.Count > MaxKeysPerClient)
            throw new ApiClientException($"An app can have at most {MaxKeysPerClient} keys.");

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        if (await db.ApiClients.CountAsync(c => c.OwnerUserId == userId, ct) >= MaxClientsPerAccount)
            throw new ApiClientException($"An account can register at most {MaxClientsPerAccount} apps.");

        var now = DateTime.UtcNow;
        var client = new ApiClient
        {
            ClientId = "api-" + Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)),
            Name = name,
            OwnerUserId = userId,
            Status = ApiClientStatus.Pending,
            CreatedAt = now,
            UpdatedAt = now,
            Keys = [.. keys.Select(k => ToRow(k, now))],
        };
        db.ApiClients.Add(client);
        await db.SaveChangesAsync(ct);

        await Audit(scope).RecordAsync(actor, PortalAuditActions.ApiClientRegistered, actor,
            $"API client {client.ClientId} ('{name}') registered with {Describe(keys)}; waiting for approval.");
        return client;
    }

    /// <summary>
    /// Adds the public keys in <paramref name="keyText"/> to one of the owner's clients. A key the client already
    /// holds is not added twice: uploaded again with another expiry, it takes that expiry.
    /// </summary>
    /// <returns>How many keys were added, and how many kept keys took a new expiry.</returns>
    public async Task<(int Added, int Redated)> AddKeysAsync(ClaimsPrincipal owner, int id, string? keyText, CancellationToken ct = default)
    {
        var (userId, actor) = DemandSignedIn(owner);
        var keys = ParseKeys(keyText);

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var client = await db.ApiClients.Include(c => c.Keys).FirstOrDefaultAsync(c => c.Id == id && c.OwnerUserId == userId, ct)
            ?? throw new ApiClientException("That app is not one of yours.");

        var added = keys.Where(k => client.Keys.All(existing => existing.Thumbprint != k.Thumbprint)).ToList();
        var redated = keys.Except(added)
            .Select(k => (Upload: k, Kept: client.Keys.First(existing => existing.Thumbprint == k.Thumbprint)))
            .Where(pair => pair.Kept.ExpiresAt != pair.Upload.ExpiresAt.UtcDateTime)
            .ToList();
        if (added.Count == 0 && redated.Count == 0)
            throw new ApiClientException("The app already has that key, with the same expiry.");
        if (client.Keys.Count + added.Count > MaxKeysPerClient)
            throw new ApiClientException($"An app can have at most {MaxKeysPerClient} keys. Remove one first.");

        var now = DateTime.UtcNow;
        client.Keys.AddRange(added.Select(k => ToRow(k, now)));
        foreach (var (upload, kept) in redated)
        {
            kept.ExpiresAt = upload.ExpiresAt.UtcDateTime;
            kept.Uploaded = upload.Uploaded;
        }
        client.UpdatedAt = now;
        await db.SaveChangesAsync(ct);
        await SyncAsync(scope.ServiceProvider, client, ct);
        await transaction.CommitAsync(ct);

        string[] changes =
        [
            .. added.Count > 0 ? [$"added {Describe(added)}"] : Array.Empty<string>(),
            .. redated.Count > 0 ? [$"new expiry for {Describe([.. redated.Select(pair => pair.Upload)])}"] : Array.Empty<string>(),
        ];
        await Audit(scope).RecordAsync(actor, PortalAuditActions.ApiClientKeyAdded, actor,
            $"API client {client.ClientId} ('{client.Name}'): {string.Join("; ", changes)}.");
        return (added.Count, redated.Count);
    }

    /// <summary>
    /// Removes a key from one of the owner's clients. The last key cannot be removed: add its replacement first.
    /// </summary>
    public async Task RemoveKeyAsync(ClaimsPrincipal owner, int id, int keyId, CancellationToken ct = default)
    {
        var (userId, actor) = DemandSignedIn(owner);

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var client = await db.ApiClients.Include(c => c.Keys).FirstOrDefaultAsync(c => c.Id == id && c.OwnerUserId == userId, ct)
            ?? throw new ApiClientException("That app is not one of yours.");
        var key = client.Keys.FirstOrDefault(k => k.Id == keyId)
            ?? throw new ApiClientException("The app no longer has that key.");
        if (client.Keys.Count == 1)
            throw new ApiClientException("This is the app's only key. Add the new key first, then remove this one.");

        client.Keys.Remove(key);
        db.ApiClientKeys.Remove(key);
        client.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);
        await SyncAsync(scope.ServiceProvider, client, ct);
        await transaction.CommitAsync(ct);

        await Audit(scope).RecordAsync(actor, PortalAuditActions.ApiClientKeyRemoved, actor,
            $"API client {client.ClientId} ('{client.Name}'): removed {key.Kind} key {key.Thumbprint}.");
    }

    /// <summary>Approves a waiting or suspended client, so it can get tokens. Staff only.</summary>
    public Task ApproveAsync(ClaimsPrincipal staff, int id, CancellationToken ct = default) =>
        DecideAsync(staff, id, ApiClientStatus.Approved, PortalAuditActions.ApiClientApproved, "approved", ct);

    /// <summary>
    /// Suspends a client: it gets no more tokens, and the tokens it holds are refused from now on. Staff only.
    /// </summary>
    public Task SuspendAsync(ClaimsPrincipal staff, int id, CancellationToken ct = default) =>
        DecideAsync(staff, id, ApiClientStatus.Suspended, PortalAuditActions.ApiClientSuspended, "suspended", ct);

    /// <summary>
    /// Lets a client ask for certificates from one trust domain and certificate profile, each given by the id the
    /// CA's catalog gives it. Staff only.
    /// </summary>
    public async Task GrantAsync(ClaimsPrincipal staff, int id, string? trustDomainId, string? profileId, CancellationToken ct = default)
    {
        var actor = await DemandStaffAsync(staff);
        if (string.IsNullOrWhiteSpace(trustDomainId) || string.IsNullOrWhiteSpace(profileId))
            throw new ApiClientException("Choose a trust domain and a certificate profile.");

        await using var scope = scopes.CreateAsyncScope();
        var catalog = await scope.ServiceProvider.GetRequiredService<CatalogService>().GetCatalogAsync(ct);
        if (catalog.FindById(trustDomainId.Trim(), profileId.Trim()) is not var (trustDomain, profile))
            throw new ApiClientException("The CA does not offer that trust domain and certificate profile.");

        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var client = await db.ApiClients.Include(c => c.Grants).FirstOrDefaultAsync(c => c.Id == id, ct)
            ?? throw new ApiClientException("That app no longer exists.");
        // A grant of a profile since merged into this one is a grant of this one.
        if (client.Grants.Any(g => g.TrustDomainId == trustDomain.Id && ReferenceEquals(catalog.ProfileById(g.ProfileId), profile)))
            throw new ApiClientException("The app already has that.");

        client.Grants.Add(new ApiClientGrant
        {
            TrustDomainId = trustDomain.Id, ProfileId = profile.Id,
            TrustDomainName = trustDomain.Name, ProfileName = profile.Name, GrantedBy = actor, GrantedAt = DateTime.UtcNow,
        });
        client.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);

        await Audit(scope).RecordAsync(actor, PortalAuditActions.ApiClientGrantAdded, await OwnerAsync(db, client, ct),
            $"API client {client.ClientId} ('{client.Name}') may now ask for '{profile.Name}' certificates in '{trustDomain.Name}' " +
            $"({profile.Id} in {trustDomain.Id}).");
    }

    /// <summary>Takes one trust domain and certificate profile away from a client. Staff only.</summary>
    public async Task RemoveGrantAsync(ClaimsPrincipal staff, int id, int grantId, CancellationToken ct = default)
    {
        var actor = await DemandStaffAsync(staff);

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var client = await db.ApiClients.Include(c => c.Grants).FirstOrDefaultAsync(c => c.Id == id, ct)
            ?? throw new ApiClientException("That app no longer exists.");
        var grant = client.Grants.FirstOrDefault(g => g.Id == grantId)
            ?? throw new ApiClientException("The app no longer has that.");

        client.Grants.Remove(grant);
        client.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);

        await Audit(scope).RecordAsync(actor, PortalAuditActions.ApiClientGrantRemoved, await OwnerAsync(db, client, ct),
            $"API client {client.ClientId} ('{client.Name}') may no longer ask for '{grant.ProfileName}' certificates in '{grant.TrustDomainName}'.");
    }

    /// <summary>
    /// Lets a client run one recipe in one trust domain. Staff only, and only a recipe the CA offers there.
    /// </summary>
    public async Task GrantRecipeAsync(ClaimsPrincipal staff, int id, string? trustDomainId, string? recipeId, CancellationToken ct = default)
    {
        var actor = await DemandStaffAsync(staff);
        if (string.IsNullOrWhiteSpace(trustDomainId) || string.IsNullOrWhiteSpace(recipeId))
            throw new ApiClientException("Choose a trust domain and a recipe.");

        await using var scope = scopes.CreateAsyncScope();
        var catalog = await scope.ServiceProvider.GetRequiredService<CatalogService>().GetCatalogAsync(ct);
        if (catalog.FindRecipeById(trustDomainId.Trim(), recipeId.Trim()) is not var (trustDomain, recipe))
            throw new ApiClientException("The CA does not offer that recipe in that trust domain.");

        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var client = await db.ApiClients.Include(c => c.RecipeGrants).FirstOrDefaultAsync(c => c.Id == id, ct)
            ?? throw new ApiClientException("That app no longer exists.");
        if (client.RecipeGrants.Any(g => g.TrustDomainId == trustDomain.Id && g.RecipeId == recipe.Id))
            throw new ApiClientException("The app already has that.");

        client.RecipeGrants.Add(new ApiClientRecipeGrant
        {
            TrustDomainId = trustDomain.Id, RecipeId = recipe.Id,
            TrustDomainName = trustDomain.Name, RecipeName = recipe.Name, GrantedBy = actor, GrantedAt = DateTime.UtcNow,
        });
        client.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);

        await Audit(scope).RecordAsync(actor, PortalAuditActions.ApiClientRecipeGranted, await OwnerAsync(db, client, ct),
            $"API client {client.ClientId} ('{client.Name}') may now run recipe '{recipe.Name}' in '{trustDomain.Name}' " +
            $"({recipe.Id} in {trustDomain.Id}).");
    }

    /// <summary>Takes one recipe in one trust domain away from a client. Staff only.</summary>
    public async Task RemoveRecipeGrantAsync(ClaimsPrincipal staff, int id, int grantId, CancellationToken ct = default)
    {
        var actor = await DemandStaffAsync(staff);

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var client = await db.ApiClients.Include(c => c.RecipeGrants).FirstOrDefaultAsync(c => c.Id == id, ct)
            ?? throw new ApiClientException("That app no longer exists.");
        var grant = client.RecipeGrants.FirstOrDefault(g => g.Id == grantId)
            ?? throw new ApiClientException("The app no longer has that.");

        client.RecipeGrants.Remove(grant);
        client.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);

        await Audit(scope).RecordAsync(actor, PortalAuditActions.ApiClientRecipeRemoved, await OwnerAsync(db, client, ct),
            $"API client {client.ClientId} ('{client.Name}') may no longer run recipe '{grant.RecipeName}' in '{grant.TrustDomainName}'.");
    }

    /// <summary>
    /// Sets the URI prefixes a client's names must sit under, one per line; nothing typed takes the limit away.
    /// Staff only.
    /// </summary>
    public async Task<ApiNameRule> SetNameRuleAsync(ClaimsPrincipal staff, int id, string? prefixes, CancellationToken ct = default)
    {
        var actor = await DemandStaffAsync(staff);
        var rule = ApiNameRule.Parse(prefixes);

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var client = await db.ApiClients.FirstOrDefaultAsync(c => c.Id == id, ct)
            ?? throw new ApiClientException("That app no longer exists.");
        if (client.UriPrefixes == rule.Stored)
            throw new ApiClientException("That is what the app already has.");

        client.UriPrefixes = rule.Stored;
        client.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);

        await Audit(scope).RecordAsync(actor, PortalAuditActions.ApiClientNameRuleChanged, await OwnerAsync(db, client, ct),
            rule.Limits
                ? $"API client {client.ClientId} ('{client.Name}') may now ask only for uri names that start with {string.Join(" or ", rule.UriPrefixes)}."
                : $"API client {client.ClientId} ('{client.Name}') no longer has a limit on the names it may ask for.");
        return rule;
    }

    /// <summary>
    /// Says which organization a client acts for, or with null that it acts for none. The client is authorized for
    /// that organization's exchange purposes and no others. Staff only.
    /// </summary>
    public async Task SetOrganizationAsync(ClaimsPrincipal staff, int id, int? organizationId, CancellationToken ct = default)
    {
        var actor = await DemandStaffAsync(staff);

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var client = await db.ApiClients.FirstOrDefaultAsync(c => c.Id == id, ct)
            ?? throw new ApiClientException("That app no longer exists.");
        if (client.OrganizationId == organizationId)
            throw new ApiClientException("That is what the app already has.");

        Organization? organization = null;
        if (organizationId is { } wanted)
        {
            organization = await db.Organizations.FirstOrDefaultAsync(o => o.Id == wanted, ct)
                ?? throw new ApiClientException("That organization no longer exists.");
            if (!organization.Enabled)
                throw new ApiClientException($"Organization '{organization.Name}' is disabled.");
        }

        client.OrganizationId = organizationId;
        client.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);

        await Audit(scope).RecordAsync(actor, PortalAuditActions.ApiClientOrganizationChanged, await OwnerAsync(db, client, ct),
            organization is not null
                ? $"API client {client.ClientId} ('{client.Name}') now acts for organization '{organization.Name}' (#{organization.Id}) and is authorized for its exchange purposes."
                : $"API client {client.ClientId} ('{client.Name}') no longer acts for an organization and is authorized for no exchange purpose.");
    }

    /// <summary>The organizations staff may say a client acts for: the enabled ones, by name. Staff only.</summary>
    public async Task<List<Organization>> ListOrganizationsAsync(ClaimsPrincipal staff, CancellationToken ct = default)
    {
        DemandStaff(staff);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        return await db.Organizations.AsNoTracking().Include(o => o.ExchangePurposes)
            .Where(o => o.Enabled).OrderBy(o => o.Name).ToListAsync(ct);
    }

    /// <summary>
    /// The exchange purpose codes a client is authorized for: those of the organization it acts for while that
    /// organization is enabled, and none otherwise. What every order, renewal and recipe run tells the CA.
    /// </summary>
    public static async Task<List<string>> AuthorizedExchangePurposesAsync(PortalDbContext db, int? organizationId, CancellationToken ct = default) =>
        organizationId is null ? []
            : await db.OrganizationExchangePurposes.AsNoTracking()
                .Where(x => x.OrganizationId == organizationId && x.Organization.Enabled)
                .Select(x => x.Code).OrderBy(code => code).ToListAsync(ct);

    /// <summary>
    /// Gives a client its own hourly and daily limit on requests for certificates, in place of the portal's
    /// default: a number from 1, 0 for no limit, null for the default. Portal admins only.
    /// </summary>
    public async Task SetLimitsAsync(
        ClaimsPrincipal admin, int id, int? certificatesPerHour, int? certificatesPerDay, CancellationToken ct = default)
    {
        var actor = (await authority.DemandAdminAsync(admin, "Only a portal admin sets an app's limits.", ct)).Name;
        foreach (var limit in new[] { certificatesPerHour, certificatesPerDay })
            if (limit is < 0 or > EffectiveApiLimits.Max)
                throw new ApiClientException($"A limit is a whole number from 0 to {EffectiveApiLimits.Max:N0}; 0 means no limit.");

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var client = await db.ApiClients.FirstOrDefaultAsync(c => c.Id == id, ct)
            ?? throw new ApiClientException("That app no longer exists.");
        if (client.CertificatesPerHour == certificatesPerHour && client.CertificatesPerDay == certificatesPerDay)
            throw new ApiClientException("That is what the app already has.");

        var before = $"{Words(client.CertificatesPerHour)} an hour, {Words(client.CertificatesPerDay)} in 24 hours";
        client.CertificatesPerHour = certificatesPerHour;
        client.CertificatesPerDay = certificatesPerDay;
        client.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);

        await Audit(scope).RecordAsync(actor, PortalAuditActions.ApiClientLimitsChanged, await OwnerAsync(db, client, ct),
            $"Limits on requests for certificates by API client {client.ClientId} ('{client.Name}') changed from {before} " +
            $"to {Words(certificatesPerHour)} an hour, {Words(certificatesPerDay)} in 24 hours.");

        static string Words(int? limit) => limit switch { null => "the default", 0 => "no limit", _ => limit.Value.ToString("N0", System.Globalization.CultureInfo.InvariantCulture) };
    }

    private static Task<string?> OwnerAsync(PortalDbContext db, ApiClient client, CancellationToken ct) =>
        db.Users.AsNoTracking().Where(u => u.Id == client.OwnerUserId).Select(u => u.UserName).FirstOrDefaultAsync(ct);

    private async Task DecideAsync(
        ClaimsPrincipal staff, int id, ApiClientStatus status, string action, string word, CancellationToken ct)
    {
        var actor = await DemandStaffAsync(staff);

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var client = await db.ApiClients.Include(c => c.Keys).FirstOrDefaultAsync(c => c.Id == id, ct)
            ?? throw new ApiClientException("That app no longer exists.");
        if (client.Status == status)
            throw new ApiClientException($"The app is already {word}.");

        var now = DateTime.UtcNow;
        client.Status = status;
        client.DecidedBy = actor;
        client.DecidedAt = now;
        client.UpdatedAt = now;
        await db.SaveChangesAsync(ct);
        await SyncAsync(scope.ServiceProvider, client, ct);
        await transaction.CommitAsync(ct);

        var owner = await db.Users.AsNoTracking().Where(u => u.Id == client.OwnerUserId).Select(u => u.UserName).FirstOrDefaultAsync(ct);
        await Audit(scope).RecordAsync(actor, action, owner, $"API client {client.ClientId} ('{client.Name}') {word}.");
    }

    /// <summary>
    /// Makes the token endpoint's view of the client match: an approved client is known to it with its current
    /// keys, any other client is not known to it at all.
    /// </summary>
    private static async Task SyncAsync(IServiceProvider services, ApiClient client, CancellationToken ct)
    {
        var applications = services.GetRequiredService<IOpenIddictApplicationManager>();
        var existing = await applications.FindByClientIdAsync(client.ClientId, ct);

        if (client.Status != ApiClientStatus.Approved || client.Keys.Count == 0)
        {
            if (existing is not null)
                await applications.DeleteAsync(existing, ct);
            return;
        }

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = client.ClientId,
            ClientType = ClientTypes.Confidential,
            DisplayName = client.Name,
            // No secret: the only way to prove being this client is a signature made with one of these keys.
            JsonWebKeySet = new JsonWebKeySet($$"""{"keys":[{{string.Join(',', client.Keys.Select(k => k.KeyJson))}}]}"""),
            Permissions =
            {
                Permissions.Endpoints.Token,
                Permissions.GrantTypes.ClientCredentials,
                Permissions.Prefixes.Scope + ApiAccess.IssueScope,
            },
        };

        if (existing is null)
            await applications.CreateAsync(descriptor, ct);
        else
            await applications.UpdateAsync(existing, descriptor, ct);
    }

    private static IReadOnlyList<ApiClientPublicKey> ParseKeys(string? keyText)
    {
        try
        {
            return ApiClientKeyParser.Parse(keyText);
        }
        catch (ApiClientKeyException ex)
        {
            throw new ApiClientException(ex.Message, ex.HoldsPrivateKey);
        }
    }

    private static ApiClientKey ToRow(ApiClientPublicKey key, DateTime now) => new()
    {
        Thumbprint = key.Thumbprint,
        KeyId = key.KeyId,
        Kind = key.Kind,
        KeyJson = key.KeyJson,
        AddedAt = now,
        ExpiresAt = key.ExpiresAt.UtcDateTime,
        Uploaded = key.Uploaded,
    };

    private static string Describe(IReadOnlyCollection<ApiClientPublicKey> keys) =>
        string.Join(", ", keys.Select(k => $"{k.Kind} key {k.Thumbprint} (expires {k.ExpiresAt.UtcDateTime:u})"));

    private static PortalAuditTrail Audit(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<PortalAuditTrail>();

    private static (string UserId, string Name) DemandSignedIn(ClaimsPrincipal user)
    {
        var userId = user.Identity?.IsAuthenticated == true ? user.FindFirstValue(ClaimTypes.NameIdentifier) : null;
        if (string.IsNullOrEmpty(userId))
            throw new UnauthorizedAccessException("Sign in to manage API access.");
        return (userId, user.Identity!.Name ?? userId);
    }

    private const string OnlyStaff = "Only RA staff and portal admins decide on API clients.";

    /// <summary>Before a change: the role is read from the database now (<see cref="StaffAuthority"/>).</summary>
    private async Task<string> DemandStaffAsync(ClaimsPrincipal actor) => (await authority.DemandStaffAsync(actor, OnlyStaff)).Name;

    /// <summary>Before showing something: the session decides.</summary>
    private static void DemandStaff(ClaimsPrincipal actor) => StaffAuthority.DemandStaffSession(actor, OnlyStaff);
}
