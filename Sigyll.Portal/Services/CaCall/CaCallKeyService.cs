#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services.Staff;

namespace Sigyll.Portal.Services.CaCall;

/// <summary>A change to the portal's CA call keys the portal refuses, with the reason to show.</summary>
public sealed class CaCallKeyException(string message) : Exception(message);

/// <summary>One of the portal's CA call keys, public half only.</summary>
/// <param name="Id">The stored key's id; 0 for the key from the deployment's settings.</param>
/// <param name="PublicPem">A certificate the key signed itself; a bare public key for the key from the settings.</param>
/// <param name="ExpiresAt">When the key expires (UTC); null for the key from the settings, which carries no date.</param>
/// <param name="Algorithm">The algorithm the key signs with, by its JOSE name.</param>
public sealed record CaCallKeyView(
    int Id, string KeyId, string PublicJwk, string PublicPem, bool InUse, string CreatedBy, DateTime? CreatedAt, DateTime? ExpiresAt,
    string Algorithm = RaCallAlgorithms.Es256)
{
    /// <summary>How long before its expiry a key is shown as needing a replacement.</summary>
    public static readonly TimeSpan SoonWindow = TimeSpan.FromDays(30);

    public bool Expired(DateTime now) => ExpiresAt <= now;

    public bool ExpiresSoon(DateTime now) => ExpiresAt is { } end && end > now && end - now <= SoonWindow;

    internal static CaCallKeyView Of(CaCallKey k) =>
        new(k.Id, k.KeyId, k.PublicJwk, k.PublicPem, k.InUse, k.CreatedBy, k.CreatedAt, k.ExpiresAt, k.Algorithm);
}

/// <summary>Whether the CA takes a call signed with a key, in words for the page.</summary>
public sealed record CaCallCheck(bool Ok, string Text);

/// <summary>An algorithm a key can be made with, and why this machine cannot make one (null when it can).</summary>
public sealed record CaCallAlgorithmChoice(string Algorithm, string? Unavailable);

/// <summary>Everything the CA connection page shows.</summary>
/// <param name="SetByDeployment">The deployment's settings hand the key over; nothing here can be changed.</param>
/// <param name="CaAddress">Where the portal reaches the CA.</param>
/// <param name="SharedKeySent">Whether the shared key of earlier releases still goes out beside the signature.</param>
public sealed record CaConnectionView(
    bool SetByDeployment, IReadOnlyList<CaCallKeyView> Keys, string CaAddress, bool SharedKeySent, bool UsesMutualTls)
{
    /// <summary>The algorithms a key can be made with, the default first.</summary>
    public IReadOnlyList<CaCallAlgorithmChoice> Algorithms { get; init; } =
        [.. RaCallAlgorithms.Offered.Select(a => new CaCallAlgorithmChoice(a, RaCallAlgorithms.Unavailable(a)))];
}

/// <summary>
/// The key the portal signs its calls to the CA with, as a portal admin keeps it: making one, trying it against
/// the CA, putting it in use, and replacing it before it expires. The public half is registered at the CA by
/// copy and paste; the private half never leaves the portal. Every change is in the audit trail.
/// </summary>
public class CaCallKeyService(
    IServiceScopeFactory scopes, CaCallSigner signer, CaCallKeyProtector protector, IOptions<PortalOptions> options, TimeProvider time,
    StaffAuthority authority)
{
    /// <summary>How long a key the portal makes is good for. The CA takes a key for a year at most.</summary>
    public static readonly TimeSpan KeyLifetime = TimeSpan.FromDays(365);

    private readonly PortalOptions _options = options.Value;

    public async Task<CaConnectionView> GetAsync(ClaimsPrincipal admin, CancellationToken ct = default)
    {
        DemandAdmin(admin);
        IReadOnlyList<CaCallKeyView> keys;
        if (signer.ConfiguredPublicKey() is { } configured)
        {
            keys = [new CaCallKeyView(0, configured.KeyId, configured.PublicJwk, configured.PublicPem, true, "the deployment's settings", null, null,
                configured.Algorithm)];
        }
        else
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
            keys = [.. (await db.CaCallKeys.AsNoTracking().OrderByDescending(k => k.InUse).ThenByDescending(k => k.CreatedAt).ToListAsync(ct))
                .Select(CaCallKeyView.Of)];
        }
        return new CaConnectionView(signer.SetByDeployment, keys, _options.CaBaseUrl,
            !_options.UseMtls && !_options.CaCall.SignedOnly && !string.IsNullOrEmpty(_options.RaApiKey), _options.UseMtls);
    }

    /// <summary>
    /// Makes a key and keeps it beside the one in use, waiting. Its public half goes to the CA; then
    /// <see cref="UseKeyAsync"/> puts it in use. A key that was already waiting is replaced.
    /// </summary>
    /// <param name="algorithm">
    /// One of <see cref="RaCallAlgorithms.Offered"/>: ES256 (EC P-256) unless said, or ML-DSA-65. An algorithm
    /// this machine does not have is refused with the reason; another is never made in its place.
    /// </param>
    /// <remarks>
    /// The key expires <see cref="KeyLifetime"/> from now, and both public forms say so: the PEM is a certificate
    /// the key signed itself ending on that date, and the JWK carries it as <c>exp</c>.
    /// </remarks>
    public async Task<CaCallKeyView> MakeKeyAsync(ClaimsPrincipal admin, string algorithm = RaCallAlgorithms.Es256, CancellationToken ct = default)
    {
        var actor = await DemandAdminAsync(admin);
        DemandChangeable();
        if (!RaCallAlgorithms.Offered.Contains(algorithm))
            throw new CaCallKeyException($"A key is made as {string.Join(" or ", RaCallAlgorithms.Offered)}, not '{algorithm}'.");
        if (RaCallAlgorithms.Unavailable(algorithm) is { } unavailable)
            throw new CaCallKeyException($"{unavailable} No key was made.");

        using var key = RaCallSigningKey.Generate(algorithm);
        // Whole seconds: a certificate and a JWK both keep time to the second, and the two must agree.
        var now = DateTimeOffset.FromUnixTimeSeconds(time.GetUtcNow().ToUnixTimeSeconds());
        var expires = now + KeyLifetime;
        var made = new CaCallKey
        {
            KeyId = key.KeyId,
            Algorithm = key.Algorithm,
            PublicJwk = key.PublicJwk(expires),
            PublicPem = key.SelfSignedCertificatePem("CN=Sigyll portal CA call key", now.AddMinutes(-5), expires),
            ProtectedPrivateKey = protector.Protect(CaCallSigner.Stored(key)),
            CreatedBy = actor,
            CreatedAt = now.UtcDateTime,
            ExpiresAt = expires.UtcDateTime,
        };

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        db.CaCallKeys.RemoveRange(await db.CaCallKeys.Where(k => !k.InUse).ToListAsync(ct));
        db.CaCallKeys.Add(made);
        await db.SaveChangesAsync(ct);
        await scope.ServiceProvider.GetRequiredService<PortalAuditTrail>()
            .RecordAsync(actor, PortalAuditActions.CaCallKeyMade, null,
                $"Key {made.KeyId} ({made.Algorithm}) made for calls to the CA, expiring {made.ExpiresAt:u}; not in use yet.");
        return CaCallKeyView.Of(made);
    }

    /// <summary>Puts a waiting key in use. The key it replaces is deleted, private half and all.</summary>
    public async Task UseKeyAsync(ClaimsPrincipal admin, int id, CancellationToken ct = default)
    {
        var actor = await DemandAdminAsync(admin);
        DemandChangeable();

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var keys = await db.CaCallKeys.ToListAsync(ct);
        var chosen = keys.SingleOrDefault(k => k.Id == id) ?? throw new CaCallKeyException("That key is gone.");
        if (chosen.InUse)
            return;
        db.CaCallKeys.RemoveRange(keys.Where(k => k.InUse));
        chosen.InUse = true;
        await db.SaveChangesAsync(ct);
        await scope.ServiceProvider.GetRequiredService<PortalAuditTrail>()
            .RecordAsync(actor, PortalAuditActions.CaCallKeyInUse, null,
                $"Key {chosen.KeyId} now signs the portal's calls to the CA; the one before it was deleted.");
        signer.Forget();
    }

    /// <summary>Deletes a waiting key. The key in use is replaced, never deleted: without it the portal's calls go unsigned.</summary>
    public async Task RemoveKeyAsync(ClaimsPrincipal admin, int id, CancellationToken ct = default)
    {
        var actor = await DemandAdminAsync(admin);
        DemandChangeable();

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var key = await db.CaCallKeys.SingleOrDefaultAsync(k => k.Id == id, ct);
        if (key is null)
            return;
        if (key.InUse)
            throw new CaCallKeyException("The portal signs its calls to the CA with this key. Make a new one and switch to it; this one is deleted then.");
        db.CaCallKeys.Remove(key);
        await db.SaveChangesAsync(ct);
        await scope.ServiceProvider.GetRequiredService<PortalAuditTrail>()
            .RecordAsync(actor, PortalAuditActions.CaCallKeyRemoved, null, $"Key {key.KeyId} deleted before it was put in use.");
    }

    /// <summary>
    /// Makes one call to the CA signed with the key (a stored key by <paramref name="id"/>, or the key from the
    /// settings) and nothing else to get in by, and says what came back.
    /// </summary>
    public async Task<CaCallCheck> VerifyAsync(ClaimsPrincipal admin, int id, CancellationToken ct = default)
    {
        DemandAdmin(admin);
        await using var scope = scopes.CreateAsyncScope();
        var ca = scope.ServiceProvider.GetRequiredService<CaApiClient>();

        CaCallProbe probe;
        if (signer.SetByDeployment)
        {
            probe = await ca.ProbeAsync((method, path, body) => signer.TokenWithConfigured(method, path, body)!, ct);
        }
        else
        {
            var key = await scope.ServiceProvider.GetRequiredService<PortalDbContext>().CaCallKeys.AsNoTracking()
                .SingleOrDefaultAsync(k => k.Id == id, ct) ?? throw new CaCallKeyException("That key is gone.");
            probe = await ca.ProbeAsync((method, path, body) => signer.TokenWith(key, method, path, body), ct);
        }

        var where = string.IsNullOrWhiteSpace(_options.CaBaseUrl) ? "the CA" : $"the CA at {_options.CaBaseUrl}";
        return probe switch
        {
            { Unreachable: { } why } => new CaCallCheck(false, $"This portal could not reach {where}: {why}. That is for whoever runs this deployment."),
            { Status: HttpStatusCode.OK, AcceptedBy: RaCallToken.BySignedCall } => new CaCallCheck(true, "The CA took a call signed with this key."),
            { Status: HttpStatusCode.OK } => new CaCallCheck(false,
                "The CA answered, but not by this key: it let the call in another way. It may be an earlier release, which does not read signed calls."),
            { Status: HttpStatusCode.Unauthorized } => new CaCallCheck(false,
                "The CA answered and refused the call. Most often the key is not registered there yet: paste it on the CA's Portal keys page. " +
                "It is also refused when the key was revoked there, has expired, the two clocks are more than half a minute apart, " +
                "or the CA does not take the key's algorithm. The CA's log says which."),
            _ => new CaCallCheck(false, $"The CA answered {(int)probe.Status!} to a signed call, which is neither yes nor no. Its log says more."),
        };
    }

    private void DemandChangeable()
    {
        if (signer.SetByDeployment)
            throw new CaCallKeyException("The key is set in this deployment's settings (Portal:CaCall:PrivateKey) and is changed there.");
    }

    private const string OnlyAdmin = "Only portal admins set up the connection to the CA.";

    /// <summary>Before a change: the role is read from the database now (<see cref="StaffAuthority"/>).</summary>
    private async Task<string> DemandAdminAsync(ClaimsPrincipal admin) => (await authority.DemandAdminAsync(admin, OnlyAdmin)).Name;

    /// <summary>Before showing something: the session decides.</summary>
    private static void DemandAdmin(ClaimsPrincipal admin) => StaffAuthority.DemandAdminSession(admin, OnlyAdmin);
}
