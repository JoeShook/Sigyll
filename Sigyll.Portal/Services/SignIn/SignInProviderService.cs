#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.ServiceDefaults;
using Sigyll.Portal.Services.Staff;

namespace Sigyll.Portal.Services.SignIn;

/// <summary>A change to the sign-in provider the portal refuses, with the reason to show.</summary>
public sealed class SignInProviderException(string message) : Exception(message);

/// <summary>What the Sign-in provider page edits.</summary>
public sealed class SignInProviderForm
{
    public bool Enabled { get; set; }
    public string? Issuer { get; set; }
    public string? ClientId { get; set; }
    public string? DisplayName { get; set; }
    public bool PublicClient { get; set; }
    public string? SecondFactorAmr { get; set; }
    public string? SecondFactorAcr { get; set; }
    public bool AllowNewAccounts { get; set; } = true;
    public bool EmergencyAdminSignIn { get; set; } = true;
}

/// <summary>One of the portal's sign-in keys, public half only.</summary>
/// <param name="PublicPem">A certificate the key signed itself; a bare public key for a key made before keys had an expiry.</param>
/// <param name="ExpiresAt">When the key expires (UTC); null for a key made before keys had an expiry.</param>
public sealed record SignInProviderKeyView(
    int Id, string KeyId, string Algorithm, string PublicJwkSet, string PublicPem, bool InUse, string CreatedBy, DateTime CreatedAt,
    DateTime? ExpiresAt)
{
    /// <summary>How long before its expiry a key is shown as needing a replacement.</summary>
    public static readonly TimeSpan SoonWindow = TimeSpan.FromDays(30);

    public bool Expired(DateTime now) => ExpiresAt <= now;

    public bool ExpiresSoon(DateTime now) => ExpiresAt is { } end && end > now && end - now <= SoonWindow;

    internal static SignInProviderKeyView Of(SignInProviderKey k) =>
        new(k.Id, k.KeyId, k.Algorithm, $"{{\"keys\":[{k.PublicJwk}]}}", k.PublicPem, k.InUse, k.CreatedBy, k.CreatedAt, k.ExpiresAt);
}

/// <summary>Whether a provider answers at an address, in words for the page.</summary>
/// <param name="Issuer">The issuer the provider names itself by, when it answered: what to save, exactly.</param>
public sealed record SignInProviderCheck(bool Ok, string Text, string? Issuer = null);

/// <summary>Everything the Sign-in provider page shows.</summary>
/// <param name="SetByDeployment">The deployment's settings name the provider; nothing here can be changed.</param>
/// <param name="InForce">The provider people sign in through at this moment, or null.</param>
/// <param name="LinkedToMe">Whether the admin looking has connected their account to the saved provider.</param>
public sealed record SignInProviderView(
    bool SetByDeployment,
    string? InForce,
    SignInProviderForm Form,
    IReadOnlyList<SignInProviderKeyView> Keys,
    string CallbackPath,
    string SignedOutCallbackPath,
    bool LinkedToMe,
    string? UpdatedBy,
    DateTime? UpdatedAt);

/// <summary>
/// The sign-in provider as a portal admin sets it up: which OpenID Connect provider people sign in through, and
/// the key the portal proves itself to it with. A saved change is in force on this instance at once and on the
/// others within <c>Auth:Provider:RefreshSeconds</c>. Every change is in the audit trail.
/// </summary>
/// <remarks>
/// Two rules keep an admin from locking the portal: a provider is switched on only when it answers under the
/// issuer entered, and the emergency sign-in is closed only by an admin whose own account is already connected
/// to that provider.
/// </remarks>
public class SignInProviderService(
    IServiceScopeFactory scopes,
    ProviderSettings settings,
    ISignInKeyProtector protector,
    IOptionsMonitor<OpenIdConnectOptions> signIn,
    IConfiguration configuration,
    StaffAuthority authority,
    ILogger<SignInProviderService> logger)
{
    private const string Algorithm = SecurityAlgorithms.EcdsaSha384;

    /// <summary>
    /// How long a key the portal makes is good for. A provider may refuse a key that expires more than a year
    /// after it is registered there, so this is a year from the day it is made.
    /// </summary>
    public static readonly TimeSpan KeyLifetime = TimeSpan.FromDays(365);
    private static readonly TimeSpan ProviderWait = TimeSpan.FromSeconds(10);

    public async Task<SignInProviderView> GetAsync(ClaimsPrincipal admin, CancellationToken ct = default)
    {
        DemandAdmin(admin);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var saved = await db.SignInProviderSettings.AsNoTracking().SingleOrDefaultAsync(ct);
        var keys = await db.SignInProviderKeys.AsNoTracking().OrderByDescending(k => k.InUse).ThenByDescending(k => k.CreatedAt).ToListAsync(ct);
        var inForce = settings.Value;

        var form = settings.SetByDeployment
            ? new SignInProviderForm
            {
                Enabled = true,
                Issuer = inForce.Issuer,
                ClientId = inForce.ClientId,
                DisplayName = inForce.DisplayName,
                PublicClient = inForce.PublicClient,
                SecondFactorAmr = string.Join(' ', inForce.SecondFactor.Amr ?? []),
                SecondFactorAcr = string.Join(' ', inForce.SecondFactor.Acr ?? []),
                AllowNewAccounts = inForce.AllowNewAccounts,
                EmergencyAdminSignIn = inForce.EmergencyAdminSignIn,
            }
            : saved is null ? new SignInProviderForm() : new SignInProviderForm
            {
                Enabled = saved.Enabled,
                Issuer = saved.Issuer,
                ClientId = saved.ClientId,
                DisplayName = saved.DisplayName,
                PublicClient = saved.PublicClient,
                SecondFactorAmr = saved.SecondFactorAmr,
                SecondFactorAcr = saved.SecondFactorAcr,
                AllowNewAccounts = saved.AllowNewAccounts,
                EmergencyAdminSignIn = saved.EmergencyAdminSignIn,
            };

        return new SignInProviderView(
            settings.SetByDeployment,
            inForce.IsEnabled ? inForce.Issuer : null,
            form,
            [.. keys.Select(SignInProviderKeyView.Of)],
            string.IsNullOrWhiteSpace(inForce.CallbackPath) ? ProviderSignIn.CallbackPath : inForce.CallbackPath,
            string.IsNullOrWhiteSpace(inForce.SignedOutCallbackPath) ? ProviderSignIn.SignedOutCallbackPath : inForce.SignedOutCallbackPath,
            form.Issuer is { Length: > 0 } issuer && await IsLinkedAsync(db, admin, issuer, ct),
            saved?.UpdatedBy, saved?.UpdatedAt);
    }

    /// <summary>
    /// Asks the provider at <paramref name="address"/> for its discovery document and says what came back. The
    /// address need only find the provider: <c>accounts.example.org</c> will do. The issuer the provider names
    /// itself by comes back in the answer, so nobody has to know its exact spelling.
    /// </summary>
    public async Task<SignInProviderCheck> CheckAsync(ClaimsPrincipal admin, string? address, CancellationToken ct = default)
    {
        DemandAdmin(admin);
        var (found, problem) = await FetchAsync(CleanIssuer(WithScheme(address)), ct);
        if (found is null)
            return new SignInProviderCheck(false, problem!);
        if (string.IsNullOrWhiteSpace(found.Issuer) || found.Issuer.Length > 128)
            return new SignInProviderCheck(false, "A provider answers there, but names no issuer this portal can use.");
        return new SignInProviderCheck(true, string.IsNullOrEmpty(found.EndSessionEndpoint)
            ? $"It answers, and its issuer is {found.Issuer}. It offers no sign-out address, so signing out of the portal leaves its own session open."
            : $"It answers, and its issuer is {found.Issuer}.", found.Issuer);
    }

    /// <summary>An address typed without <c>https://</c> is taken to have it.</summary>
    private static string? WithScheme(string? address) =>
        address?.Trim() is { Length: > 0 } typed && !typed.Contains("://", StringComparison.Ordinal) ? "https://" + typed : address;

    public async Task SaveAsync(ClaimsPrincipal admin, SignInProviderForm form, CancellationToken ct = default)
    {
        var actor = await DemandAdminAsync(admin);
        DemandChangeable();

        var issuer = CleanIssuer(WithScheme(form.Issuer));
        var clientId = form.ClientId?.Trim() ?? "";
        if (clientId.Length is 0 or > 200)
            throw new SignInProviderException("Enter the client id the provider gave this portal (up to 200 characters).");
        var displayName = form.DisplayName?.Trim() is { Length: > 0 } name ? name : new ProviderOptions().DisplayName;
        if (displayName.Length > 60)
            throw new SignInProviderException("The name on the sign-in button can be up to 60 characters.");
        var amr = string.Join(' ', ProviderSettings.Values(form.SecondFactorAmr));
        var acr = string.Join(' ', ProviderSettings.Values(form.SecondFactorAcr));
        if (amr.Length > 500 || acr.Length > 500)
            throw new SignInProviderException("The second-factor values are too long (up to 500 characters each).");

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();

        if (form.Enabled)
        {
            var (found, problem) = await FetchAsync(issuer, ct);
            if (found is null)
                throw new SignInProviderException(problem + " It is not switched on until one does; save it switched off to keep what you entered.");
            // What is saved is the issuer as the provider spells it, to the last slash: a sign-in is taken from
            // that and no other spelling. Only for the same host, so one site cannot name another as the provider.
            if (!Uri.TryCreate(found.Issuer, UriKind.Absolute, out var named) || named.Scheme != Uri.UriSchemeHttps
                || !string.Equals(named.Authority, new Uri(issuer).Authority, StringComparison.OrdinalIgnoreCase))
                throw new SignInProviderException($"The provider at {issuer} names itself \"{found.Issuer}\", which is somewhere else. Enter that address if it is the provider you mean.");
            issuer = CleanIssuer(found.Issuer);
            if (!form.PublicClient && !await db.SignInProviderKeys.AnyAsync(k => k.InUse, ct))
                throw new SignInProviderException("Make a key and put it in use first, or choose the public client. The provider needs the key's public half.");
            if (!form.EmergencyAdminSignIn && !await IsLinkedAsync(db, admin, issuer, ct))
                throw new SignInProviderException(
                    "Your own account is not connected to this provider yet, so closing the emergency sign-in would lock you out. " +
                    "Save with it open, sign in, add the provider under Account, External logins, then close it.");
        }

        var saved = await db.SignInProviderSettings.SingleOrDefaultAsync(ct);
        if (saved is null)
            db.SignInProviderSettings.Add(saved = new SignInProviderSettings());
        saved.Enabled = form.Enabled;
        saved.Issuer = issuer;
        saved.ClientId = clientId;
        saved.DisplayName = displayName;
        saved.PublicClient = form.PublicClient;
        saved.SecondFactorAmr = amr;
        saved.SecondFactorAcr = acr;
        saved.AllowNewAccounts = form.AllowNewAccounts;
        saved.EmergencyAdminSignIn = form.EmergencyAdminSignIn;
        saved.UpdatedBy = actor;
        saved.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);

        await scope.ServiceProvider.GetRequiredService<PortalAuditTrail>().RecordAsync(actor, PortalAuditActions.SignInProviderSaved, null,
            $"{(form.Enabled ? "On" : "Off")}: issuer {issuer}, client id {clientId}, {(form.PublicClient ? "public client" : "signs with its key")}, " +
            $"emergency sign-in {(form.EmergencyAdminSignIn ? "open" : "closed")}, new accounts {(form.AllowNewAccounts ? "taken" : "turned away")}.");
        await settings.ReloadAsync(ct);
    }

    /// <summary>
    /// Makes a key (EC P-384) and keeps it beside the one in use, waiting. Its public half goes to the provider;
    /// then <see cref="UseKeyAsync"/> puts it in use. A key that was already waiting is replaced.
    /// </summary>
    /// <remarks>
    /// The key expires <see cref="KeyLifetime"/> from now, and both public forms say so: the PEM is a certificate
    /// the key signed itself ending on that date, and the JWK carries it as <c>exp</c>.
    /// </remarks>
    public async Task<SignInProviderKeyView> MakeKeyAsync(ClaimsPrincipal admin, CancellationToken ct = default)
    {
        var actor = await DemandAdminAsync(admin);
        DemandChangeable();

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var jwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(new ECDsaSecurityKey(key));
        var keyId = Base64UrlEncoder.Encode(jwk.ComputeJwkThumbprint());
        // Whole seconds: a certificate and a JWK both keep time to the second, and the two must agree.
        var now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        var expires = now + KeyLifetime;
        using var certificate = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=Sigyll portal sign-in key", key, HashAlgorithmName.SHA384)
            .CreateSelfSigned(now.AddMinutes(-5), expires);
        var made = new SignInProviderKey
        {
            KeyId = keyId,
            Algorithm = Algorithm,
            PublicJwk = JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["kty"] = "EC", ["crv"] = jwk.Crv, ["x"] = jwk.X, ["y"] = jwk.Y, ["kid"] = keyId, ["use"] = "sig", ["alg"] = Algorithm,
                ["exp"] = expires.ToUnixTimeSeconds(),
            }),
            PublicPem = certificate.ExportCertificatePem(),
            ProtectedPrivateKey = protector.Protect(key.ExportPkcs8PrivateKeyPem()),
            CreatedBy = actor,
            CreatedAt = now.UtcDateTime,
            ExpiresAt = expires.UtcDateTime,
        };

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        db.SignInProviderKeys.RemoveRange(await db.SignInProviderKeys.Where(k => !k.InUse).ToListAsync(ct));
        db.SignInProviderKeys.Add(made);
        await db.SaveChangesAsync(ct);
        await scope.ServiceProvider.GetRequiredService<PortalAuditTrail>()
            .RecordAsync(actor, PortalAuditActions.SignInProviderKeyMade, null,
                $"Key {keyId} ({Algorithm}) made, expiring {made.ExpiresAt:u}; not in use yet.");
        return SignInProviderKeyView.Of(made);
    }

    /// <summary>Puts a waiting key in use. The key it replaces is deleted, private half and all.</summary>
    public async Task UseKeyAsync(ClaimsPrincipal admin, int id, CancellationToken ct = default)
    {
        var actor = await DemandAdminAsync(admin);
        DemandChangeable();

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var keys = await db.SignInProviderKeys.ToListAsync(ct);
        var chosen = keys.SingleOrDefault(k => k.Id == id) ?? throw new SignInProviderException("That key is gone.");
        if (chosen.InUse)
            return;
        db.SignInProviderKeys.RemoveRange(keys.Where(k => k.InUse));
        chosen.InUse = true;
        await db.SaveChangesAsync(ct);
        await scope.ServiceProvider.GetRequiredService<PortalAuditTrail>()
            .RecordAsync(actor, PortalAuditActions.SignInProviderKeyInUse, null, $"Key {chosen.KeyId} is the key in use; the one before it was deleted.");
        await settings.ReloadAsync(ct);
    }

    /// <summary>Deletes a key. The key in use stays while the provider is on and signed in to with it.</summary>
    public async Task RemoveKeyAsync(ClaimsPrincipal admin, int id, CancellationToken ct = default)
    {
        var actor = await DemandAdminAsync(admin);
        DemandChangeable();

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var key = await db.SignInProviderKeys.SingleOrDefaultAsync(k => k.Id == id, ct);
        if (key is null)
            return;
        if (key.InUse && await db.SignInProviderSettings.AnyAsync(s => s.Enabled && !s.PublicClient, ct))
            throw new SignInProviderException("People sign in with this key. Put another key in use, or switch the provider off, before deleting it.");
        db.SignInProviderKeys.Remove(key);
        await db.SaveChangesAsync(ct);
        await scope.ServiceProvider.GetRequiredService<PortalAuditTrail>()
            .RecordAsync(actor, PortalAuditActions.SignInProviderKeyRemoved, null, $"Key {key.KeyId} deleted.");
        await settings.ReloadAsync(ct);
    }

    /// <summary>The discovery document of whatever provider is at <paramref name="address"/>.</summary>
    private async Task<(OpenIdConnectConfiguration? Found, string? Problem)> FetchAsync(string address, CancellationToken ct)
    {
        var issuer = address;
        HttpClient? ownWire = null;
        try
        {
            // The wait is on the task: the fetch itself does not stop when asked to, and a provider that cannot
            // be reached would otherwise hold the page for as long as the connection attempt lasts.
            return (await new ConfigurationManager<OpenIdConnectConfiguration>(
                issuer.TrimEnd('/') + "/.well-known/openid-configuration",
                new OpenIdConnectConfigurationRetriever(),
                new HttpDocumentRetriever(SignInWire() ?? (ownWire = new HttpClient(OutboundFetch.CreateHandler(configuration)))) { RequireHttps = true }).GetConfigurationAsync(ct).WaitAsync(ProviderWait, ct), null);
        }
        catch (TimeoutException)
        {
            logger.LogWarning("The sign-in provider at {Issuer} did not answer within {Seconds} seconds", issuer, ProviderWait.TotalSeconds);
            return (null, $"This portal could not reach {issuer} within {ProviderWait.TotalSeconds:0} seconds. " +
                "If the address opens in your browser, the portal's own network has no way out to it: that is for whoever runs this deployment.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "The sign-in provider at {Issuer} gave no discovery document", issuer);
            return (null, ProviderSignIn.RefusedAddress(ex, issuer) ?? $"No OpenID Connect provider answers at {issuer}.");
        }
        finally
        {
            ownWire?.Dispose();
        }
    }

    /// <summary>
    /// The wire the sign-in handler itself reaches the provider over, so a check sees what a sign-in will. Null when
    /// the settings in force do not add up, which is what the admin is here to put right.
    /// </summary>
    private HttpClient? SignInWire()
    {
        try
        {
            return signIn.Get(ProviderSignIn.Scheme).Backchannel;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static string CleanIssuer(string? entered)
    {
        var issuer = entered?.Trim() ?? "";
        if (!Uri.TryCreate(issuer, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || uri.Query.Length > 0 || uri.Fragment.Length > 0)
            throw new SignInProviderException("Enter the provider's issuer: an https address, such as https://accounts.example.org/.");
        if (issuer.Length > 128)
            throw new SignInProviderException("The issuer can be up to 128 characters.");
        return issuer;
    }

    private static Task<bool> IsLinkedAsync(PortalDbContext db, ClaimsPrincipal admin, string issuer, CancellationToken ct)
    {
        var me = admin.FindFirstValue(ClaimTypes.NameIdentifier);
        return db.UserLogins.AnyAsync(login => login.UserId == me && login.LoginProvider == issuer, ct);
    }

    private void DemandChangeable()
    {
        if (settings.SetByDeployment)
            throw new SignInProviderException("The sign-in provider is set in this deployment's settings (Auth:Provider) and is changed there.");
    }

    private const string OnlyAdmin = "Only portal admins set up the sign-in provider.";

    /// <summary>Before a change: the role is read from the database now (<see cref="StaffAuthority"/>).</summary>
    private async Task<string> DemandAdminAsync(ClaimsPrincipal admin) => (await authority.DemandAdminAsync(admin, OnlyAdmin)).Name;

    /// <summary>Before showing something: the session decides.</summary>
    private static void DemandAdmin(ClaimsPrincipal admin) => StaffAuthority.DemandAdminSession(admin, OnlyAdmin);
}
