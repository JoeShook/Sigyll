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
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services.Staff;

namespace Sigyll.Portal.Services.Acme;

/// <summary>A new external account credential. <see cref="MacKey"/> is shown once and cannot be read back.</summary>
/// <param name="KeyId">The key identifier (certbot's <c>--eab-kid</c>).</param>
/// <param name="MacKey">The MAC key, base64url (certbot's <c>--eab-hmac-key</c>).</param>
/// <param name="ExpiresAt">When an unbound credential stops working (UTC).</param>
public sealed record AcmeExternalAccountCredential(string KeyId, string MacKey, DateTime ExpiresAt);

/// <summary>
/// External Account Binding credentials (RFC 8555 section 7.3.4). RA staff create one for a portal account they
/// have vetted; the account holder gives it to an ACME client, which uses it once to bind a new ACME account. From
/// then on that ACME account orders certificates as the portal account, without anyone signing in.
/// </summary>
public class AcmeExternalAccountService(
    PortalDbContext db,
    IDataProtectionProvider dataProtection,
    PortalAuditTrail audit,
    StaffAuthority authority,
    IOptionsMonitor<AcmeOptions> options,
    ILogger<AcmeExternalAccountService> logger)
{
    private const string Purpose = "Sigyll.Portal.Acme.ExternalAccountKey.v1";
    private static readonly string[] MacAlgorithms = ["HS256", "HS384", "HS512"];

    /// <summary>
    /// Creates a credential for the portal account <paramref name="userId"/>, acting for
    /// <paramref name="organizationId"/> when given. Only RA staff and portal admins may call this. The MAC key is
    /// returned once; what is stored is encrypted with the portal's data protection keys and is erased when the
    /// credential is bound or revoked.
    /// </summary>
    public async Task<AcmeExternalAccountCredential> CreateAsync(
        ClaimsPrincipal actor, string userId, int? organizationId = null, TimeSpan? lifetime = null,
        CancellationToken ct = default)
    {
        var actorName = await DemandStaffAsync(actor);

        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, ct)
            ?? throw new InvalidOperationException("The portal account does not exist.");
        if (!user.EmailConfirmed)
            throw new InvalidOperationException("The portal account has not confirmed its email address.");

        if (organizationId is { } orgId)
        {
            var org = await db.Organizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == orgId, ct)
                ?? throw new InvalidOperationException($"Organization {orgId} not found.");
            if (!org.Enabled)
                throw new InvalidOperationException($"Organization '{org.Name}' is disabled.");
            if (!await db.OrganizationMemberships.AnyAsync(m => m.OrganizationId == orgId && m.UserId == userId, ct))
                throw new InvalidOperationException($"The portal account is not a member of '{org.Name}'.");
        }

        var validFor = lifetime ?? TimeSpan.FromDays(Math.Max(1, options.CurrentValue.ExternalAccountKeyLifetimeDays));
        if (validFor <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(lifetime), "The lifetime must be positive.");

        var keyId = AcmeBase64Url.Encode(RandomNumberGenerator.GetBytes(16));
        var macKey = RandomNumberGenerator.GetBytes(32);
        try
        {
            var row = new AcmeExternalAccountKey
            {
                KeyId = keyId,
                ProtectedMacKey = Convert.ToBase64String(Protector(keyId).Protect(macKey)),
                UserId = userId,
                OrganizationId = organizationId,
                CreatedBy = actorName,
                CreatedAt = DateTime.UtcNow,
                ExpiresAt = DateTime.UtcNow.Add(validFor),
            };
            db.AcmeExternalAccountKeys.Add(row);
            await db.SaveChangesAsync(ct);
            await audit.RecordAsync(actorName, PortalAuditActions.AcmeExternalAccountKeyCreated, user.Email,
                $"ACME external account key {keyId} created"
                + (organizationId is null ? "" : $" for organization {organizationId}")
                + $"; it can be bound until {row.ExpiresAt:u}.");
            return new AcmeExternalAccountCredential(keyId, AcmeBase64Url.Encode(macKey), row.ExpiresAt);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    /// <summary>
    /// Revokes a credential: it can no longer be bound, and an ACME account already bound with it can no longer
    /// order or finalize. False when there is no such credential or it was already revoked.
    /// </summary>
    public async Task<bool> RevokeAsync(ClaimsPrincipal actor, string keyId, CancellationToken ct = default)
    {
        var actorName = await DemandStaffAsync(actor);
        var now = DateTime.UtcNow;
        var changed = await db.AcmeExternalAccountKeys
            .Where(k => k.KeyId == keyId && k.RevokedAt == null)
            .ExecuteUpdateAsync(set => set
                .SetProperty(k => k.RevokedAt, now)
                .SetProperty(k => k.ProtectedMacKey, (string?)null), ct);
        if (changed == 0)
            return false;
        await audit.RecordAsync(actorName, PortalAuditActions.AcmeExternalAccountKeyRevoked, null,
            $"ACME external account key {keyId} revoked.");
        return true;
    }

    /// <summary>
    /// Checks the <c>externalAccountBinding</c> of a newAccount request: a JWS over the account key, made with a
    /// credential's MAC key, naming the newAccount URL. Returns the credential. Every failure to match a usable
    /// credential gives the same answer, so the response does not say which key identifiers exist.
    /// </summary>
    public async Task<AcmeExternalAccountKey> VerifyBindingAsync(
        JsonElement binding, AcmeJwk accountKey, string newAccountUrl, CancellationToken ct = default)
    {
        var jws = AcmeJws.Parse(binding);
        var alg = jws.HeaderText("alg");
        if (alg is null || !MacAlgorithms.Contains(alg))
            throw new AcmeProblemException("badSignatureAlgorithm",
                "The external account binding must be signed with HS256, HS384 or HS512.");
        if (jws.Header.TryGetProperty("nonce", out _))
            throw AcmeProblem.Malformed("The external account binding must not carry a nonce.");
        if (!string.Equals(jws.HeaderText("url"), newAccountUrl, StringComparison.Ordinal))
            throw AcmeProblem.Malformed("The external account binding's url must be the newAccount URL.");
        var keyId = jws.HeaderText("kid");
        if (string.IsNullOrEmpty(keyId))
            throw AcmeProblem.Malformed("The external account binding has no kid.");

        // The payload is the account key itself: the same key that signed the outer request.
        AcmeJwk boundKey;
        try
        {
            boundKey = AcmeJwk.Parse(JsonSerializer.Deserialize<JsonElement>(jws.Payload));
        }
        catch (Exception ex) when (ex is JsonException or AcmeProblemException)
        {
            throw AcmeProblem.Malformed("The external account binding's payload is not the account key.");
        }
        if (boundKey.Thumbprint != accountKey.Thumbprint)
            throw AcmeProblem.Malformed("The external account binding's payload is not the key that signed the request.");

        var refused = AcmeProblem.Unauthorized("The external account binding was not accepted: the key identifier is "
            + "unknown, expired, revoked or already used, or the MAC does not verify.");
        var now = DateTime.UtcNow;
        var credential = keyId.Length > 64 ? null : await db.AcmeExternalAccountKeys.AsNoTracking()
            .FirstOrDefaultAsync(k => k.KeyId == keyId, ct);
        if (credential is null || credential.ProtectedMacKey is null || credential.BoundAt is not null
            || credential.RevokedAt is not null || credential.ExpiresAt <= now)
            throw refused;

        byte[] macKey;
        try
        {
            macKey = Protector(credential.KeyId).Unprotect(Convert.FromBase64String(credential.ProtectedMacKey));
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            // Nothing sent so far proves the client holds the key, so it is not told that the key exists.
            logger.LogError(ex, "The MAC key of ACME external account key {KeyId} could not be read, so nothing can be bound with it. "
                + "Create another for the portal account", credential.KeyId);
            throw refused;
        }

        try
        {
            var expected = alg switch
            {
                "HS384" => HMACSHA384.HashData(macKey, jws.SigningInput),
                "HS512" => HMACSHA512.HashData(macKey, jws.SigningInput),
                _ => HMACSHA256.HashData(macKey, jws.SigningInput),
            };
            if (!CryptographicOperations.FixedTimeEquals(expected, jws.Signature))
                throw refused;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(macKey);
        }
        return credential;
    }

    private IDataProtector Protector(string keyId) => dataProtection.CreateProtector(Purpose, keyId);

    private const string OnlyStaff = "Only RA staff and portal admins manage ACME external account keys.";

    /// <summary>Before a change: the role is read from the database now (<see cref="StaffAuthority"/>).</summary>
    private async Task<string> DemandStaffAsync(ClaimsPrincipal actor) => (await authority.DemandStaffAsync(actor, OnlyStaff)).Name;
}
