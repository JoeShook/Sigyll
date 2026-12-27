#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Contracts;

namespace Sigyll.Common.Services;

/// <summary>A key that can't be registered as it is; the message says what to change.</summary>
public sealed class RaCallerKeyException(string message) : Exception(message);

/// <summary>
/// The keys the portal may sign its calls to the RA API with, as an Admin keeps them: registering the public
/// half of one, and revoking one. Checking a call against them is <see cref="RaCallAuthenticator"/>. Every change
/// is in the audit trail.
/// </summary>
public sealed class RaCallerKeyService(
    IDbContextFactory<SigyllDbContext> dbFactory, IOperatorContext operatorContext, AuditTrail? audit = null, TimeProvider? time = null,
    RaCallerSettings? settings = null)
{
    public const int MaxNameLength = 100;

    /// <summary>
    /// The longest a registered key may still have to run. The portal makes its keys for a year; the day over
    /// allows for the two clocks.
    /// </summary>
    public static readonly TimeSpan LongestLifetime = TimeSpan.FromDays(366);

    private readonly AuditTrail _audit = audit ?? new AuditTrail(dbFactory, operatorContext);
    private readonly TimeProvider _time = time ?? TimeProvider.System;

    /// <summary>Every registered key: those that stand first, newest first, then the revoked.</summary>
    public async Task<List<RaCallerKey>> GetAllAsync(CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.Administer);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.RaCallerKeys.AsNoTracking()
            .OrderBy(k => k.RevokedAt != null).ThenByDescending(k => k.CreatedAt).ToListAsync(ct);
    }

    /// <summary>
    /// Registers the public half of a key from what was pasted: a certificate the key signed itself, a JSON Web
    /// Key or a public key (<see cref="RaCallKey.Parse"/>). The key must say when it expires, and that must be
    /// within <see cref="LongestLifetime"/>.
    /// </summary>
    /// <exception cref="RaCallerKeyException">It can't be registered as it is; the message says what to change.</exception>
    public async Task<RaCallerKey> RegisterAsync(string? name, string? pasted, CancellationToken ct = default)
    {
        var identity = await operatorContext.DemandAsync(Permission.Administer);

        var called = name?.Trim() ?? "";
        if (called.Length is 0 or > MaxNameLength)
            throw new RaCallerKeyException($"Give the key a name, up to {MaxNameLength} characters: the portal it belongs to.");

        RaCallKey key;
        try
        {
            key = RaCallKey.Parse(pasted);
        }
        catch (FormatException ex)
        {
            throw new RaCallerKeyException(ex.Message);
        }

        // A key that could never sign a call that is taken is not registered: the list of algorithms, then this machine.
        if (settings?.Refuses(key.Algorithm) is { } refused)
            throw new RaCallerKeyException($"That is an {key.Algorithm} key. {refused}");
        if (RaCallAlgorithms.Unavailable(key.Algorithm) is { } unavailable)
            throw new RaCallerKeyException($"That is an {key.Algorithm} key, and this CA could not check a call signed with it. {unavailable}");

        var now = _time.GetUtcNow().UtcDateTime;
        if (key.ExpiresAt is not { } expires)
            throw new RaCallerKeyException(
                "That key does not say when it expires. Paste the certificate or the JSON Web Key from the portal's CA connection page; both carry the date.");
        if (expires <= now)
            throw new RaCallerKeyException($"That key expired on {expires:d MMM yyyy}. Make a new key in the portal and paste that one.");
        if (expires - now > LongestLifetime)
            throw new RaCallerKeyException($"That key runs until {expires:d MMM yyyy}. A key is taken for a year at most.");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        if (await db.RaCallerKeys.AsNoTracking().FirstOrDefaultAsync(k => k.KeyId == key.KeyId, ct) is { } known)
            throw new RaCallerKeyException(known.RevokedAt is null
                ? $"That key is already registered, as '{known.Name}'."
                : $"That key was registered as '{known.Name}' and revoked. A revoked key is not taken back: make a new one in the portal.");

        var entity = new RaCallerKey
        {
            Name = called,
            KeyId = key.KeyId,
            PublicKeyPem = key.PublicKeyPem,
            Algorithm = key.Algorithm,
            CreatedBy = identity.Name,
            CreatedAt = now,
            ExpiresAt = expires,
        };
        db.RaCallerKeys.Add(entity);
        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(identity, AuditActions.RaCallerKeyRegistered, Target(entity),
            $"Key {entity.KeyId} ({entity.Algorithm}) registered from a {key.Form}, expiring {expires:u}. Calls to the RA API signed with it are now taken.", ct: ct);
        return entity;
    }

    /// <summary>Revokes a key: calls signed with it are refused from now on. It stays on record and is not taken back.</summary>
    public async Task RevokeAsync(int id, CancellationToken ct = default)
    {
        var identity = await operatorContext.DemandAsync(Permission.Administer);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var entity = await db.RaCallerKeys.FindAsync([id], ct) ?? throw new RaCallerKeyException("That key is gone.");
        if (entity.RevokedAt is not null)
            return;

        entity.RevokedAt = _time.GetUtcNow().UtcDateTime;
        entity.RevokedBy = identity.Name;
        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(identity, AuditActions.RaCallerKeyRevoked, Target(entity),
            $"Key {entity.KeyId} revoked. Calls to the RA API signed with it are refused.", ct: ct);
    }

    private static AuditTarget Target(RaCallerKey key) => new("RaCallerKey", key.Id, key.Name);
}
