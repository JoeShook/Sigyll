#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Data;
using Sigyll.Common.Security;
using Sigyll.Contracts;

namespace Sigyll.Common.Services;

/// <summary>A caller key named in the deployment's settings (<c>Ra:CallerKeys</c>) in place of the database.</summary>
public sealed class RaConfiguredCallerKey
{
    public string? Name { get; set; }

    /// <summary>The public half, in any form <see cref="RaCallKey.Parse"/> reads.</summary>
    public string? PublicKey { get; set; }
}

/// <summary>How the CA takes signed calls to the RA API, from the deployment's settings.</summary>
/// <param name="Audience">Who a call token must be made out to.</param>
/// <param name="ConfiguredKeys">Keys the settings name, taken beside the registered ones.</param>
/// <param name="SharedKeyAccepted">Whether the shared key of earlier releases is still taken as well.</param>
public sealed record RaCallerSettings(string Audience, IReadOnlyList<RaCallerSettings.ConfiguredKey> ConfiguredKeys, bool SharedKeyAccepted)
{
    public sealed record ConfiguredKey(string Name, RaCallKey Key);

    /// <summary>
    /// The signature algorithms a call token is taken with (<c>Ra:CallAlgorithms</c>). A token signed any other
    /// way is refused whatever its key, and a key of any other algorithm is not registered. Taking an algorithm
    /// off the list ends its use without a change to the code.
    /// </summary>
    public IReadOnlyList<string> AllowedAlgorithms { get; init; } = RaCallAlgorithms.DefaultAllowed;

    /// <summary>Why a key of this algorithm is not taken here; null when it is.</summary>
    public string? Refuses(string algorithm) =>
        AllowedAlgorithms.Contains(algorithm)
            ? null
            : $"This CA takes calls signed with {string.Join(" or ", AllowedAlgorithms)}, not {algorithm} (Ra:CallAlgorithms).";

    /// <summary>Reads the keys the settings name. A key that does not read stops the app from starting, with the reason.</summary>
    /// <param name="algorithms">The algorithms taken; unset or empty gives <see cref="RaCallAlgorithms.DefaultAllowed"/>.</param>
    public static RaCallerSettings From(
        string? audience, IEnumerable<RaConfiguredCallerKey>? keys, bool sharedKeyAccepted, IEnumerable<string?>? algorithms = null)
    {
        IReadOnlyList<string> allowed;
        try
        {
            allowed = RaCallAlgorithms.Read(algorithms);
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException($"Ra:CallAlgorithms does not read. {ex.Message}");
        }
        var read = new List<ConfiguredKey>();
        foreach (var (configured, index) in (keys ?? []).Select((k, i) => (k, i)))
        {
            if (string.IsNullOrWhiteSpace(configured.PublicKey))
                continue;
            try
            {
                read.Add(new ConfiguredKey(
                    string.IsNullOrWhiteSpace(configured.Name) ? $"Ra:CallerKeys:{index}" : configured.Name.Trim(),
                    RaCallKey.Parse(configured.PublicKey)));
            }
            catch (FormatException ex)
            {
                throw new InvalidOperationException($"Ra:CallerKeys:{index}:PublicKey does not read as a key. {ex.Message}");
            }
        }
        if (read.FirstOrDefault(k => !allowed.Contains(k.Key.Algorithm)) is { } unlisted)
            throw new InvalidOperationException(
                $"The key '{unlisted.Name}' in Ra:CallerKeys is an {unlisted.Key.Algorithm} key, and Ra:CallAlgorithms takes only {string.Join(", ", allowed)}.");
        return new RaCallerSettings(string.IsNullOrWhiteSpace(audience) ? RaCallToken.DefaultAudience : audience.Trim(), read, sharedKeyAccepted)
        {
            AllowedAlgorithms = allowed,
        };
    }

    /// <summary>
    /// Whether the shared key of earlier releases is still taken: only while one is configured, and not when the
    /// settings ask for signed calls alone or for client certificates.
    /// </summary>
    public static bool TakesSharedKey(bool useMtls, bool signedCallsOnly, string? sharedKey) =>
        !useMtls && !signedCallsOnly && !string.IsNullOrEmpty(sharedKey);

    /// <summary>
    /// Decides whether a call gets in, and by what. A signed call the CA took gets in as one. Otherwise the shared
    /// key does, while it is still taken (<see cref="SharedKeyAccepted"/>) and the caller sent the right one.
    /// </summary>
    /// <param name="token">What <see cref="RaCallAuthenticator"/> made of the call's token; null when it carried none.</param>
    public RaCallAdmission Admit(RaCallerCheck? token, string? sharedKeyProvided, string? sharedKeyConfigured)
    {
        if (token is { Accepted: true })
            return new RaCallAdmission(true, RaCallToken.BySignedCall, null);
        if (SharedKeyAccepted && sharedKeyProvided is not null && RaApiKey.Matches(sharedKeyProvided, sharedKeyConfigured))
            return new RaCallAdmission(true, RaCallToken.BySharedKey, token?.Problem);
        return new RaCallAdmission(false, null, token?.Problem);
    }
}

/// <summary>Whether a call to the RA API gets in.</summary>
/// <param name="By"><see cref="RaCallToken.BySignedCall"/> or <see cref="RaCallToken.BySharedKey"/>; null when refused.</param>
/// <param name="TokenProblem">Why the call's token was not taken, when it carried one that was refused.</param>
public sealed record RaCallAdmission(bool Admitted, string? By, string? TokenProblem);

/// <summary>What the CA made of a signed call.</summary>
/// <param name="Problem">Why it was refused, for the CA's log.</param>
public sealed record RaCallerCheck(bool Accepted, string? CallerName, string? KeyId, string? Problem)
{
    public static RaCallerCheck Refused(string problem, string? keyId = null) => new(false, null, keyId, problem);
}

/// <summary>
/// Decides whether a call to the RA API was signed by a key the CA knows: one an Admin registered
/// (<see cref="RaCallerKeyService"/>) or one the deployment's settings name. The key must stand (not revoked, not
/// expired), the token must fit the request it came with, and its id must not have been taken before. The token's
/// algorithm must be one the CA takes (<see cref="RaCallerSettings.AllowedAlgorithms"/>) and the very one its key
/// was registered with.
/// </summary>
/// <remarks>
/// Token ids are remembered in this instance's memory for as long as the token could still be taken. Several
/// instances of the CA do not share that memory, so a token replayed at another instance within its minute, for
/// the same request and body, would be taken there.
/// </remarks>
[NoOperatorCheck("Decides who the caller of the RA API is; there is no operator yet. It reads public keys and notes when one was used.")]
public sealed class RaCallAuthenticator(IDbContextFactory<SigyllDbContext> dbFactory, RaCallerSettings settings, TimeProvider? time = null)
{
    /// <summary>How stale <see cref="Data.Entities.RaCallerKey.LastUsedAt"/> may get before a call writes it again.</summary>
    private static readonly TimeSpan LastUsedGrain = TimeSpan.FromMinutes(5);

    private readonly TimeProvider _time = time ?? TimeProvider.System;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _taken = new(StringComparer.Ordinal);

    /// <param name="bodyHash"><see cref="RaCallToken.HashBody"/> of the body as it arrived.</param>
    public async Task<RaCallerCheck> AuthenticateAsync(
        string token, string method, string pathAndQuery, string bodyHash, CancellationToken ct = default)
    {
        if (RaCallToken.HeaderOf(token) is not var (algorithm, keyId))
            return RaCallerCheck.Refused("it is not a call token");
        if (!settings.AllowedAlgorithms.Contains(algorithm))
            return RaCallerCheck.Refused($"it is signed with {algorithm}, which this CA does not take (Ra:CallAlgorithms)", keyId);

        var now = _time.GetUtcNow();
        string name;
        string publicKeyPem;
        string keyAlgorithm;
        int? registeredId = null;
        DateTime? lastUsed = null;
        if (settings.ConfiguredKeys.FirstOrDefault(k => k.Key.KeyId == keyId) is { } configured)
        {
            if (configured.Key.ExpiresAt <= now.UtcDateTime)
                return RaCallerCheck.Refused($"the key '{configured.Name}' from the settings expired at {configured.Key.ExpiresAt:u}", keyId);
            (name, publicKeyPem, keyAlgorithm) = (configured.Name, configured.Key.PublicKeyPem, configured.Key.Algorithm);
        }
        else
        {
            await using var db = await dbFactory.CreateDbContextAsync(ct);
            var registered = await db.RaCallerKeys.AsNoTracking().FirstOrDefaultAsync(k => k.KeyId == keyId, ct);
            if (registered is null)
                return RaCallerCheck.Refused("its key is not registered here", keyId);
            if (registered.RevokedAt is { } revoked)
                return RaCallerCheck.Refused($"the key '{registered.Name}' was revoked at {revoked:u}", keyId);
            if (registered.ExpiresAt <= now.UtcDateTime)
                return RaCallerCheck.Refused($"the key '{registered.Name}' expired at {registered.ExpiresAt:u}", keyId);
            (name, publicKeyPem, keyAlgorithm, registeredId, lastUsed) =
                (registered.Name, registered.PublicKeyPem, registered.Algorithm, registered.Id, registered.LastUsedAt);
        }

        if (keyAlgorithm != algorithm)
            return RaCallerCheck.Refused($"it says it is signed with {algorithm}, and the key '{name}' is an {keyAlgorithm} key", keyId);
        if (RaCallAlgorithms.Unavailable(algorithm) is { } unavailable)
            return RaCallerCheck.Refused($"the key '{name}' cannot be checked here. {unavailable}", keyId);

        using var key = RaCallSigningKey.OpenPublic(keyAlgorithm, publicKeyPem);
        var check = RaCallToken.Verify(token, key, settings.Audience, method, pathAndQuery, bodyHash, now);
        if (!check.Ok)
            return RaCallerCheck.Refused(check.Problem!, keyId);

        Forget(now);
        if (!_taken.TryAdd($"{keyId}.{check.TokenId}", check.ExpiresAt + RaCallToken.ClockSkew))
            return RaCallerCheck.Refused("it was used before", keyId);

        if (registeredId is { } id && (lastUsed is null || now.UtcDateTime - lastUsed.Value > LastUsedGrain))
        {
            await using var db = await dbFactory.CreateDbContextAsync(ct);
            if (await db.RaCallerKeys.FindAsync([id], ct) is { } row)
            {
                row.LastUsedAt = now.UtcDateTime;
                await db.SaveChangesAsync(ct);
            }
        }
        return new RaCallerCheck(true, name, keyId, null);
    }

    /// <summary>Drops the ids of tokens that could no longer be taken anyway.</summary>
    private void Forget(DateTimeOffset now)
    {
        if (_taken.Count < 256)
            return;
        foreach (var (id, until) in _taken)
            if (until < now)
                _taken.TryRemove(id, out _);
    }
}
