#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services.Acme;

/// <summary>
/// Anti-replay nonces (RFC 8555 section 6.5). Each is random, kept in the database until it is used or expires, and
/// accepted once: using it deletes the row, so two requests with the same nonce cannot both succeed, on one
/// instance or several.
/// </summary>
public sealed class AcmeNonceService(DbContextOptions<PortalDbContext> dbOptions, IOptionsMonitor<AcmeOptions> options)
{
    /// <summary>Creates and stores a new nonce.</summary>
    public async Task<string> IssueAsync(CancellationToken ct = default)
    {
        var bytes = RandomNumberGenerator.GetBytes(24);
        var nonce = AcmeBase64Url.Encode(bytes);
        await using var db = new PortalDbContext(dbOptions);
        db.AcmeNonces.Add(new AcmeNonce
        {
            Value = nonce,
            ExpiresAt = DateTime.UtcNow.AddMinutes(Math.Max(1, options.CurrentValue.NonceLifetimeMinutes)),
        });
        await db.SaveChangesAsync(ct);

        // About one request in fifty clears out nonces that were never used.
        if (bytes[0] < 5)
        {
            var now = DateTime.UtcNow;
            await db.AcmeNonces.Where(n => n.ExpiresAt < now).ExecuteDeleteAsync(ct);
        }
        return nonce;
    }

    /// <summary>Uses up a nonce. False when it was never issued, has expired, or was already used.</summary>
    public async Task<bool> ConsumeAsync(string? nonce, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(nonce) || nonce.Length > 64)
            return false;
        var now = DateTime.UtcNow;
        await using var db = new PortalDbContext(dbOptions);
        return await db.AcmeNonces.Where(n => n.Value == nonce && n.ExpiresAt > now).ExecuteDeleteAsync(ct) == 1;
    }
}
