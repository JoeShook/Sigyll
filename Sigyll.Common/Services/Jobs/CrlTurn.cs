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

namespace Sigyll.Common.Services.Jobs;

/// <summary>
/// The turn to work on one CA's CRL, held until disposed. Calls in this process wait on a semaphore, without a
/// database connection; on PostgreSQL the one whose turn it is then takes a session advisory lock on its context's
/// connection, which other Sigyll instances wait for.
/// </summary>
internal sealed class CrlTurn : IAsyncDisposable
{
    /// <summary>First half of the lock's two-part key ("CRL" in ASCII); the CA's id is the second.</summary>
    private const int LockClass = 0x43524C;

    /// <summary>How long to wait for another instance: signing remotely and publishing may take a while.</summary>
    private static readonly TimeSpan OtherInstance = TimeSpan.FromMinutes(2);

    private static readonly ConcurrentDictionary<int, SemaphoreSlim> InProcess = new();

    private readonly SigyllDbContext _db;
    private readonly int _caId;
    private readonly SemaphoreSlim _semaphore;
    private bool _locked;

    private CrlTurn(SigyllDbContext db, int caId, SemaphoreSlim semaphore)
    {
        _db = db;
        _caId = caId;
        _semaphore = semaphore;
    }

    /// <summary>Waits for the turn. Dispose it before <paramref name="db"/>.</summary>
    public static async Task<CrlTurn> TakeAsync(SigyllDbContext db, int caId, CancellationToken ct)
    {
        var semaphore = InProcess.GetOrAdd(caId, _ => new SemaphoreSlim(1, 1));
        await semaphore.WaitAsync(ct);
        var turn = new CrlTurn(db, caId, semaphore);
        try
        {
            if (db.Database.IsNpgsql())
            {
                await db.Database.OpenConnectionAsync(ct);
                var timeout = db.Database.GetCommandTimeout();
                db.Database.SetCommandTimeout(OtherInstance);
                await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_lock({LockClass}, {caId})", ct);
                db.Database.SetCommandTimeout(timeout);
                turn._locked = true;
            }
            return turn;
        }
        catch
        {
            await turn.DisposeAsync();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            // A broken connection has released the lock already.
            if (_locked && _db.Database.GetDbConnection().State == System.Data.ConnectionState.Open)
                await _db.Database.ExecuteSqlAsync($"SELECT pg_advisory_unlock({LockClass}, {_caId})", CancellationToken.None);
        }
        finally
        {
            _semaphore.Release();
        }
    }
}
