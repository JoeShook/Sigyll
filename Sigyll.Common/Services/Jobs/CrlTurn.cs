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

    /// <summary>How long to wait for another instance: signing remotely and publishing may take a while. Less than the
    /// portal waits for an answer (100 seconds), so that it is told the revocation stands and the CRL does not.</summary>
    internal static TimeSpan OtherInstance { get; set; } = TimeSpan.FromSeconds(60);

    private static readonly ConcurrentDictionary<int, SemaphoreSlim> InProcess = new();

    private readonly SigyllDbContext _db;
    private readonly int _caId;
    private readonly SemaphoreSlim _semaphore;
    private bool _asked;

    private CrlTurn(SigyllDbContext db, int caId, SemaphoreSlim semaphore)
    {
        _db = db;
        _caId = caId;
        _semaphore = semaphore;
    }

    /// <summary>Waits for the turn. Dispose it before <paramref name="db"/>.</summary>
    /// <exception cref="TimeoutException">Another Sigyll instance kept the turn too long.</exception>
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
                // Before the answer: a wait that is cancelled as the lock is given would leave it on the pooled connection.
                turn._asked = true;
                try
                {
                    await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_lock({LockClass}, {caId})", ct);
                }
                finally
                {
                    db.Database.SetCommandTimeout(timeout);
                }
            }
            return turn;
        }
        catch (Exception ex)
        {
            await turn.DisposeAsync();
            // The provider gives a command that took too long as a TimeoutException inside its own, and EF may wrap that.
            for (var inner = ex.InnerException; inner != null; inner = inner.InnerException)
                if (inner is TimeoutException)
                    throw new TimeoutException("Another Sigyll instance is still making a CRL for this CA. Try again shortly.", ex);
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            // A broken connection has released the lock already; giving up one that was never given does nothing.
            if (_asked && _db.Database.GetDbConnection().State == System.Data.ConnectionState.Open)
                await _db.Database.ExecuteSqlAsync($"SELECT pg_advisory_unlock({LockClass}, {_caId})", CancellationToken.None);
        }
        finally
        {
            _semaphore.Release();
        }
    }
}
