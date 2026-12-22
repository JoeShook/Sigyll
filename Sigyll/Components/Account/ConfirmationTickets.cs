#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Security;
using Sigyll.Data;

namespace Sigyll.Components.Account;

/// <summary>
/// <see cref="IConfirmationTickets"/> over the database, so the page and the request that confirms may be served
/// by different instances. Each call uses its own database context: an open page lives far longer than one.
/// </summary>
public sealed class ConfirmationTickets(IServiceScopeFactory scopes) : IConfirmationTickets
{
    /// <summary>Records that <paramref name="account"/> confirmed against <paramref name="ticket"/> just now.</summary>
    public async Task RecordAsync(string ticket, string account)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SigyllAuthDbContext>();
        var now = DateTimeOffset.UtcNow;
        var hash = ConfirmationTicket.Hash(ticket);

        // Sweep what no page came back for, and a ticket being used a second time.
        var stale = now - RecentVerification.Window;
        await db.OperatorConfirmations.Where(c => c.ConfirmedAt < stale || c.TicketHash == hash).ExecuteDeleteAsync();
        db.OperatorConfirmations.Add(new OperatorConfirmationRecord { TicketHash = hash, Account = account, ConfirmedAt = now });
        await db.SaveChangesAsync();
    }

    public async Task<DateTimeOffset?> RedeemAsync(string ticket, string account)
    {
        if (!ConfirmationTicket.IsWellFormed(ticket)) return null;

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SigyllAuthDbContext>();
        var hash = ConfirmationTicket.Hash(ticket);
        var record = await db.OperatorConfirmations.AsNoTracking().SingleOrDefaultAsync(c => c.TicketHash == hash);
        if (record == null) return null;

        // Once only: whoever deletes the row has it.
        if (await db.OperatorConfirmations.Where(c => c.TicketHash == hash).ExecuteDeleteAsync() == 0) return null;
        if (!string.Equals(record.Account, account, StringComparison.Ordinal)) return null;
        return DateTimeOffset.UtcNow - record.ConfirmedAt <= RecentVerification.Window ? record.ConfirmedAt : null;
    }
}
