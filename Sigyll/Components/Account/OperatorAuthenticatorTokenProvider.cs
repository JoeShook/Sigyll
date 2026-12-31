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
using Sigyll.Data;
using Sigyll.ServiceDefaults;

namespace Sigyll.Components.Account;

/// <summary>Operators' authenticator codes, each accepted once (<see cref="SigyllUser.LastAuthenticatorStep"/>).</summary>
public sealed class OperatorAuthenticatorTokenProvider(SigyllAuthDbContext db) : SingleUseAuthenticatorTokenProvider<SigyllUser>
{
    protected override async Task<bool> TryUseStepAsync(SigyllUser user, long step) =>
        await db.Users
            .Where(u => u.Id == user.Id && (u.LastAuthenticatorStep == null || u.LastAuthenticatorStep < step))
            .ExecuteUpdateAsync(set => set.SetProperty(u => u.LastAuthenticatorStep, step)) == 1;
}
