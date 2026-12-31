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
using Sigyll.Portal.Data;
using Sigyll.ServiceDefaults;

namespace Sigyll.Portal.Components.Account;

/// <summary>Portal accounts' authenticator codes, each accepted once (<see cref="PortalUser.LastAuthenticatorStep"/>).</summary>
public sealed class PortalAuthenticatorTokenProvider(PortalDbContext db) : SingleUseAuthenticatorTokenProvider<PortalUser>
{
    protected override async Task<bool> TryUseStepAsync(PortalUser user, long step) =>
        await db.Users
            .Where(u => u.Id == user.Id && (u.LastAuthenticatorStep == null || u.LastAuthenticatorStep < step))
            .ExecuteUpdateAsync(set => set.SetProperty(u => u.LastAuthenticatorStep, step)) == 1;
}
