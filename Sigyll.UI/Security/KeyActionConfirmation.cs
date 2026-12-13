#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Components;
using Sigyll.Common.Security;

namespace Sigyll.UI.Security;

/// <summary>
/// Asks before a page starts exporting or destroying a private key: if the operator hasn't confirmed it's them in the
/// last few minutes (<see cref="RecentVerification"/>), it sends them to the confirm page straight away, coming back to
/// a page that can pick up where they were, rather than letting the service refuse halfway through.
/// The services still check; this only makes the way there smooth.
/// </summary>
public sealed class KeyActionConfirmation(IOperatorContext operatorContext, NavigationManager navigation)
{
    public async Task<bool> IsConfirmedAsync() =>
        RecentVerification.IsRecent(await operatorContext.GetCurrentAsync(), DateTimeOffset.UtcNow);

    /// <summary>
    /// True if the operator confirmed recently. Otherwise sends them to the confirm page, to come back to
    /// <paramref name="returnUrl"/> (this page if null), and returns false: the caller stops there.
    /// </summary>
    public async Task<bool> EnsureAsync(string? returnUrl = null)
    {
        if (await IsConfirmedAsync())
            return true;
        navigation.NavigateTo(
            RecentVerification.ConfirmUrl(returnUrl ?? "/" + navigation.ToBaseRelativePath(navigation.Uri)), forceLoad: true);
        return false;
    }
}
