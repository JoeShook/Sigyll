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

/// <summary>What asks the operator to confirm it's them on the page they are on (<c>ConfirmItsYou</c>, in the layout).</summary>
public interface IKeyConfirmationPrompt
{
    /// <summary>Asks, and returns true once the operator has confirmed; false if they cancelled.</summary>
    Task<bool> AskAsync();
}

/// <summary>
/// Asks before a page starts exporting or destroying a private key: if the operator hasn't confirmed it's them in the
/// last few minutes (<see cref="RecentVerification"/>), it asks for their passkey or authenticator code there and
/// then, over whatever they have open, and the action carries on with everything they had entered. A page with no
/// prompt (one outside the layout) sends them to the confirm page instead, to come back afterwards.
/// The services still check; this only makes the way there smooth.
/// </summary>
public sealed class KeyActionConfirmation(IOperatorContext operatorContext, NavigationManager navigation)
{
    private IKeyConfirmationPrompt? _prompt;

    /// <summary>The layout's prompt registers itself here while it is on the page.</summary>
    public void Attach(IKeyConfirmationPrompt prompt) => _prompt = prompt;

    public void Detach(IKeyConfirmationPrompt prompt)
    {
        if (ReferenceEquals(_prompt, prompt)) _prompt = null;
    }

    public async Task<bool> IsConfirmedAsync() =>
        RecentVerification.IsRecent(await operatorContext.GetCurrentAsync(), DateTimeOffset.UtcNow);

    /// <summary>
    /// True if the operator confirmed recently, or does so now when asked: the caller carries on. False if they
    /// cancelled, or had to be sent to the confirm page (to come back to <paramref name="returnUrl"/>, this page
    /// if null): the caller stops there.
    /// </summary>
    public async Task<bool> EnsureAsync(string? returnUrl = null)
    {
        if (await IsConfirmedAsync())
            return true;
        if (_prompt != null)
            return await _prompt.AskAsync() && await IsConfirmedAsync();
        navigation.NavigateTo(
            RecentVerification.ConfirmUrl(returnUrl ?? "/" + navigation.ToBaseRelativePath(navigation.Uri)), forceLoad: true);
        return false;
    }
}
