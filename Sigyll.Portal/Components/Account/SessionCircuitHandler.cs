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
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server.Circuits;

namespace Sigyll.Portal.Components.Account;

/// <summary>
/// Holds an open page to its session. Whatever the person does on it (a click, input, navigation) is activity, unless
/// the session is over: then it is not carried out, and the browser is sent away. The same happens, without waiting for
/// a click, when <see cref="IdentityRevalidatingAuthenticationStateProvider"/> finds the session over.
/// </summary>
internal sealed class SessionCircuitHandler(
    CircuitSession session,
    AuthenticationStateProvider authentication,
    NavigationManager navigation) : CircuitHandler, IDisposable
{
    private bool _signedIn;
    private bool _over;

    public override async Task OnCircuitOpenedAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        // A visitor's page has no session to hold it to.
        _signedIn = (await authentication.GetAuthenticationStateAsync()).User.Identity?.IsAuthenticated == true;
        if (_signedIn)
            authentication.AuthenticationStateChanged += OnAuthenticationStateChanged;
    }

    public override Func<CircuitInboundActivityContext, Task> CreateInboundActivityHandler(
        Func<CircuitInboundActivityContext, Task> next) => async context =>
    {
        if (_signedIn)
        {
            if (_over)
                return;
            var user = (await authentication.GetAuthenticationStateAsync()).User;
            if (user.Identity?.IsAuthenticated != true || session.EndOf(user) is not null)
            {
                Leave();
                return;
            }
            session.Touch(user);
        }
        await next(context);
    };

    private async void OnAuthenticationStateChanged(Task<AuthenticationState> state)
    {
        try
        {
            if ((await state).User.Identity?.IsAuthenticated != true)
                Leave();
        }
        catch (Exception)
        {
            // The page is closing; its circuit does nothing more either way.
            _over = true;
        }
    }

    // The address that says a session has ended works out why from the cookie. It sends a session that is still good
    // back here: one active in another window, or one whose account changed a moment ago and is checked again.
    private void Leave()
    {
        if (_over)
            return;
        _over = true;
        var here = "/" + navigation.ToBaseRelativePath(navigation.Uri);
        navigation.NavigateTo($"{PortalSession.ExpiredPath}?returnUrl={Uri.EscapeDataString(here)}", forceLoad: true);
    }

    public void Dispose() => authentication.AuthenticationStateChanged -= OnAuthenticationStateChanged;
}
