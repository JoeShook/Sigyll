#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Sigyll.Common.Security;
using Sigyll.Data;

namespace Sigyll.Components.Account;

/// <summary>
/// Confirming it's you from the page you are on (<see cref="RecentVerification"/>), for the prompt an interactive
/// page shows before a key action. The same checks, audit and lockout as the confirm page
/// (<see cref="OperatorConfirmation"/>), and the same stamp on the session cookie, so downloads see it; in
/// addition the confirmation is recorded against the page's ticket (<see cref="ConfirmationTickets"/>), since an
/// open page can't see its cookie change.
/// </summary>
public static class ConfirmInPlaceEndpoints
{
    public const string Path = "/Account/ConfirmInPlace";

    /// <summary>What the prompt needs before it asks: how this operator confirms, and the anti-forgery token to send back.</summary>
    public sealed record Start(string Method, string? Account, string HeaderName, string? Token);

    public sealed record Attempt(string? Ticket, string? CredentialJson, string? Code);

    public sealed record Outcome(bool Succeeded, string? Error = null, bool LockedOut = false);

    public static void MapConfirmInPlaceEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet(Path, async (
            HttpContext http,
            [FromServices] UserManager<SigyllUser> users,
            [FromServices] OperatorConfirmation confirmation,
            [FromServices] IAntiforgery antiforgery) =>
        {
            var user = await users.GetUserAsync(http.User);
            if (user == null) return Results.Unauthorized();

            var method = await confirmation.UsesPasskeyAsync(user) ? "passkey"
                : await users.GetTwoFactorEnabledAsync(user) ? "code"
                : "none";
            var tokens = antiforgery.GetAndStoreTokens(http);
            http.Response.Headers.CacheControl = "no-store";
            return Results.Json(new Start(method, user.UserName, tokens.HeaderName ?? "RequestVerificationToken", tokens.RequestToken));
        }).RequireAuthorization();

        endpoints.MapPost(Path, async (
            HttpContext http,
            [FromBody] Attempt attempt,
            [FromServices] UserManager<SigyllUser> users,
            [FromServices] SignInManager<SigyllUser> signIn,
            [FromServices] OperatorConfirmation confirmation,
            [FromServices] ConfirmationTickets tickets,
            [FromServices] IAntiforgery antiforgery) =>
        {
            if (!await antiforgery.IsRequestValidAsync(http)) return Results.BadRequest();

            var user = await users.GetUserAsync(http.User);
            if (user == null) return Results.Unauthorized();
            if (!ConfirmationTicket.IsWellFormed(attempt.Ticket)) return Results.BadRequest();

            ConfirmationResult result;
            if (!string.IsNullOrEmpty(attempt.CredentialJson))
                result = await confirmation.PasskeyAsync(http, user, attempt.CredentialJson);
            else if (!string.IsNullOrWhiteSpace(attempt.Code))
                result = await confirmation.AuthenticatorCodeAsync(http, user, attempt.Code);
            else
                return Results.BadRequest();

            if (result.Succeeded)
                await tickets.RecordAsync(attempt.Ticket!, http.User.Identity?.Name ?? "");
            else if (result.LockedOut)
                await signIn.SignOutAsync();

            http.Response.Headers.CacheControl = "no-store";
            return Results.Json(new Outcome(result.Succeeded, result.Error, result.LockedOut));
        }).RequireAuthorization();
    }
}
