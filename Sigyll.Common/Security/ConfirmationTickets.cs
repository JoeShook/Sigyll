#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Security;

/// <summary>
/// Lets an open page learn that its operator confirmed it's them (<see cref="RecentVerification"/>) without the
/// page being loaded again. The page makes a one-time ticket (<see cref="NewTicket"/>) and gives it to the browser;
/// the browser sends it with the passkey or authenticator code; the host records the confirmation against the
/// ticket; the page collects it once with <see cref="RedeemAsync"/>. Only the page that made the ticket learns of
/// the confirmation, so another copy of the same session gains nothing from it.
/// </summary>
public interface IConfirmationTickets
{
    /// <summary>
    /// When <paramref name="account"/> confirmed against <paramref name="ticket"/>, if they did within
    /// <see cref="RecentVerification.Window"/>; null otherwise. A ticket answers once.
    /// </summary>
    Task<DateTimeOffset?> RedeemAsync(string ticket, string account);
}

public static class ConfirmationTicket
{
    /// <summary>A new ticket: 256 random bits, as 43 URL-safe characters.</summary>
    public static string NewTicket() =>
        Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Whether <paramref name="ticket"/> has the shape <see cref="NewTicket"/> makes.</summary>
    public static bool IsWellFormed(string? ticket) =>
        ticket is { Length: 43 } && ticket.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    /// <summary>What is stored in place of the ticket.</summary>
    public static string Hash(string ticket) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(ticket)));
}
