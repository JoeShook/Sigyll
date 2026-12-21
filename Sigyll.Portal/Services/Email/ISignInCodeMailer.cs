#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Portal.Data;

namespace Sigyll.Portal.Services.Email;

/// <summary>
/// Mails a sign-in code. Registered only when the portal has a mail server (<see cref="PortalEmailOptions"/>), so
/// its absence means emailed codes are not on offer.
/// </summary>
public interface ISignInCodeMailer
{
    /// <summary>Whether the mail server took the message.</summary>
    Task<bool> SendSignInCodeAsync(PortalUser user, string email, string code);
}
