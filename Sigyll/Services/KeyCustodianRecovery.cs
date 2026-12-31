#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion


using Microsoft.AspNetCore.Identity;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Data;

namespace Sigyll.Services;

/// <summary>
/// The way back for an install where nobody holds KeyCustodian and no two independent Admins are left to grant it:
/// whoever controls the deployment names an Admin in <see cref="EmailSetting"/> and restarts Sigyll. Nothing an Admin
/// does in the app can set this off, unlike a grant tied to an address that is always configured, such as the
/// bootstrap account's.
/// </summary>
public static class KeyCustodianRecovery
{
    public const string EmailSetting = "Auth:KeyCustodianRecovery:Email";

    public static async Task RunAsync(UserManager<SigyllUser> users, AuditTrail audit, IConfiguration configuration, ILogger logger)
    {
        var email = configuration[EmailSetting];
        if (string.IsNullOrWhiteSpace(email))
            return;

        // While it stays set, resetting that Admin's sign-in and restarting would hand the role straight back.
        logger.LogWarning("{Setting} is set. Remove it once an operator holds KeyCustodian.", EmailSetting);

        if ((await users.GetUsersInRoleAsync(SigyllRoles.KeyCustodian)).Count > 0)
            return;
        var admin = await users.FindByEmailAsync(email);
        if (admin is null || !await users.IsInRoleAsync(admin, SigyllRoles.Admin))
        {
            logger.LogError("KeyCustodian was not granted: '{Email}' in {Setting} is not an Admin.", email, EmailSetting);
            return;
        }

        var result = await users.AddToRoleAsync(admin, SigyllRoles.KeyCustodian);
        if (!result.Succeeded)
        {
            logger.LogError("Failed to grant KeyCustodian to '{Email}': {Errors}", email,
                string.Join("; ", result.Errors.Select(e => e.Description)));
            return;
        }
        // The operator's open sessions pick up the role.
        await users.UpdateSecurityStampAsync(admin);
        await audit.RecordAsync(OperatorIdentity.System("deployment configuration"), AuditActions.OperatorRolesChanged,
            AuditTarget.Operator(email), $"Granted: {SigyllRoles.KeyCustodian}, because nobody held it and {EmailSetting} names this Admin.");
        logger.LogWarning("No operator held KeyCustodian; granted it to '{Email}'.", email);
    }
}
