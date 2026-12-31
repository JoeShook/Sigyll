
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Components.Account;
using Sigyll.Data;

namespace Sigyll.Services;

/// <summary>
/// What an Admin does to operator accounts: creating them, their roles, their password, and a second factor or lockout
/// they can't get past. Each demands <see cref="Permission.Administer"/> and is recorded in the audit trail.
/// </summary>
/// <remarks>
/// KeyCustodian, the only role that exports private keys, takes two Admins. Whoever sets an account's sign-in can sign
/// in as it, so that Admin can't also grant it KeyCustodian, and an account that holds the role loses it when an Admin
/// sets its password or resets its second factor. The two must also be independent: an Admin who makes a second Admin
/// account can act as both, so a grant is refused when one Admin is behind the granting account and the receiving one.
/// <see cref="OperatorCredentialSetter"/> holds who is behind an account.
/// </remarks>
public class OperatorAccountService
{
    private readonly UserManager<SigyllUser> _users;
    private readonly SigyllAuthDbContext _db;
    private readonly AuditTrail _audit;
    private readonly IOperatorContext _operator;

    public OperatorAccountService(UserManager<SigyllUser> users, SigyllAuthDbContext db, AuditTrail audit,
        IOperatorContext operatorContext)
    {
        _users = users;
        _db = db;
        _audit = audit;
        _operator = operatorContext;
    }

    /// <summary>Creates an operator. Never with KeyCustodian: another Admin grants that afterwards.</summary>
    public async Task<IdentityResult> CreateAsync(string email, string? displayName, string password,
        IReadOnlyCollection<string> roles)
    {
        var actor = await _operator.DemandAsync(Permission.Administer);
        if (UnknownRole(roles) is { } unknown)
            return unknown;
        if (roles.Contains(SigyllRoles.KeyCustodian))
            return Refused("A new operator can't be created with KeyCustodian. Create the account, then ask another Admin to grant it.");

        var user = new SigyllUser
        {
            UserName = email.Trim(),
            Email = email.Trim(),
            EmailConfirmed = true,
            DisplayName = string.IsNullOrWhiteSpace(displayName) ? null : displayName.Trim(),
        };
        var result = await InTransactionAsync(async () =>
        {
            var admin = await AdminAsync(actor);
            Check(await _users.CreateAsync(user, password));
            Check(await _users.AddToRolesAsync(user, roles.Distinct()));
            await NoteCredentialsSetAsync(user, admin, replacesEarlier: true);
        });
        if (result.Succeeded)
            await _audit.RecordAsync(actor, AuditActions.OperatorCreated, Target(user), $"Roles: {List(roles)}.");
        return result;
    }

    /// <summary>
    /// Makes <paramref name="roles"/> the operator's roles. Nobody changes their own. <paramref name="rolesShown"/> are
    /// the roles the Admin was looking at: if they have changed since, saving is refused, or it would grant back a role
    /// the operator has just lost.
    /// </summary>
    public async Task<IdentityResult> SetRolesAsync(string userId, IReadOnlyCollection<string> roles,
        IReadOnlyCollection<string> rolesShown)
    {
        var actor = await _operator.DemandAsync(Permission.Administer);
        if (UnknownRole(roles) is { } unknown)
            return unknown;

        SigyllUser? user = null;
        string? refusedGrant = null;
        string[] granted = [], removed = [];
        var result = await InTransactionAsync(async () =>
        {
            var admin = await AdminAsync(actor);
            user = await OperatorAsync(userId);
            if (user.Id == admin.Id)
                throw new RefusedException(Refused("Another Admin must change your roles."));

            var current = await _users.GetRolesAsync(user);
            if (!current.ToHashSet().SetEquals(rolesShown))
                throw new RefusedException(Refused($"The roles of '{Name(user)}' have changed since you opened them. Open them again."));
            removed = [.. current.Except(roles)];
            granted = [.. roles.Distinct().Except(current)];
            if (granted.Contains(SigyllRoles.KeyCustodian) && await WhyNotGrantKeyCustodianAsync(admin, user) is { } reason)
            {
                refusedGrant = reason;
                throw new RefusedException(Refused(reason));
            }

            if (removed.Length > 0)
                Check(await _users.RemoveFromRolesAsync(user, removed));
            if (granted.Length > 0)
                Check(await _users.AddToRolesAsync(user, granted));
            // Rotate the security stamp so the operator's open sessions pick up the change.
            Check(await _users.UpdateSecurityStampAsync(user));
        });

        if (result.Succeeded)
            await _audit.RecordAsync(actor, AuditActions.OperatorRolesChanged, Target(user!),
                $"Granted: {List(granted)}; removed: {List(removed)}.");
        else if (refusedGrant != null)
            await _audit.RecordAsync(actor, AuditActions.OperatorRolesChanged, Target(user!),
                $"KeyCustodian refused: {refusedGrant}", succeeded: false);
        return result;
    }

    /// <summary>
    /// Sets an operator's password. If it is someone else's and they hold KeyCustodian, they lose it: whoever knows
    /// the password could otherwise export keys as them.
    /// </summary>
    public async Task<IdentityResult> SetPasswordAsync(string userId, string password)
    {
        var actor = await _operator.DemandAsync(Permission.Administer);

        SigyllUser? user = null;
        var lostKeyCustodian = false;
        var result = await InTransactionAsync(async () =>
        {
            var admin = await AdminAsync(actor);
            user = await OperatorAsync(userId);
            Check(await _users.ResetPasswordAsync(user, await _users.GeneratePasswordResetTokenAsync(user), password));
            if (user.Id == admin.Id)
                return;
            lostKeyCustodian = await RemoveKeyCustodianAsync(user);
            // An Admin who knew only the old password is out, unless they could have left a passkey behind.
            await NoteCredentialsSetAsync(user, admin, replacesEarlier: (await _users.GetPasskeysAsync(user)).Count == 0);
        });
        if (result.Succeeded)
            await _audit.RecordAsync(actor, AuditActions.OperatorPasswordSet, Target(user!),
                lostKeyCustodian ? "Set by an Admin; KeyCustodian removed." : "Set by an Admin.");
        return result;
    }

    public async Task UnlockAsync(SigyllUser user)
    {
        var actor = await _operator.DemandAsync(Permission.Administer);
        await _users.SetLockoutEndDateAsync(user, null);
        await _users.ResetAccessFailedCountAsync(user);
        await _audit.RecordAsync(actor, AuditActions.OperatorUnlocked, Target(user), "Lockout ended by an Admin.");
    }

    /// <summary>
    /// For an operator who lost their authenticator or passkeys: removes both, with the recovery codes that go with the
    /// authenticator, and ends their sessions, so they set up a new factor at next sign-in. Setting up the authenticator
    /// again issues new codes only when none are left, so old ones would otherwise keep working. An operator who holds
    /// KeyCustodian loses it.
    /// </summary>
    public async Task<IdentityResult> ResetSecondFactorAsync(string userId)
    {
        var actor = await _operator.DemandAsync(Permission.Administer);

        SigyllUser? user = null;
        var lostKeyCustodian = false;
        var removed = new List<string>();
        var result = await InTransactionAsync(async () =>
        {
            var admin = await AdminAsync(actor);
            user = await OperatorAsync(userId);
            if (user.Id == admin.Id)
                throw new RefusedException(Refused("Another Admin must reset your second factor."));

            if (await _users.GetTwoFactorEnabledAsync(user))
                removed.Add("authenticator app");
            var recoveryCodes = await OperatorMfa.TurnOffAuthenticatorAsync(_users, user);
            if (recoveryCodes > 0)
                removed.Add(recoveryCodes == 1 ? "1 recovery code" : $"{recoveryCodes} recovery codes");
            Check(await _users.ResetAuthenticatorKeyAsync(user));
            var passkeys = await _users.GetPasskeysAsync(user);
            foreach (var passkey in passkeys)
                Check(await _users.RemovePasskeyAsync(user, passkey.CredentialId));
            if (passkeys.Count > 0) removed.Add(passkeys.Count == 1 ? "1 passkey" : $"{passkeys.Count} passkeys");

            lostKeyCustodian = await RemoveKeyCustodianAsync(user);
            // The password is as it was, so an Admin who set it may still know it.
            await NoteCredentialsSetAsync(user, admin, replacesEarlier: false);
            // A new security stamp ends the operator's open sessions.
            Check(await _users.UpdateSecurityStampAsync(user));
        });
        if (result.Succeeded)
            await _audit.RecordAsync(actor, AuditActions.OperatorSecondFactorReset, Target(user!),
                $"Removed: {(removed.Count > 0 ? string.Join(", ", removed) : "nothing")}; sessions ended." +
                (lostKeyCustodian ? " KeyCustodian removed." : ""));
        return result;
    }

    /// <summary>Why <paramref name="admin"/> may not grant <paramref name="user"/> KeyCustodian; null if they may.</summary>
    private async Task<string?> WhyNotGrantKeyCustodianAsync(SigyllUser admin, SigyllUser user)
    {
        var behindUser = await SettersAsync(user.Id);
        if (behindUser.Any(s => s.AdminId == admin.Id))
            return $"You created '{Name(user)}', set its password or reset its second factor, so another Admin must grant it KeyCustodian.";

        var adminSide = Independent(await SettersAsync(admin.Id)).Append(admin.Id);
        var userSide = Independent(behindUser).Append(user.Id);
        var shared = adminSide.Intersect(userSide).ToList();
        if (shared.Count == 0)
            return null;

        var names = await _db.Users.Where(u => shared.Contains(u.Id)).OrderBy(u => u.Email).Select(u => u.Email).ToListAsync();
        var who = names.Count > 0 ? string.Join(", ", names.Select(n => $"'{n}'")) : "an operator who has since been deleted";
        return $"This would be one Admin's decision: the sign-in of your account and of '{Name(user)}' both go back to {who}. " +
               "An Admin whose own sign-in does not must grant KeyCustodian.";

        // An Admin who already held KeyCustodian had nothing to gain by making an account to grant it with.
        static IEnumerable<string> Independent(IEnumerable<OperatorCredentialSetter> setters) =>
            setters.Where(s => !s.HeldKeyCustodian).Select(s => s.AdminId);
    }

    /// <summary>
    /// Notes that <paramref name="admin"/> can sign in as <paramref name="user"/>, and so can the Admins behind
    /// <paramref name="admin"/> at this moment. Copied rather than looked up later: what happens to that Admin's
    /// account afterwards changes nothing about who could have used it now.
    /// </summary>
    private async Task NoteCredentialsSetAsync(SigyllUser user, SigyllUser admin, bool replacesEarlier)
    {
        var heldKeyCustodian = await _users.IsInRoleAsync(admin, SigyllRoles.KeyCustodian);
        var setters = new Dictionary<string, bool> { [admin.Id] = heldKeyCustodian };
        if (!heldKeyCustodian)
        {
            foreach (var behind in (await SettersAsync(admin.Id)).Where(s => !s.HeldKeyCustodian && s.AdminId != user.Id))
                setters.TryAdd(behind.AdminId, false);
        }

        var rows = await _db.OperatorCredentialSetters.Where(s => s.UserId == user.Id).ToListAsync();
        if (replacesEarlier)
            _db.RemoveRange(rows.Where(r => !setters.ContainsKey(r.AdminId)));
        foreach (var (adminId, held) in setters)
        {
            var row = rows.FirstOrDefault(r => r.AdminId == adminId);
            if (row == null)
                _db.Add(row = new OperatorCredentialSetter { UserId = user.Id, AdminId = adminId });
            row.HeldKeyCustodian = held;
            row.SetAt = DateTimeOffset.UtcNow;
        }
        await _db.SaveChangesAsync();
    }

    private Task<List<OperatorCredentialSetter>> SettersAsync(string userId) =>
        _db.OperatorCredentialSetters.AsNoTracking().Where(s => s.UserId == userId).ToListAsync();

    private async Task<bool> RemoveKeyCustodianAsync(SigyllUser user)
    {
        if (!await _users.IsInRoleAsync(user, SigyllRoles.KeyCustodian))
            return false;
        Check(await _users.RemoveFromRoleAsync(user, SigyllRoles.KeyCustodian));
        return true;
    }

    /// <summary>The acting Admin's own account, by id. Work with no account behind it can't manage operators.</summary>
    private async Task<SigyllUser> AdminAsync(OperatorIdentity actor)
    {
        var admin = actor.AccountId == null ? null : await _users.FindByIdAsync(actor.AccountId);
        if (admin == null || !await _users.IsInRoleAsync(admin, SigyllRoles.Admin))
            throw new OperatorAccessDeniedException(actor.Name, [Permission.Administer]);
        return admin;
    }

    private async Task<SigyllUser> OperatorAsync(string userId)
    {
        var user = await _users.FindByIdAsync(userId)
            ?? throw new RefusedException(Refused("This operator no longer exists."));
        if (await BootstrapSetup.StateAsync(_users, user) != null)
            throw new RefusedException(Refused("The setup account can't be changed; it can only be deleted."));
        return user;
    }

    /// <summary>
    /// All of <paramref name="work"/> or none of it. Accounts are read again first: an open page's context still holds
    /// them as they were when it loaded. Two Admins changing one account at the same moment can't both succeed, because
    /// each write checks the account is as it was read (Identity's concurrency stamp).
    /// </summary>
    private async Task<IdentityResult> InTransactionAsync(Func<Task> work)
    {
        _db.ChangeTracker.Clear();
        try
        {
            await using var transaction = await _db.Database.BeginTransactionAsync();
            await work();
            await transaction.CommitAsync();
            return IdentityResult.Success;
        }
        catch (RefusedException refused)
        {
            return refused.Result;
        }
        finally
        {
            _db.ChangeTracker.Clear();
        }
    }

    private static void Check(IdentityResult result)
    {
        if (!result.Succeeded)
            throw new RefusedException(result);
    }

    private static IdentityResult? UnknownRole(IEnumerable<string> roles) =>
        roles.Except(SigyllRoles.All).FirstOrDefault() is { } unknown ? Refused($"There is no role '{unknown}'.") : null;

    private static IdentityResult Refused(string reason) =>
        IdentityResult.Failed(new IdentityError { Code = "OperatorAccount", Description = reason });

    private static string List(IReadOnlyCollection<string> roles) =>
        roles.Count > 0 ? string.Join(", ", roles.Order()) : "none";

    private static string Name(SigyllUser user) => user.Email ?? user.UserName ?? user.Id;

    private static AuditTarget Target(SigyllUser user) => AuditTarget.Operator(Name(user));

    /// <summary>Ends the transaction without keeping anything; the caller gets the result.</summary>
    private sealed class RefusedException(IdentityResult result) : Exception
    {
        public IdentityResult Result { get; } = result;
    }
}
