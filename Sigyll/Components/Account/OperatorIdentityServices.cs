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
using Sigyll.Data;

namespace Sigyll.Components.Account;

/// <summary>
/// Operator accounts: Identity over <see cref="SigyllAuthDbContext"/> with passkeys, the sign-in cookies, lockout and
/// session limits (<c>Auth:Session</c>), the password step of sign-in, and the audit of every sign-in
/// (<see cref="OperatorSignInManager"/>). The host registers the database contexts and the audit trail; the tests
/// register the same services over in-memory ones.
/// </summary>
public static class OperatorIdentityServices
{
    public static IServiceCollection AddOperatorIdentity(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddAuthentication(options =>
            {
                options.DefaultScheme = IdentityConstants.ApplicationScheme;
                options.DefaultSignInScheme = IdentityConstants.ExternalScheme;
            })
            .AddIdentityCookies();
        // Lockout, idle timeout and maximum session length (Auth:Session).
        services.AddOperatorSession(configuration);

        services.AddIdentityCore<SigyllUser>(options =>
            {
                // Operator accounts are created by an Admin — no self-registration, no email loop.
                options.SignIn.RequireConfirmedAccount = false;
                // Required for the AspNetUserPasskeys store (.NET 10 passkeys).
                options.Stores.SchemaVersion = IdentitySchemaVersions.Version3;
            })
            .AddRoles<IdentityRole>()
            .AddEntityFrameworkStores<SigyllAuthDbContext>()
            // Operators' own changes to their sign-in security go to the audit trail.
            .AddUserManager<OperatorUserManager>()
            .AddSignInManager<OperatorSignInManager>()
            .AddDefaultTokenProviders()
            // In place of Identity's own, which takes the same code again while its time lasts.
            .AddTokenProvider<OperatorAuthenticatorTokenProvider>(TokenOptions.DefaultAuthenticatorProvider);

        // Pin the passkey Relying Party ID explicitly. A CA must not infer the RP ID from the
        // host header (credential-scoping risk).
        services.Configure<IdentityPasskeyOptions>(options =>
        {
            options.ServerDomain = configuration["Auth:Passkey:ServerDomain"];

            // A passkey is a second factor only if the authenticator checked the operator (PIN, master password,
            // fingerprint) as it signed. Required, so a passkey used without that check, such as from an already
            // unlocked password manager or a security key with no PIN, is refused. Identity's default today; set
            // here so it can't change underneath. Applies to adding a passkey and to signing in with one.
            options.UserVerificationRequirement = "required";
        });

        services.AddScoped<OperatorSignIn>();
        services.AddScoped<OperatorConfirmation>();
        services.AddSingleton<ConfirmationTickets>();
        services.AddSingleton<Sigyll.Common.Security.IConfirmationTickets>(sp => sp.GetRequiredService<ConfirmationTickets>());
        return services;
    }
}
