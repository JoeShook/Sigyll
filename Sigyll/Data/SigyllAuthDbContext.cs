#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;

namespace Sigyll.Data;

/// <summary>
/// Identity store for CA operator accounts. Shares the <c>sigil</c> schema with
/// <c>SigyllDbContext</c> but is a separate context, keeping authentication concerns out of the
/// PKI data model. Its tables are created by Flyway (dist/AlloyDB/sigil).
/// </summary>
public class SigyllAuthDbContext(DbContextOptions<SigyllAuthDbContext> options)
    : IdentityDbContext<SigyllUser>(options), IDataProtectionKeyContext
{
    public const string Schema = "sigil";

    /// <summary>The keys that protect sign-in cookies and anti-forgery tokens, kept so they outlive a restart.</summary>
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();

    /// <summary>Confirmations made from an open page and not yet collected by it (<c>ConfirmationTickets</c>).</summary>
    public DbSet<OperatorConfirmationRecord> OperatorConfirmations => Set<OperatorConfirmationRecord>();

    /// <summary>The Admins who could sign in as an account, for <c>OperatorAccountService</c>.</summary>
    public DbSet<OperatorCredentialSetter> OperatorCredentialSetters => Set<OperatorCredentialSetter>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        builder.HasDefaultSchema(Schema);
        base.OnModelCreating(builder);

        // Identity saves the whole account, as it was read, on every change to it. That must not put back an earlier
        // step and make a used code usable again.
        builder.Entity<SigyllUser>().Property(u => u.LastAuthenticatorStep)
            .Metadata.SetAfterSaveBehavior(PropertySaveBehavior.Ignore);

        builder.Entity<OperatorCredentialSetter>()
            .HasOne<SigyllUser>().WithMany().HasForeignKey(s => s.UserId).OnDelete(DeleteBehavior.Cascade);

        // Sign-in for apps: the four OpenIddict tables, in this schema (V15__app_sign_in.sql).
        builder.UseOpenIddict();
    }
}
