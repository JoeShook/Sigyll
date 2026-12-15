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
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Data;

/// <summary>
/// EF Core context for the certificate request portal: ASP.NET Core Identity (users, roles,
/// passkeys) plus the portal's own request/RA-workflow entities. Lives in its own PostgreSQL
/// schema <c>portal</c>, fully separate from the CA core's <c>sigil</c> schema (true RA/CA split).
/// </summary>
public class PortalDbContext(DbContextOptions<PortalDbContext> options) : IdentityDbContext<PortalUser>(options), IDataProtectionKeyContext
{
    public const string Schema = "portal";

    /// <summary>The keys that protect sign-in cookies and anti-forgery tokens, kept so they outlive a restart.</summary>
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();

    public DbSet<Organization> Organizations => Set<Organization>();
    public DbSet<OrganizationMembership> OrganizationMemberships => Set<OrganizationMembership>();
    public DbSet<CertificateRequest> CertificateRequests => Set<CertificateRequest>();
    public DbSet<RequestEvent> RequestEvents => Set<RequestEvent>();
    public DbSet<DomainValidationChallenge> DomainValidationChallenges => Set<DomainValidationChallenge>();
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();
    public DbSet<OrganizationExchangePurpose> OrganizationExchangePurposes => Set<OrganizationExchangePurpose>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        builder.HasDefaultSchema(Schema);
        base.OnModelCreating(builder);

        builder.Entity<OrganizationExchangePurpose>(e =>
        {
            e.HasOne(x => x.Organization)
                .WithMany(o => o.ExchangePurposes)
                .HasForeignKey(x => x.OrganizationId)
                .OnDelete(DeleteBehavior.Cascade);
            e.HasIndex(x => new { x.OrganizationId, x.Code }).IsUnique();
            e.Property(x => x.Code).HasMaxLength(64).IsRequired();
            e.Property(x => x.ApprovedBy).HasMaxLength(256).IsRequired();
        });

        builder.Entity<OrganizationMembership>(e =>
        {
            e.HasOne(m => m.Organization)
                .WithMany(o => o.Memberships)
                .HasForeignKey(m => m.OrganizationId)
                .OnDelete(DeleteBehavior.Cascade);
            e.HasIndex(m => new { m.OrganizationId, m.UserId }).IsUnique();
            e.HasIndex(m => m.UserId);
        });

        builder.Entity<CertificateRequest>(e =>
        {
            e.HasIndex(r => r.RequesterId);
            e.HasIndex(r => r.Status);
        });

        builder.Entity<RequestEvent>(e =>
        {
            e.HasOne(ev => ev.Request)
                .WithMany(r => r.Events)
                .HasForeignKey(ev => ev.RequestId)
                .OnDelete(DeleteBehavior.Cascade);
            e.HasIndex(ev => ev.RequestId);
        });

        builder.Entity<DomainValidationChallenge>(e =>
        {
            e.HasOne(c => c.Request)
                .WithMany(r => r.Challenges)
                .HasForeignKey(c => c.RequestId)
                .OnDelete(DeleteBehavior.Cascade);
            e.HasIndex(c => c.RequestId);
            e.HasIndex(c => c.Token);
        });

        // Append-only; the database refuses updates and deletes and stamps OccurredAt (V3__audit_trail.sql).
        builder.Entity<AuditEvent>(e =>
        {
            e.HasKey(ev => ev.Id);
            e.HasIndex(ev => ev.OccurredAt);
            e.HasIndex(ev => ev.Account);
            e.Property(ev => ev.Actor).HasMaxLength(256).IsRequired();
            e.Property(ev => ev.Action).HasMaxLength(64).IsRequired();
            e.Property(ev => ev.Account).HasMaxLength(256);
        });
    }
}
