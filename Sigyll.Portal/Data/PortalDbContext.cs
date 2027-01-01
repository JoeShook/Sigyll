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
    public DbSet<OrganizationTrustDomain> OrganizationTrustDomains => Set<OrganizationTrustDomain>();
    public DbSet<OrganizationDomain> OrganizationDomains => Set<OrganizationDomain>();
    public DbSet<CertificateRequest> CertificateRequests => Set<CertificateRequest>();
    public DbSet<RequestEvent> RequestEvents => Set<RequestEvent>();
    public DbSet<DomainValidationChallenge> DomainValidationChallenges => Set<DomainValidationChallenge>();
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();
    public DbSet<OrganizationExchangePurpose> OrganizationExchangePurposes => Set<OrganizationExchangePurpose>();

    // The ACME server (V7__acme_server.sql).
    public DbSet<AcmeExternalAccountKey> AcmeExternalAccountKeys => Set<AcmeExternalAccountKey>();
    public DbSet<AcmeAccount> AcmeAccounts => Set<AcmeAccount>();
    public DbSet<AcmeOrder> AcmeOrders => Set<AcmeOrder>();
    public DbSet<AcmeAuthorization> AcmeAuthorizations => Set<AcmeAuthorization>();
    public DbSet<AcmeChallenge> AcmeChallenges => Set<AcmeChallenge>();
    public DbSet<AcmeNonce> AcmeNonces => Set<AcmeNonce>();

    // API access for apps (V8__api_access.sql).
    public DbSet<ApiClient> ApiClients => Set<ApiClient>();
    public DbSet<ApiClientKey> ApiClientKeys => Set<ApiClientKey>();
    public DbSet<ApiClientAssertion> ApiClientAssertions => Set<ApiClientAssertion>();
    public DbSet<ApiDpopProof> ApiDpopProofs => Set<ApiDpopProof>();

    // Certificates for API clients (V9__api_issuance.sql).
    public DbSet<ApiClientGrant> ApiClientGrants => Set<ApiClientGrant>();
    public DbSet<ApiCertificate> ApiCertificates => Set<ApiCertificate>();

    // Recipes for API clients: which a client may run, and each run (V16__api_recipes.sql).
    public DbSet<ApiClientRecipeGrant> ApiClientRecipeGrants => Set<ApiClientRecipeGrant>();
    public DbSet<ApiRecipeRun> ApiRecipeRuns => Set<ApiRecipeRun>();

    // The sign-in provider set up by a portal admin (V11__sign_in_provider.sql).
    public DbSet<SignInProviderSettings> SignInProviderSettings => Set<SignInProviderSettings>();
    public DbSet<SignInProviderKey> SignInProviderKeys => Set<SignInProviderKey>();
    public DbSet<CaCallKey> CaCallKeys => Set<CaCallKey>();

    /// <summary>What the CA is told of the organization with this id: its permanent id, or null when there is no such organization.</summary>
    public async Task<string?> OrganizationPublicIdAsync(int? organizationId, CancellationToken ct = default) =>
        organizationId is null ? null : await Organizations.Where(o => o.Id == organizationId).Select(o => o.PublicId).FirstOrDefaultAsync(ct);

    /// <summary>
    /// Who stands behind an order, for the CA to keep and show with the certificate: the account answerable for it
    /// (the person who made the request, or the owner of the app that ordered) and what the organization and the
    /// app are called now. The CA refers to each by its id; these names are only what to call them.
    /// </summary>
    public async Task<Sigyll.Contracts.OrderOrigin> OrderOriginAsync(
        string? accountId, int? organizationId, string? clientName, CancellationToken ct = default) => new()
        {
            RequesterId = string.IsNullOrEmpty(accountId) ? null : accountId,
            RequesterName = string.IsNullOrEmpty(accountId) ? null
                : await Users.Where(u => u.Id == accountId).Select(u => u.Email ?? u.UserName).FirstOrDefaultAsync(ct),
            OrganizationName = organizationId is null ? null
                : await Organizations.Where(o => o.Id == organizationId).Select(o => o.Name).FirstOrDefaultAsync(ct),
            ClientName = clientName,
        };

    protected override void OnModelCreating(ModelBuilder builder)
    {
        builder.HasDefaultSchema(Schema);
        base.OnModelCreating(builder);

        // Identity saves the whole account, as it was read, on every change to it. That must not put back an earlier
        // step and make a used code usable again.
        builder.Entity<PortalUser>().Property(u => u.LastAuthenticatorStep)
            .Metadata.SetAfterSaveBehavior(PropertySaveBehavior.Ignore);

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

        builder.Entity<OrganizationTrustDomain>(e =>
        {
            e.HasOne(x => x.Organization)
                .WithMany(o => o.TrustDomains)
                .HasForeignKey(x => x.OrganizationId)
                .OnDelete(DeleteBehavior.Cascade);
            e.HasIndex(x => new { x.OrganizationId, x.TrustDomainId }).IsUnique();
            e.Property(x => x.TrustDomainId).HasMaxLength(64);
            e.Property(x => x.TrustDomainName).HasMaxLength(256).IsRequired();
        });

        builder.Entity<OrganizationDomain>(e =>
        {
            e.HasOne(x => x.Organization)
                .WithMany(o => o.Domains)
                .HasForeignKey(x => x.OrganizationId)
                .OnDelete(DeleteBehavior.Cascade);
            e.HasIndex(x => new { x.OrganizationId, x.Domain }).IsUnique();
            e.Property(x => x.Domain).HasMaxLength(Services.DnsDomain.MaxLength).IsRequired();
            e.Property(x => x.AddedBy).HasMaxLength(256);
        });

        builder.Entity<CertificateRequest>(e =>
        {
            e.HasIndex(r => r.RequesterId);
            e.HasIndex(r => r.Status);
            e.Property(r => r.TrustDomainId).HasMaxLength(64);
            e.Property(r => r.ProfileId).HasMaxLength(64);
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
            e.Property(ev => ev.Id).UseIdentityAlwaysColumn();
            e.HasIndex(ev => ev.OccurredAt);
            e.HasIndex(ev => ev.Account);
            e.Property(ev => ev.Actor).HasMaxLength(256).IsRequired();
            e.Property(ev => ev.Action).HasMaxLength(64).IsRequired();
            e.Property(ev => ev.Account).HasMaxLength(256);
        });

        builder.Entity<AcmeExternalAccountKey>(e =>
        {
            e.HasIndex(k => k.KeyId).IsUnique();
            e.HasIndex(k => k.UserId);
            e.Property(k => k.KeyId).HasMaxLength(64).IsRequired();
            e.Property(k => k.UserId).IsRequired();
            e.Property(k => k.CreatedBy).HasMaxLength(256).IsRequired();
            e.HasOne<PortalUser>().WithMany().HasForeignKey(k => k.UserId).OnDelete(DeleteBehavior.Restrict);
            e.HasOne(k => k.Organization).WithMany().HasForeignKey(k => k.OrganizationId).OnDelete(DeleteBehavior.Restrict);
        });

        builder.Entity<AcmeAccount>(e =>
        {
            e.HasIndex(a => a.KeyThumbprint).IsUnique();
            e.HasIndex(a => a.ExternalAccountKeyId);
            e.Property(a => a.KeyThumbprint).HasMaxLength(64).IsRequired();
            e.Property(a => a.KeyJson).IsRequired();
            e.HasOne(a => a.ExternalAccountKey).WithMany().HasForeignKey(a => a.ExternalAccountKeyId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        builder.Entity<AcmeOrder>(e =>
        {
            e.HasIndex(o => new { o.AccountId, o.Status });
            e.Property(o => o.ProfileName).HasMaxLength(256).IsRequired();
            e.Property(o => o.TrustDomainName).HasMaxLength(256).IsRequired();
            e.Property(o => o.TrustDomainId).HasMaxLength(64);
            e.Property(o => o.ProfileId).HasMaxLength(64);
            e.Property(o => o.SerialNumber).HasMaxLength(128);
            e.HasOne(o => o.Account).WithMany().HasForeignKey(o => o.AccountId).OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<AcmeAuthorization>(e =>
        {
            e.HasIndex(a => a.OrderId);
            e.Property(a => a.Identifier).HasMaxLength(253).IsRequired();
            e.HasOne(a => a.Order).WithMany(o => o.Authorizations).HasForeignKey(a => a.OrderId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<AcmeChallenge>(e =>
        {
            e.HasIndex(c => c.AuthorizationId);
            e.Property(c => c.Type).HasMaxLength(32).IsRequired();
            e.Property(c => c.Token).HasMaxLength(64).IsRequired();
            e.HasOne(c => c.Authorization).WithMany(a => a.Challenges).HasForeignKey(c => c.AuthorizationId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // The token endpoint's own tables (OpenIddict), in this schema (V8__api_access.sql).
        builder.UseOpenIddict();

        builder.Entity<Organization>(e =>
        {
            e.HasIndex(o => o.PublicId).IsUnique();
            e.Property(o => o.PublicId).HasMaxLength(64).IsRequired()
                // Written once, when the row is made; an update leaves it out.
                .Metadata.SetAfterSaveBehavior(Microsoft.EntityFrameworkCore.Metadata.PropertySaveBehavior.Ignore);
        });

        builder.Entity<ApiClient>(e =>
        {
            e.HasIndex(c => c.ClientId).IsUnique();
            e.HasIndex(c => c.OwnerUserId);
            e.HasIndex(c => c.Status);
            e.Property(c => c.ClientId).HasMaxLength(64).IsRequired();
            e.Property(c => c.Name).HasMaxLength(100).IsRequired();
            e.Property(c => c.OwnerUserId).IsRequired();
            e.Property(c => c.DecidedBy).HasMaxLength(256);
            e.HasOne<PortalUser>().WithMany().HasForeignKey(c => c.OwnerUserId).OnDelete(DeleteBehavior.Restrict);
            e.HasOne(c => c.Organization).WithMany().HasForeignKey(c => c.OrganizationId).OnDelete(DeleteBehavior.SetNull);
            e.HasIndex(c => c.OrganizationId);
        });

        builder.Entity<ApiClientKey>(e =>
        {
            e.HasIndex(k => new { k.ApiClientId, k.Thumbprint }).IsUnique();
            e.Property(k => k.Thumbprint).HasMaxLength(64).IsRequired();
            e.Property(k => k.KeyId).HasMaxLength(128).IsRequired();
            e.Property(k => k.Kind).HasMaxLength(32).IsRequired();
            e.Property(k => k.KeyJson).IsRequired();
            e.HasOne(k => k.ApiClient).WithMany(c => c.Keys).HasForeignKey(k => k.ApiClientId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<ApiClientAssertion>(e =>
        {
            e.HasKey(a => new { a.ClientId, a.JtiHash });
            e.HasIndex(a => a.ExpiresAt);
            e.Property(a => a.ClientId).HasMaxLength(64);
            e.Property(a => a.JtiHash).HasMaxLength(64);
        });

        builder.Entity<SignInProviderSettings>(e =>
        {
            e.Property(s => s.Id).ValueGeneratedNever();
            e.Property(s => s.Issuer).HasMaxLength(128).IsRequired();
            e.Property(s => s.ClientId).HasMaxLength(200).IsRequired();
            e.Property(s => s.DisplayName).HasMaxLength(60).IsRequired();
            e.Property(s => s.SecondFactorAmr).HasMaxLength(500).IsRequired();
            e.Property(s => s.SecondFactorAcr).HasMaxLength(500).IsRequired();
            e.Property(s => s.UpdatedBy).HasMaxLength(256).IsRequired();
        });

        builder.Entity<SignInProviderKey>(e =>
        {
            e.HasIndex(k => k.KeyId).IsUnique();
            e.Property(k => k.KeyId).HasMaxLength(64).IsRequired();
            e.Property(k => k.Algorithm).HasMaxLength(16).IsRequired();
            e.Property(k => k.PublicJwk).IsRequired();
            e.Property(k => k.PublicPem).IsRequired();
            e.Property(k => k.ProtectedPrivateKey).IsRequired();
            e.Property(k => k.CreatedBy).HasMaxLength(256).IsRequired();
        });

        builder.Entity<CaCallKey>(e =>
        {
            e.HasIndex(k => k.KeyId).IsUnique();
            e.Property(k => k.Algorithm).HasMaxLength(16).IsRequired();
            e.Property(k => k.KeyId).HasMaxLength(64).IsRequired();
            e.Property(k => k.PublicJwk).IsRequired();
            e.Property(k => k.PublicPem).IsRequired();
            e.Property(k => k.ProtectedPrivateKey).IsRequired();
            e.Property(k => k.CreatedBy).HasMaxLength(256).IsRequired();
        });

        builder.Entity<ApiDpopProof>(e =>
        {
            e.HasKey(p => p.ProofHash);
            e.HasIndex(p => p.ExpiresAt);
            e.Property(p => p.ProofHash).HasMaxLength(64);
        });

        builder.Entity<ApiClientGrant>(e =>
        {
            e.HasIndex(g => new { g.ApiClientId, g.TrustDomainId, g.ProfileId }).IsUnique();
            e.Property(g => g.TrustDomainId).HasMaxLength(64);
            e.Property(g => g.ProfileId).HasMaxLength(64);
            e.Property(g => g.TrustDomainName).HasMaxLength(200).IsRequired();
            e.Property(g => g.ProfileName).HasMaxLength(200).IsRequired();
            e.Property(g => g.GrantedBy).HasMaxLength(256).IsRequired();
            e.HasOne(g => g.ApiClient).WithMany(c => c.Grants).HasForeignKey(g => g.ApiClientId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<ApiClientRecipeGrant>(e =>
        {
            e.HasIndex(g => new { g.ApiClientId, g.TrustDomainId, g.RecipeId }).IsUnique();
            e.Property(g => g.TrustDomainId).HasMaxLength(64);
            e.Property(g => g.RecipeId).HasMaxLength(64);
            e.Property(g => g.TrustDomainName).HasMaxLength(200).IsRequired();
            e.Property(g => g.RecipeName).HasMaxLength(200).IsRequired();
            e.Property(g => g.GrantedBy).HasMaxLength(256).IsRequired();
            e.HasOne(g => g.ApiClient).WithMany(c => c.RecipeGrants).HasForeignKey(g => g.ApiClientId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<ApiRecipeRun>(e =>
        {
            e.HasIndex(r => new { r.ApiClientId, r.CreatedAt });
            e.HasIndex(r => new { r.ApiClientId, r.IdempotencyKey }).IsUnique().HasFilter("\"IdempotencyKey\" IS NOT NULL");
            e.Property(r => r.TrustDomainId).HasMaxLength(64);
            e.Property(r => r.RecipeId).HasMaxLength(64);
            e.Property(r => r.TrustDomainName).HasMaxLength(200).IsRequired();
            e.Property(r => r.RecipeName).HasMaxLength(200).IsRequired();
            e.Property(r => r.Requester).HasMaxLength(256);
            e.Property(r => r.IdempotencyKey).HasMaxLength(128);
            e.Property(r => r.RequestHash).HasMaxLength(64);
            e.HasOne(r => r.ApiClient).WithMany().HasForeignKey(r => r.ApiClientId).OnDelete(DeleteBehavior.Restrict);
        });

        builder.Entity<ApiCertificate>(e =>
        {
            e.HasIndex(c => c.RecipeRunId).HasFilter("\"RecipeRunId\" IS NOT NULL");
            e.Property(c => c.RecipeEntryId).HasMaxLength(64);
            e.Property(c => c.RecipeLabel).HasMaxLength(64);
            e.Property(c => c.RecipeFault).HasMaxLength(32);
            e.Property(c => c.RecipeFingerprint).HasMaxLength(64);
            e.Property(c => c.ReplacesSerialNumber).HasMaxLength(64);
            e.HasOne(c => c.RecipeRun).WithMany(r => r.Certificates).HasForeignKey(c => c.RecipeRunId)
                .OnDelete(DeleteBehavior.Restrict);
            e.HasIndex(c => new { c.ApiClientId, c.CreatedAt });
            e.HasIndex(c => c.SerialNumber).IsUnique().HasFilter("\"SerialNumber\" IS NOT NULL");
            e.HasIndex(c => new { c.ApiClientId, c.IdempotencyKey }).IsUnique().HasFilter("\"IdempotencyKey\" IS NOT NULL");
            e.Property(c => c.TrustDomainId).HasMaxLength(64);
            e.Property(c => c.ProfileId).HasMaxLength(64);
            e.Property(c => c.TrustDomainName).HasMaxLength(200).IsRequired();
            e.Property(c => c.ProfileName).HasMaxLength(200).IsRequired();
            e.Property(c => c.Requester).HasMaxLength(256);
            e.Property(c => c.KeyAlgorithm).HasMaxLength(64);
            e.Property(c => c.SubjectAltNames).IsRequired();
            e.Property(c => c.SerialNumber).HasMaxLength(64);
            e.Property(c => c.Thumbprint).HasMaxLength(64);
            e.Property(c => c.IdempotencyKey).HasMaxLength(128);
            e.Property(c => c.RequestHash).HasMaxLength(64);
            e.Property(c => c.RevokedBy).HasMaxLength(256);
            e.HasOne(c => c.ApiClient).WithMany().HasForeignKey(c => c.ApiClientId).OnDelete(DeleteBehavior.Restrict);
            e.HasOne<Organization>().WithMany().HasForeignKey(c => c.OrganizationId).OnDelete(DeleteBehavior.SetNull);
            e.HasIndex(c => c.OrganizationId);
        });

        builder.Entity<AcmeNonce>(e =>
        {
            e.HasKey(n => n.Value);
            e.HasIndex(n => n.ExpiresAt);
            e.Property(n => n.Value).HasMaxLength(64);
        });
    }
}
