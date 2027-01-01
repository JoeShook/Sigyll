#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using Sigyll.Common.Data.Entities;

namespace Sigyll.Common.Data;

public class SigyllDbContext : DbContext
{
    public SigyllDbContext(DbContextOptions<SigyllDbContext> options) : base(options)
    {
    }

    public DbSet<TrustDomain> TrustDomains => Set<TrustDomain>();
    public DbSet<TrustDomainBaseUrl> TrustDomainBaseUrls => Set<TrustDomainBaseUrl>();
    public DbSet<TrustDomainFramework> TrustDomainFrameworks => Set<TrustDomainFramework>();
    public DbSet<CaCertificate> CaCertificates => Set<CaCertificate>();
    public DbSet<IssuedCertificate> IssuedCertificates => Set<IssuedCertificate>();
    public DbSet<Crl> Crls => Set<Crl>();
    public DbSet<RecurringJob> RecurringJobs => Set<RecurringJob>();
    public DbSet<CertificateRevocation> CertificateRevocations => Set<CertificateRevocation>();
    public DbSet<CertificateProfile> CertificateProfiles => Set<CertificateProfile>();
    public DbSet<CertificateProfileFormerName> CertificateProfileFormerNames => Set<CertificateProfileFormerName>();
    public DbSet<SeededProfilePreset> SeededProfilePresets => Set<SeededProfilePreset>();
    public DbSet<TrustDomainCertificateProfile> TrustDomainCertificateProfiles => Set<TrustDomainCertificateProfile>();
    public DbSet<CertificateRecipe> CertificateRecipes => Set<CertificateRecipe>();
    public DbSet<CertificateRecipeEntry> CertificateRecipeEntries => Set<CertificateRecipeEntry>();
    public DbSet<TrustDomainCertificateRecipe> TrustDomainCertificateRecipes => Set<TrustDomainCertificateRecipe>();
    public DbSet<SanList> SanLists => Set<SanList>();
    public DbSet<DidTemplate> DidTemplates => Set<DidTemplate>();
    public DbSet<DidDocument> DidDocuments => Set<DidDocument>();
    public DbSet<VerificationMethod> VerificationMethods => Set<VerificationMethod>();
    public DbSet<CredentialSchema> CredentialSchemas => Set<CredentialSchema>();
    public DbSet<IssuedCredential> IssuedCredentials => Set<IssuedCredential>();
    public DbSet<ExternalCertificateRequest> ExternalCertificateRequests => Set<ExternalCertificateRequest>();
    public DbSet<VaultExportSettings> VaultExportSettings => Set<VaultExportSettings>();
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();
    public DbSet<RaCallerKey> RaCallerKeys => Set<RaCallerKey>();
    public DbSet<SupersededCaCertificate> SupersededCaCertificates => Set<SupersededCaCertificate>();
    public DbSet<CaPublishedAddress> CaPublishedAddresses => Set<CaPublishedAddress>();
    public DbSet<SafeDownloadUrl> SafeDownloadUrls => Set<SafeDownloadUrl>();
    public DbSet<RaParty> RaParties => Set<RaParty>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.HasDefaultSchema("sigil");

        // Key passwords are encrypted with a master key held outside the database (KeyPasswordProtection).
        // EF never passes null to a converter, so the nullable form only satisfies the nullable properties.
        var keyPassword = new ValueConverter<string, string>(
            v => KeyPasswordProtection.Protect(v),
            v => KeyPasswordProtection.Unprotect(v));
        var optionalKeyPassword = new ValueConverter<string?, string?>(
            v => KeyPasswordProtection.Protect(v!),
            v => KeyPasswordProtection.Unprotect(v!));
        modelBuilder.Entity<CaCertificate>().Property(e => e.PfxPassword).HasConversion(optionalKeyPassword);
        modelBuilder.Entity<IssuedCertificate>().Property(e => e.PfxPassword).HasConversion(optionalKeyPassword);
        modelBuilder.Entity<ExternalCertificateRequest>().Property(e => e.KeyPassword).HasConversion(keyPassword);

        // AuditEvent — append-only; the database refuses updates and deletes and stamps OccurredAt
        modelBuilder.Entity<AuditEvent>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).UseIdentityAlwaysColumn();
            entity.HasIndex(e => e.OccurredAt);
            entity.HasIndex(e => new { e.EntityType, e.EntityId });
            entity.HasIndex(e => e.Actor);
            entity.Property(e => e.Actor).HasMaxLength(256).IsRequired();
            entity.Property(e => e.Action).HasMaxLength(64).IsRequired();
            entity.Property(e => e.EntityType).HasMaxLength(64);
            entity.Property(e => e.EntityName).HasMaxLength(256);
            entity.Property(e => e.Subject).HasMaxLength(1024);
            entity.Property(e => e.Thumbprint).HasMaxLength(128);
        });

        // RecurringJob — schedule and last outcome of a background job
        modelBuilder.Entity<RecurringJob>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasMaxLength(100);
            entity.Property(e => e.Cron).HasMaxLength(100).IsRequired();
            entity.Property(e => e.LastResult).HasMaxLength(20);
        });

        // ExternalCertificateRequest — outbound CSR + private key awaiting an external CA
        modelBuilder.Entity<ExternalCertificateRequest>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.TrustDomainId);
            entity.HasIndex(e => e.PublicKeyThumbprint);
            entity.Property(e => e.Name).HasMaxLength(200).IsRequired();
            entity.Property(e => e.SubjectDn).HasMaxLength(500).IsRequired();
            entity.Property(e => e.CsrPem).IsRequired();
            entity.Property(e => e.KeyAlgorithm).HasMaxLength(64).IsRequired();
            entity.Property(e => e.PublicKeyThumbprint).HasMaxLength(64).IsRequired();
            entity.Property(e => e.EncryptedPrivateKeyPem).IsRequired();
            entity.Property(e => e.KeyPassword).IsRequired();
            entity.Property(e => e.ExternalCaName).HasMaxLength(200);
            entity.Property(e => e.ModeledOnEntityType).HasMaxLength(40);
            entity.Property(e => e.FulfilledEntityType).HasMaxLength(40);
            entity.Property(e => e.FulfilledThumbprint).HasMaxLength(64);

            entity.HasOne(e => e.TrustDomain)
                .WithMany()
                .HasForeignKey(e => e.TrustDomainId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // TrustDomain
        modelBuilder.Entity<TrustDomain>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.PublicId).HasMaxLength(PublicIds.MaxLength).IsRequired();
            entity.HasIndex(e => e.PublicId).IsUnique();
            // Written with the row and never again, whatever a later save carries.
            entity.Property(e => e.PublicId).Metadata.SetAfterSaveBehavior(Microsoft.EntityFrameworkCore.Metadata.PropertySaveBehavior.Ignore);
            entity.Property(e => e.Name).HasMaxLength(200).IsRequired();
            entity.HasIndex(e => e.Name).IsUnique();
            entity.Property(e => e.VaultNamespace).HasMaxLength(200);
            entity.Property(e => e.VaultLastBackupBy).HasMaxLength(256);
        });

        // TrustDomainFramework: a trust framework a trust domain adopted, with its settings there
        modelBuilder.Entity<TrustDomainFramework>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.FrameworkId).HasMaxLength(64).IsRequired();
            entity.Property(e => e.Settings).HasColumnType("jsonb").IsRequired();
            entity.Property(e => e.AdoptedBy).HasMaxLength(256).IsRequired();
            entity.HasIndex(e => new { e.TrustDomainId, e.FrameworkId }).IsUnique();

            entity.HasOne(e => e.TrustDomain)
                .WithMany(t => t.Frameworks)
                .HasForeignKey(e => e.TrustDomainId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // RaCallerKey: the public half of a key the portal signs its calls to the RA API with
        modelBuilder.Entity<RaCallerKey>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Name).HasMaxLength(100).IsRequired();
            entity.Property(e => e.KeyId).HasMaxLength(64).IsRequired();
            entity.HasIndex(e => e.KeyId).IsUnique();
            entity.Property(e => e.PublicKeyPem).IsRequired();
            entity.Property(e => e.Algorithm).HasMaxLength(16).IsRequired();
            entity.Property(e => e.CreatedBy).HasMaxLength(256).IsRequired();
            entity.Property(e => e.RevokedBy).HasMaxLength(256);
        });

        // CertificateRecipe: a set of test certificates made in one go, and the trust domains that offer it
        modelBuilder.Entity<CertificateRecipe>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.PublicId).HasMaxLength(PublicIds.MaxLength).IsRequired();
            entity.HasIndex(e => e.PublicId).IsUnique();
            // Written with the row and never again, whatever a later save carries.
            entity.Property(e => e.PublicId).Metadata.SetAfterSaveBehavior(Microsoft.EntityFrameworkCore.Metadata.PropertySaveBehavior.Ignore);
            entity.Property(e => e.Name).HasMaxLength(200).IsRequired();
            entity.HasIndex(e => e.Name).IsUnique();
        });

        modelBuilder.Entity<CertificateRecipeEntry>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.PublicId).HasMaxLength(PublicIds.MaxLength).IsRequired();
            entity.HasIndex(e => e.PublicId).IsUnique();
            entity.Property(e => e.Label).HasMaxLength(64).IsRequired();
            entity.Property(e => e.Description).HasMaxLength(500);
            entity.Property(e => e.KeyAlgorithm).HasMaxLength(32).IsRequired();
            entity.Property(e => e.Fault).HasMaxLength(32);
            entity.HasIndex(e => new { e.CertificateRecipeId, e.Label }).IsUnique();
            entity.HasIndex(e => e.CertificateProfileId);

            entity.HasOne(e => e.CertificateRecipe)
                .WithMany(r => r.Entries)
                .HasForeignKey(e => e.CertificateRecipeId)
                .OnDelete(DeleteBehavior.Cascade);

            // A profile a recipe uses can't be deleted from under it.
            entity.HasOne(e => e.CertificateProfile)
                .WithMany()
                .HasForeignKey(e => e.CertificateProfileId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<TrustDomainCertificateRecipe>(entity =>
        {
            entity.HasKey(e => new { e.TrustDomainId, e.CertificateRecipeId });
            entity.HasIndex(e => e.CertificateRecipeId);

            entity.HasOne(e => e.TrustDomain)
                .WithMany()
                .HasForeignKey(e => e.TrustDomainId)
                .OnDelete(DeleteBehavior.Cascade);

            entity.HasOne(e => e.CertificateRecipe)
                .WithMany(r => r.OfferedIn)
                .HasForeignKey(e => e.CertificateRecipeId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // TrustDomainCertificateProfile: the profiles a trust domain offers
        modelBuilder.Entity<TrustDomainCertificateProfile>(entity =>
        {
            entity.HasKey(e => new { e.TrustDomainId, e.CertificateProfileId });
            entity.HasIndex(e => e.CertificateProfileId);

            entity.HasOne(e => e.TrustDomain)
                .WithMany(t => t.OfferedProfiles)
                .HasForeignKey(e => e.TrustDomainId)
                .OnDelete(DeleteBehavior.Cascade);

            entity.HasOne(e => e.CertificateProfile)
                .WithMany()
                .HasForeignKey(e => e.CertificateProfileId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // VaultExportSettings — the one row saying where certificates can be exported in Vault
        modelBuilder.Entity<VaultExportSettings>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).ValueGeneratedNever();
            entity.Property(e => e.Address).HasMaxLength(500);
            entity.Property(e => e.Mount).HasMaxLength(200).IsRequired();
            entity.Property(e => e.UpdatedBy).HasMaxLength(256);
        });

        // TrustDomainBaseUrl
        modelBuilder.Entity<TrustDomainBaseUrl>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Url).HasMaxLength(500).IsRequired();
            entity.Property(e => e.PublishingBasePath).HasMaxLength(500);
            entity.HasIndex(e => new { e.TrustDomainId, e.SortOrder });

            entity.HasOne(e => e.TrustDomain)
                .WithMany(c => c.BaseUrls)
                .HasForeignKey(e => e.TrustDomainId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // CaCertificate (self-referential for root + intermediate hierarchy)
        modelBuilder.Entity<CaCertificate>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.Thumbprint).IsUnique();
            entity.HasIndex(e => e.TrustDomainId);
            entity.Property(e => e.Subject).HasMaxLength(500).IsRequired();
            entity.Property(e => e.Name).HasMaxLength(200).IsRequired();
            entity.Property(e => e.Thumbprint).HasMaxLength(64).IsRequired();
            entity.Property(e => e.SerialNumber).HasMaxLength(100).IsRequired();
            entity.Property(e => e.KeyAlgorithm).HasMaxLength(64);
            entity.Property(e => e.SignatureHash).HasMaxLength(10);
            entity.Property(e => e.StoreProviderHint).HasMaxLength(200);
            entity.Ignore(e => e.IsRootCa);
            entity.HasIndex(e => e.ProfileId);
            entity.HasOne(e => e.Profile)
                .WithMany()
                .HasForeignKey(e => e.ProfileId)
                .OnDelete(DeleteBehavior.SetNull);

            entity.HasOne(e => e.TrustDomain)
                .WithMany(c => c.CaCertificates)
                .HasForeignKey(e => e.TrustDomainId)
                .OnDelete(DeleteBehavior.Cascade);

            entity.HasOne(e => e.Parent)
                .WithMany(e => e.Children)
                .HasForeignKey(e => e.ParentId)
                .OnDelete(DeleteBehavior.Restrict);

            entity.HasOne(e => e.RenewalOf)
                .WithMany()
                .HasForeignKey(e => e.RenewalOfId)
                .OnDelete(DeleteBehavior.SetNull);
        });

        // SupersededCaCertificate: the certificates a CA had before it was signed again
        modelBuilder.Entity<SupersededCaCertificate>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.SerialNumber).HasMaxLength(100).IsRequired();
            entity.Property(e => e.Thumbprint).HasMaxLength(64).IsRequired();
            entity.Property(e => e.X509CertificatePem).IsRequired();
            // Also keeps two re-signs at once from both replacing the same certificate, which would lose one of the new ones.
            entity.HasIndex(e => new { e.CaCertificateId, e.Thumbprint }).IsUnique();

            entity.HasOne(e => e.CaCertificate)
                .WithMany(c => c.SupersededCertificates)
                .HasForeignKey(e => e.CaCertificateId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // CaPublishedAddress: where a CA's CRL and certificate are published, and which of those its certificates name
        modelBuilder.Entity<CaPublishedAddress>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Url).HasMaxLength(500).IsRequired();
            entity.HasIndex(e => new { e.CaCertificateId, e.Kind, e.Url }).IsUnique();

            entity.HasOne(e => e.CaCertificate)
                .WithMany(c => c.PublishedAddresses)
                .HasForeignKey(e => e.CaCertificateId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // SafeDownloadUrl: where CRLs and CA certificates may be downloaded from
        modelBuilder.Entity<SafeDownloadUrl>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Url).HasMaxLength(500).IsRequired();
            entity.Property(e => e.CreatedBy).HasMaxLength(256).IsRequired();
            entity.HasIndex(e => e.Url).IsUnique();
        });

        // RaParty: what the portal calls the organizations, apps and people certificates name by id
        modelBuilder.Entity<RaParty>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.PartyId).HasMaxLength(64).IsRequired();
            entity.Property(e => e.Name).HasMaxLength(256).IsRequired();
            entity.Property(e => e.OwnerPartyId).HasMaxLength(64);
            entity.HasIndex(e => new { e.Kind, e.PartyId }).IsUnique();
        });

        // IssuedCertificate
        modelBuilder.Entity<IssuedCertificate>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.Thumbprint).IsUnique();
            entity.HasIndex(e => e.IssuingCaCertificateId);
            entity.Property(e => e.Subject).HasMaxLength(500).IsRequired();
            entity.Property(e => e.Name).HasMaxLength(200).IsRequired();
            entity.Property(e => e.Thumbprint).HasMaxLength(64).IsRequired();
            entity.Property(e => e.SerialNumber).HasMaxLength(100).IsRequired();
            entity.Property(e => e.KeyAlgorithm).HasMaxLength(64);
            entity.Property(e => e.StoreProviderHint).HasMaxLength(200);
            entity.Property(e => e.ApiClientId).HasMaxLength(64);
            entity.Property(e => e.RaOrganizationId).HasMaxLength(PublicIds.MaxLength);
            entity.Property(e => e.RaRequesterId).HasMaxLength(64);
            entity.Property(e => e.RaRequestedFor).HasMaxLength(256);
            entity.HasIndex(e => e.RaOrganizationId);
            entity.HasIndex(e => e.ApiClientId);
            entity.HasIndex(e => e.RaRequesterId);

            entity.HasOne(e => e.IssuingCaCertificate)
                .WithMany(ca => ca.IssuedCertificates)
                .HasForeignKey(e => e.IssuingCaCertificateId)
                .OnDelete(DeleteBehavior.Cascade);

            entity.HasOne(e => e.Profile)
                .WithMany(t => t.IssuedCertificates)
                .HasForeignKey(e => e.ProfileId)
                .OnDelete(DeleteBehavior.SetNull);

            entity.HasOne(e => e.RenewalOf)
                .WithMany()
                .HasForeignKey(e => e.RenewalOfId)
                .OnDelete(DeleteBehavior.SetNull);
        });

        // Crl
        modelBuilder.Entity<Crl>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.CaCertificateId);
            entity.Property(e => e.SignatureAlgorithm).HasMaxLength(50);
            entity.Property(e => e.FileName).HasMaxLength(200);

            entity.HasOne(e => e.CaCertificate)
                .WithMany(ca => ca.Crls)
                .HasForeignKey(e => e.CaCertificateId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // CertificateRevocation
        modelBuilder.Entity<CertificateRevocation>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.CrlId);
            entity.Property(e => e.RevokedCertSerialNumber).HasMaxLength(100).IsRequired();
            entity.Property(e => e.RevokedCertThumbprint).HasMaxLength(64);

            entity.HasOne(e => e.Crl)
                .WithMany(crl => crl.Revocations)
                .HasForeignKey(e => e.CrlId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<SeededProfilePreset>(entity =>
        {
            entity.HasKey(e => e.Name);
            entity.Property(e => e.Name).HasMaxLength(200);
        });

        modelBuilder.Entity<CertificateProfileFormerName>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Name).HasMaxLength(200).IsRequired();
            entity.Property(e => e.MergedBy).HasMaxLength(256);
            entity.Property(e => e.PublicId).HasMaxLength(PublicIds.MaxLength);
            entity.HasIndex(e => e.PublicId).IsUnique();
            entity.HasOne(e => e.CertificateProfile)
                .WithMany(p => p.FormerNames)
                .HasForeignKey(e => e.CertificateProfileId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // CertificateProfile
        modelBuilder.Entity<CertificateProfile>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.PublicId).HasMaxLength(PublicIds.MaxLength).IsRequired();
            entity.HasIndex(e => e.PublicId).IsUnique();
            // Written with the row and never again, whatever a later save carries.
            entity.Property(e => e.PublicId).Metadata.SetAfterSaveBehavior(Microsoft.EntityFrameworkCore.Metadata.PropertySaveBehavior.Ignore);
            entity.Property(e => e.Name).HasMaxLength(200).IsRequired();
            entity.HasIndex(e => e.Name).IsUnique();
            entity.Property(e => e.KeyAlgorithm).HasMaxLength(64);
            entity.Property(e => e.AllowedKeys).HasMaxLength(2000);
            entity.Property(e => e.SubjectTemplate).HasMaxLength(500);
            entity.Property(e => e.EcdsaCurve).HasMaxLength(20);
            entity.Property(e => e.HashAlgorithm).HasMaxLength(10);
            entity.Property(e => e.CdpUrlTemplate).HasMaxLength(500);
            entity.Property(e => e.AiaUrlTemplate).HasMaxLength(500);
            entity.Property(e => e.SubjectAltNameTypes).HasMaxLength(100);
            entity.Property(e => e.CertificatePolicyOids).HasMaxLength(2000);

            entity.HasMany(e => e.SanLists)
                .WithMany(s => s.Profiles)
                .UsingEntity("CertificateProfileSanList");
        });

        // SanList
        modelBuilder.Entity<SanList>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Name).HasMaxLength(200).IsRequired();
            entity.HasIndex(e => e.Name).IsUnique();
        });

        // DidTemplate
        modelBuilder.Entity<DidTemplate>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Name).HasMaxLength(200).IsRequired();
            entity.HasIndex(e => e.Name).IsUnique();
            entity.Property(e => e.Method).HasMaxLength(50).IsRequired();
            entity.Property(e => e.KeyAlgorithm).HasMaxLength(64).IsRequired();
            entity.Property(e => e.EcdsaCurve).HasMaxLength(20);
            entity.Property(e => e.DefaultPurposes).HasMaxLength(200).IsRequired();
        });

        // DidDocument
        modelBuilder.Entity<DidDocument>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Did).HasMaxLength(500).IsRequired();
            entity.HasIndex(e => e.Did).IsUnique();
            entity.Property(e => e.Method).HasMaxLength(50).IsRequired();
            entity.HasIndex(e => e.TrustDomainId);

            entity.HasOne(e => e.TrustDomain)
                .WithMany(td => td.DidDocuments)
                .HasForeignKey(e => e.TrustDomainId)
                .OnDelete(DeleteBehavior.Cascade);

            entity.HasOne(e => e.Template)
                .WithMany(t => t.DidDocuments)
                .HasForeignKey(e => e.DidTemplateId)
                .OnDelete(DeleteBehavior.SetNull);
        });

        // VerificationMethod
        modelBuilder.Entity<VerificationMethod>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.MethodId).HasMaxLength(500).IsRequired();
            entity.HasIndex(e => e.MethodId);
            entity.Property(e => e.KeyAlgorithm).HasMaxLength(64).IsRequired();
            entity.Property(e => e.Provider).HasMaxLength(50).IsRequired();
            entity.Property(e => e.KeyIdentifier).HasMaxLength(200).IsRequired();
            entity.Property(e => e.PublicKeyMultibase).HasMaxLength(500).IsRequired();
            entity.Property(e => e.Purposes).HasMaxLength(200).IsRequired();

            entity.HasOne(e => e.DidDocument)
                .WithMany(d => d.VerificationMethods)
                .HasForeignKey(e => e.DidDocumentId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // CredentialSchema
        modelBuilder.Entity<CredentialSchema>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Name).HasMaxLength(200).IsRequired();
            entity.HasIndex(e => e.Name).IsUnique();
            entity.Property(e => e.TypeUri).HasMaxLength(500);
            entity.Property(e => e.Format).HasMaxLength(50).IsRequired();
            entity.Property(e => e.ClaimsSchemaJson).IsRequired();
        });

        // IssuedCredential
        modelBuilder.Entity<IssuedCredential>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.CredentialId).HasMaxLength(200).IsRequired();
            entity.HasIndex(e => e.CredentialId).IsUnique();
            entity.Property(e => e.SubjectDid).HasMaxLength(500).IsRequired();
            entity.Property(e => e.Format).HasMaxLength(50).IsRequired();
            entity.Property(e => e.SignedCredential).IsRequired();
            entity.Property(e => e.ClaimsJson).IsRequired();
            entity.HasIndex(e => e.IssuerDidDocumentId);

            entity.HasOne(e => e.TrustDomain)
                .WithMany(td => td.IssuedCredentials)
                .HasForeignKey(e => e.TrustDomainId)
                .OnDelete(DeleteBehavior.Cascade);

            entity.HasOne(e => e.Schema)
                .WithMany(s => s.IssuedCredentials)
                .HasForeignKey(e => e.CredentialSchemaId)
                .OnDelete(DeleteBehavior.Restrict);

            entity.HasOne(e => e.IssuerDid)
                .WithMany(d => d.IssuedCredentials)
                .HasForeignKey(e => e.IssuerDidDocumentId)
                .OnDelete(DeleteBehavior.Restrict);
        });
    }

    private HashSet<TrustDomain>? _startWithListedProfiles;

    /// <summary>
    /// A new trust domain starts with every certificate profile. Call this for one that is to start with only the
    /// rows already in its <see cref="TrustDomain.OfferedProfiles"/>, such as an import whose file carries the list.
    /// </summary>
    public void StartWithListedProfilesOnly(TrustDomain newTrustDomain) =>
        (_startWithListedProfiles ??= []).Add(newTrustDomain);

    public override int SaveChanges(bool acceptAllChangesOnSuccess)
    {
        using var detection = DetectChangesOnce();
        if (NewTrustDomainsAndProfiles() is var (trustDomains, profiles))
        {
            OfferByDefault(trustDomains, profiles,
                trustDomains.Count == 0 ? [] : CertificateProfiles.Select(p => p.Id).ToList(),
                profiles.Count == 0 ? [] : TrustDomains.Select(t => t.Id).ToList());
        }
        return base.SaveChanges(acceptAllChangesOnSuccess);
    }

    public override async Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default)
    {
        using var detection = DetectChangesOnce();
        if (NewTrustDomainsAndProfiles() is var (trustDomains, profiles))
        {
            OfferByDefault(trustDomains, profiles,
                trustDomains.Count == 0 ? [] : await CertificateProfiles.Select(p => p.Id).ToListAsync(cancellationToken),
                profiles.Count == 0 ? [] : await TrustDomains.Select(t => t.Id).ToListAsync(cancellationToken));
        }
        return await base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
    }

    /// <summary>
    /// Looks for changes now and not again until the save is over, so adding the default rows below does not
    /// make every save look twice.
    /// </summary>
    private ChangeDetectionPause DetectChangesOnce()
    {
        var wasOn = ChangeTracker.AutoDetectChangesEnabled;
        if (wasOn)
        {
            ChangeTracker.DetectChanges();
            ChangeTracker.AutoDetectChangesEnabled = false;
        }
        return new ChangeDetectionPause(this, wasOn);
    }

    private readonly struct ChangeDetectionPause(SigyllDbContext db, bool wasOn) : IDisposable
    {
        public void Dispose() => db.ChangeTracker.AutoDetectChangesEnabled = wasOn;
    }

    /// <summary>
    /// The trust domains about to be created that start with every profile, and the profiles about to be created;
    /// null when there is neither, which is nearly every save.
    /// </summary>
    private (List<TrustDomain> TrustDomains, List<CertificateProfile> Profiles)? NewTrustDomainsAndProfiles()
    {
        var trustDomains = ChangeTracker.Entries<TrustDomain>()
            .Where(e => e.State == EntityState.Added && _startWithListedProfiles?.Contains(e.Entity) != true)
            .Select(e => e.Entity).ToList();
        var profiles = ChangeTracker.Entries<CertificateProfile>()
            .Where(e => e.State == EntityState.Added).Select(e => e.Entity).ToList();
        return trustDomains.Count == 0 && profiles.Count == 0 ? null : (trustDomains, profiles);
    }

    /// <summary>
    /// The rule behind <see cref="Services.TrustDomainProfiles"/>: a new trust domain offers every profile, stored or
    /// new, and a new profile is offered by every stored trust domain. Rows that are already there are left alone.
    /// </summary>
    private void OfferByDefault(List<TrustDomain> newTrustDomains, List<CertificateProfile> newProfiles,
        List<int> storedProfileIds, List<int> storedTrustDomainIds)
    {
        var tracked = ChangeTracker.Entries<TrustDomainCertificateProfile>()
            .Where(e => e.State != EntityState.Deleted).Select(e => e.Entity).ToList();
        var deletedProfileIds = ChangeTracker.Entries<CertificateProfile>()
            .Where(e => e.State == EntityState.Deleted).Select(e => e.Entity.Id).ToHashSet();
        var deletedTrustDomainIds = ChangeTracker.Entries<TrustDomain>()
            .Where(e => e.State == EntityState.Deleted).Select(e => e.Entity.Id).ToHashSet();

        foreach (var trustDomain in newTrustDomains)
        {
            foreach (var profileId in storedProfileIds.Where(id => !deletedProfileIds.Contains(id)))
            {
                if (!tracked.Any(o => o.TrustDomain == trustDomain && o.CertificateProfileId == profileId))
                    Add(new TrustDomainCertificateProfile { TrustDomain = trustDomain, CertificateProfileId = profileId });
            }
            foreach (var profile in newProfiles)
            {
                if (!tracked.Any(o => o.TrustDomain == trustDomain && o.CertificateProfile == profile))
                    Add(new TrustDomainCertificateProfile { TrustDomain = trustDomain, CertificateProfile = profile });
            }
        }

        foreach (var profile in newProfiles)
        {
            foreach (var trustDomainId in storedTrustDomainIds.Where(id => !deletedTrustDomainIds.Contains(id)))
            {
                if (!tracked.Any(o => o.CertificateProfile == profile && o.TrustDomainId == trustDomainId))
                    Add(new TrustDomainCertificateProfile { TrustDomainId = trustDomainId, CertificateProfile = profile });
            }
        }
    }
}
