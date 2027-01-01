#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Frameworks;
using Sigyll.Common.Services.Signing;
using Sigyll.Common.Services.Publishing;

namespace Sigyll.Common.Services.Transfer;

/// <summary>What an export file holds and whether it can be imported here, shown before anything is written.</summary>
/// <param name="IsTrustDomain">A whole trust domain; otherwise one CA and what is under it.</param>
/// <param name="CaName">The exported CA, for a CA export.</param>
/// <param name="IssuerCount">CAs above the exported CA that come as certificates only.</param>
/// <param name="KeysHeldElsewhere">Certificates whose key is in the key store this Sigyll signs with, and is used there.</param>
/// <param name="Problems">Why the file can't be imported. Empty when it can.</param>
public sealed record TreeImportPreview(
    bool IsTrustDomain,
    string TrustDomainName,
    string? CaName,
    DateTime ExportedAt,
    int CaCount,
    int IssuerCount,
    int CertificateCount,
    int CrlCount,
    int KeyCount,
    IReadOnlyList<string> BaseUrls,
    IReadOnlyList<string> NewProfiles,
    IReadOnlyList<string> KeysHeldElsewhere,
    IReadOnlyList<string> Problems)
{
    public bool HasKeys => KeyCount > 0;
    public bool CanImport => Problems.Count == 0;

    /// <summary>Certificates whose key is in a key store this Sigyll does not sign with: they come without a key.</summary>
    public IReadOnlyList<string> KeysLeftOut { get; init; } = [];

    /// <summary>What in the file only an Admin may bring in, as "it ..." phrases. Empty when an operator may import it.</summary>
    public IReadOnlyList<string> NeedsAdministratorBecause { get; init; } = [];
}

public sealed record TreeImportResult(
    int TrustDomainId, string TrustDomainName, int CaCount, int CertificateCount, int CrlCount, int KeyCount, int ProfilesCreated)
{
    /// <summary>What the import left out without stopping, such as an offered certificate profile that is not here.</summary>
    public IReadOnlyList<string> Warnings { get; init; } = [];
}

/// <summary>The file can't be imported; <see cref="Problems"/> says why, one reason each.</summary>
public sealed class TreeImportRefusedException(IReadOnlyList<string> problems)
    : InvalidOperationException(string.Join(" ", problems))
{
    public IReadOnlyList<string> Problems { get; } = problems;
}

/// <summary>
/// Imports a file written by <see cref="TreeExportService"/>. A trust domain export creates that trust domain and is
/// refused when one of that name exists; a CA export is added to a trust domain the operator picks. Nothing is
/// merged: a certificate that is already stored anywhere stops the import, and the whole file is written in one
/// save or not at all.
/// </summary>
public class TreeImportService
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly IOperatorContext _operator;
    private readonly ILogger<TreeImportService> _logger;
    private readonly AuditTrail _audit;
    private readonly ISigningProvider? _signingProvider;

    /// <param name="signingProvider">The provider this Sigyll signs with; a key the file says is held elsewhere is
    /// looked up there. Null when it has none.</param>
    public TreeImportService(
        IDbContextFactory<SigyllDbContext> dbFactory,
        IOperatorContext operatorContext,
        ILogger<TreeImportService> logger,
        AuditTrail? audit = null,
        ISigningProvider? signingProvider = null)
    {
        _signingProvider = signingProvider;
        _dbFactory = dbFactory;
        _operator = operatorContext;
        _logger = logger;
        _audit = audit ?? new AuditTrail(dbFactory, operatorContext);
    }

    /// <summary>Reads an export file and checks it against what is stored, without writing anything.</summary>
    /// <param name="targetTrustDomainId">For a CA export, the trust domain it would go into.</param>
    /// <exception cref="InvalidDataException">The file is not a Sigyll export.</exception>
    public async Task<TreeImportPreview> InspectAsync(byte[] zip, int? targetTrustDomainId, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Operate);
        var (manifest, files) = TreeArchive.Read(zip);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return (await CheckAsync(db, manifest, files, targetTrustDomainId, identity, ct)).Preview;
    }

    /// <summary>Imports an export file. <paramref name="password"/> is the one typed at export, needed when the file holds keys.</summary>
    /// <exception cref="InvalidDataException">The file is not a Sigyll export.</exception>
    /// <exception cref="TreeImportRefusedException">The file can't be imported here, or the password is wrong.</exception>
    public async Task<TreeImportResult> ImportAsync(
        byte[] zip, string? password, int? targetTrustDomainId, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Operate);
        var (manifest, files) = TreeArchive.Read(zip);
        var isTrustDomain = manifest.Scope == TreeArchive.TrustDomainScope;

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var check = await CheckAsync(db, manifest, files, targetTrustDomainId, identity, ct);
        // Creating a trust domain or a certificate profile is a configuration change, and naming a key in the key
        // store gives the use of it.
        if (check.Preview.NeedsAdministratorBecause.Count > 0)
            await _operator.DemandAsync(Permission.Administer);
        if (!check.Preview.CanImport)
            throw new TreeImportRefusedException(check.Preview.Problems);

        byte[]? key = null;
        if (check.Preview.HasKeys)
        {
            if (string.IsNullOrEmpty(password))
                throw new TreeImportRefusedException(["The file holds private keys. Enter the password that was typed when it was exported."]);
            key = TreeKeyEnvelope.Open(manifest.KeyProtection!, password)
                ?? throw new TreeImportRefusedException(["That is not the password the file was exported with."]);
        }

        var trustDomain = check.TargetTrustDomain;
        if (isTrustDomain)
        {
            trustDomain = new TrustDomain
            {
                Name = manifest.TrustDomain.Name.Trim(),
                Description = manifest.TrustDomain.Description,
                CrlValidityDays = manifest.TrustDomain.CrlValidityDays,
                Enabled = manifest.TrustDomain.Enabled,
                RequireHardwareKeys = manifest.TrustDomain.RequireHardwareKeys,
                PqcChainPolicy = manifest.TrustDomain.PqcChainPolicy,
                // A file from before these settings existed leaves them as a new trust domain has them.
                ApiSoftwareP12 = manifest.TrustDomain.ApiSoftwareP12 ?? false,
                ApiP12IncludesRoot = manifest.TrustDomain.ApiP12IncludesRoot ?? true,
                BaseUrls = manifest.TrustDomain.BaseUrls
                    .Select((url, index) => new TrustDomainBaseUrl { Url = url, SortOrder = index }).ToList()
            };
            // The frameworks the file's trust domain followed, with their settings; the check above read them.
            var adoptedAt = DateTime.UtcNow;
            foreach (var (framework, settings) in check.Frameworks)
                trustDomain.Frameworks.Add(new TrustDomainFramework
                {
                    FrameworkId = framework.Id, Settings = settings, AdoptedAt = adoptedAt, AdoptedBy = identity.Name,
                });
            db.TrustDomains.Add(trustDomain);
        }

        var profiles = check.ExistingProfiles;
        var profilesCreated = 0;
        foreach (var profile in manifest.Profiles.Where(p => !profiles.ContainsKey(p.Name)))
        {
            profile.Id = 0;
            profile.IsPreset = false;
            profile.CreatedAt = Utc(profile.CreatedAt);
            profile.IssuedCertificates = [];
            profile.SanLists = [];
            db.CertificateProfiles.Add(profile);
            profiles[profile.Name] = profile;
            profilesCreated++;
        }

        // The file's own list of the profiles the trust domain offers; a file without one gets every profile.
        var warnings = new List<string>();
        if (check.Preview.KeysLeftOut.Count > 0)
            warnings.Add("These came without a key, because theirs is in a key store this Sigyll does not sign with: " +
                         $"{string.Join(", ", check.Preview.KeysLeftOut)}.");
        // A file that says nothing either way is from before a trust domain said whether it uses exchange purposes.
        if (isTrustDomain && manifest.TrustDomain.Frameworks is null && manifest.TrustDomain.UsesExchangePurposes is null)
            warnings.Add($"The file is from before trust frameworks, so trust domain '{trustDomain!.Name}' follows none. " +
                         "If its names carry TEFCA exchange purposes, adopt TEFCA under Frameworks in the trust domain's settings.");
        if (isTrustDomain && manifest.TrustDomain.CertificateProfiles is { } offeredNames)
        {
            db.StartWithListedProfilesOnly(trustDomain!);
            var notHere = new List<string>();
            // Two names in the file can be one profile here, when they were merged since: offered once.
            var added = new HashSet<CertificateProfile>(ReferenceEqualityComparer.Instance);
            foreach (var name in offeredNames.Distinct(StringComparer.Ordinal))
            {
                if (profiles.TryGetValue(name, out var offered))
                {
                    if (added.Add(offered))
                        trustDomain!.OfferedProfiles.Add(new TrustDomainCertificateProfile { CertificateProfile = offered });
                }
                else
                    notHere.Add(name);
            }
            if (notHere.Count > 0)
                warnings.Add($"Trust domain '{trustDomain!.Name}' offered certificate profiles that are not here, so they were left out: " +
                             $"{string.Join(", ", notHere)}. Create them, then add them in the trust domain's settings.");
        }

        var keysImported = 0;
        (byte[]? Pfx, string? Password) KeyFor(string thumbprint, bool hasKey)
        {
            if (!hasKey || key == null) return (null, null);
            try
            {
                var stored = TreeKeyEnvelope.OpenKey(key, thumbprint, files[TreeArchive.KeyPath(thumbprint)]);
                keysImported++;
                return (stored.P12, stored.Password);
            }
            catch (CryptographicException)
            {
                throw new TreeImportRefusedException([$"The key file for certificate {thumbprint} was changed after the export, so nothing was imported."]);
            }
        }

        var cas = new Dictionary<string, CaCertificate>(check.ExistingIssuers, StringComparer.OrdinalIgnoreCase);
        var newCas = new List<(ManifestCa Entry, CaCertificate Row)>();
        foreach (var entry in manifest.Cas.Where(c => !cas.ContainsKey(c.Thumbprint)))
        {
            var certificate = check.Certificates[entry.Thumbprint];
            var (pfx, pfxPassword) = KeyFor(entry.Thumbprint, entry.HasKey);
            var row = new CaCertificate
            {
                TrustDomain = trustDomain!,
                Profile = entry.ProfileName != null ? profiles.GetValueOrDefault(entry.ProfileName) : null,
                Name = entry.Name,
                Subject = entry.Subject,
                X509CertificatePem = certificate.Pem,
                EncryptedPfxBytes = pfx,
                PfxPassword = pfxPassword,
                Thumbprint = certificate.Thumbprint,
                SerialNumber = certificate.SerialNumber,
                KeyAlgorithm = entry.KeyAlgorithm,
                KeySize = entry.KeySize,
                NotBefore = certificate.NotBefore,
                NotAfter = certificate.NotAfter,
                CrlDistributionPoint = entry.CrlDistributionPoint,
                AuthorityInfoAccessUri = entry.AuthorityInfoAccessUri,
                CertSecurityLevel = check.RemoteKeys.GetValueOrDefault(entry.Thumbprint)?.Level ?? CertSecurityLevel.Software,
                StoreProviderHint = check.RemoteKeys.GetValueOrDefault(entry.Thumbprint)?.Hint,
                IsRevoked = entry.IsRevoked,
                RevokedAt = Utc(entry.RevokedAt),
                RevocationReason = entry.RevocationReason,
                Version = entry.Version,
                Enabled = entry.Enabled,
                AutoRenew = entry.AutoRenew,
                IsArchived = entry.IsArchived,
                ArchivedAt = Utc(entry.ArchivedAt),
                CreatedAt = Utc(entry.CreatedAt)
            };
            // An export from before the hash belonged to the CA names none: the next start gives the CA the hash
            // its certificate profiles used, as it does for a CA that was here all along.
            row.SignatureHash = CaSignatureHash.Normalize(entry.SignatureHash);
            row.SignatureHashPending = row.SignatureHash == null && CaSignatureHash.Applies(row.KeyAlgorithm);

            foreach (var earlier in check.Superseded.GetValueOrDefault(entry.Thumbprint) ?? [])
            {
                row.SupersededCertificates.Add(new SupersededCaCertificate
                {
                    SerialNumber = earlier.SerialNumber,
                    Thumbprint = earlier.Thumbprint,
                    X509CertificatePem = earlier.Pem,
                    NotBefore = earlier.NotBefore,
                    NotAfter = earlier.NotAfter,
                    SupersededAt = DateTime.UtcNow,
                });
            }

            // An issuer that came without its key is not published from here, so its addresses are left to be set.
            if (entry.PublishedAddresses != null && !entry.IssuerOnly)
            {
                var (addresses, _) = CaAddresses.Check(
                    entry.PublishedAddresses.Select(a => new CaAddressEntry(a.Kind, a.Url, a.IsWritten)));
                if (addresses != null)
                {
                    var order = 0;
                    foreach (var address in addresses)
                        row.PublishedAddresses.Add(new CaPublishedAddress
                        {
                            Kind = address.Kind, Url = address.Url, IsWritten = address.IsWritten, SortOrder = order++,
                        });
                    row.AddressesSetAt = DateTime.UtcNow;
                }
            }

            cas[entry.Thumbprint] = row;
            newCas.Add((entry, row));
            db.CaCertificates.Add(row);
        }
        foreach (var (entry, row) in newCas)
        {
            if (entry.ParentThumbprint != null) row.Parent = cas[entry.ParentThumbprint];
            if (entry.RenewalOfThumbprint != null && cas.TryGetValue(entry.RenewalOfThumbprint, out var renewed) && renewed != row)
                row.RenewalOf = renewed;
        }

        var issuedRows = new Dictionary<string, IssuedCertificate>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in manifest.Certificates)
        {
            var certificate = check.Certificates[entry.Thumbprint];
            var (pfx, pfxPassword) = KeyFor(entry.Thumbprint, entry.HasKey);
            var row = new IssuedCertificate
            {
                IssuingCaCertificate = cas[entry.IssuerThumbprint],
                Profile = entry.ProfileName != null ? profiles.GetValueOrDefault(entry.ProfileName) : null,
                Name = entry.Name,
                Subject = entry.Subject,
                SubjectAltNames = entry.SubjectAltNames,
                X509CertificatePem = certificate.Pem,
                EncryptedPfxBytes = pfx,
                PfxPassword = pfxPassword,
                Thumbprint = certificate.Thumbprint,
                SerialNumber = certificate.SerialNumber,
                KeyAlgorithm = entry.KeyAlgorithm,
                KeySize = entry.KeySize,
                NotBefore = certificate.NotBefore,
                NotAfter = certificate.NotAfter,
                IsRevoked = entry.IsRevoked,
                RevokedAt = Utc(entry.RevokedAt),
                RevocationReason = entry.RevocationReason,
                Version = entry.Version,
                CertSecurityLevel = check.RemoteKeys.GetValueOrDefault(entry.Thumbprint)?.Level ?? CertSecurityLevel.Software,
                StoreProviderHint = check.RemoteKeys.GetValueOrDefault(entry.Thumbprint)?.Hint,
                Enabled = entry.Enabled,
                AutoRenew = entry.AutoRenew,
                IsArchived = entry.IsArchived,
                ArchivedAt = Utc(entry.ArchivedAt),
                CreatedAt = Utc(entry.CreatedAt)
            };
            issuedRows[entry.Thumbprint] = row;
            db.IssuedCertificates.Add(row);
        }
        foreach (var entry in manifest.Certificates)
        {
            if (entry.RenewalOfThumbprint != null && issuedRows.TryGetValue(entry.RenewalOfThumbprint, out var renewed)
                && renewed != issuedRows[entry.Thumbprint])
                issuedRows[entry.Thumbprint].RenewalOf = renewed;
        }

        foreach (var entry in manifest.Crls)
        {
            var crlBytes = files[TreeArchive.CrlPath(entry.CaThumbprint, entry.CrlNumber)];
            db.Crls.Add(new Crl
            {
                CaCertificate = cas[entry.CaThumbprint],
                CrlNumber = entry.CrlNumber,
                ThisUpdate = Utc(entry.ThisUpdate),
                NextUpdate = Utc(entry.NextUpdate),
                SignatureAlgorithm = entry.SignatureAlgorithm,
                RawBytes = crlBytes,
                FileName = entry.FileName,
                // Checked here, not taken from the file: the CA's next CRL continues from one it signed.
                SignatureValid = CrlSignature.IsBy(cas[entry.CaThumbprint].X509CertificatePem, crlBytes, entry.CrlNumber),
                ImportedAt = Utc(entry.ImportedAt),
                Revocations = entry.Revocations.Select(r => new CertificateRevocation
                {
                    RevokedCertSerialNumber = r.SerialNumber,
                    RevokedCertThumbprint = r.Thumbprint,
                    RevocationDate = Utc(r.RevocationDate),
                    RevocationReason = r.RevocationReason
                }).ToList()
            });
        }

        // One save: the whole file is stored, or none of it.
        await db.SaveChangesAsync(ct);

        var result = new TreeImportResult(trustDomain!.Id, trustDomain.Name, newCas.Count, manifest.Certificates.Count,
            manifest.Crls.Count, keysImported, profilesCreated) { Warnings = warnings };
        var exportedCa = manifest.ExportedCaThumbprint != null ? cas.GetValueOrDefault(manifest.ExportedCaThumbprint) : null;
        await _audit.RecordAsync(identity, AuditActions.TreeImported,
            exportedCa != null ? AuditTarget.Of(exportedCa) : AuditTarget.Of(trustDomain),
            $"Imported {result.CaCount} CAs, {result.CertificateCount} certificates, {result.CrlCount} CRLs and " +
            $"{result.KeyCount} private keys from an export made {manifest.ExportedAt:u}" +
            $"{(profilesCreated > 0 ? $"; created {profilesCreated} certificate profiles" : "")}." +
            $"{(warnings.Count > 0 ? " " + string.Join(" ", warnings) : "")}", ct: ct);
        _logger.LogInformation("Imported {Scope} export into trust domain '{Name}': {Cas} CAs, {Certs} certificates, {Keys} keys",
            manifest.Scope, trustDomain.Name, result.CaCount, result.CertificateCount, result.KeyCount);
        return result;
    }

    private sealed record ParsedCertificate(string Pem, string Thumbprint, string SerialNumber, DateTime NotBefore, DateTime NotAfter);

    private sealed record CheckResult(
        TreeImportPreview Preview,
        TrustDomain? TargetTrustDomain,
        Dictionary<string, CaCertificate> ExistingIssuers,
        Dictionary<string, CertificateProfile> ExistingProfiles,
        Dictionary<string, ParsedCertificate> Certificates,
        IReadOnlyList<(TrustFramework Framework, string Settings)> Frameworks,
        Dictionary<string, RemoteKey> RemoteKeys,
        Dictionary<string, List<ParsedCertificate>> Superseded);

    /// <summary>A certificate's key in the key store this Sigyll signs with.</summary>
    private sealed record RemoteKey(string Hint, CertSecurityLevel Level);

    /// <summary>
    /// The keys the file says are in a key store, by thumbprint, each looked up there: the file's word for it would
    /// let a certificate claim any key this Sigyll can sign with, and any protection. A key in a store this Sigyll
    /// does not sign with is left out and named in <paramref name="leftOut"/>.
    /// </summary>
    private async Task<Dictionary<string, RemoteKey>> RemoteKeysAsync(
        TreeManifest manifest, Dictionary<string, ParsedCertificate> certificates, TrustDomain? target, bool mayLookUp,
        List<string> heldElsewhere, List<string> leftOut, List<string> problems, CancellationToken ct)
    {
        var found = new Dictionary<string, RemoteKey>(StringComparer.OrdinalIgnoreCase);
        var entries = manifest.Cas.Where(c => !c.HasKey).Select(c => (c.Thumbprint, c.Name, c.StoreProviderHint, IsCa: true))
            .Concat(manifest.Certificates.Where(c => !c.HasKey).Select(c => (c.Thumbprint, c.Name, c.StoreProviderHint, IsCa: false)));
        foreach (var (thumbprint, name, hint, isCa) in entries)
        {
            if (string.IsNullOrEmpty(hint) || !certificates.TryGetValue(thumbprint, out var certificate)) continue;

            var parts = hint.Split(':', 2);
            if (_signingProvider == null || parts.Length != 2 || parts[0] != _signingProvider.ProviderName)
            {
                leftOut.Add(name);
                continue;
            }

            heldElsewhere.Add(name);
            // The name goes into the key store's own addresses.
            if (parts[1].Length == 0 || parts[1].Contains("..") || parts[1].Any(c => char.IsControl(c) || "/\\?#%".Contains(c)))
            {
                problems.Add($"The key of '{name}' has a name that can't be one in {parts[0]}.");
                continue;
            }
            if (!mayLookUp) continue;

            using var parsed = X509Certificate2.CreateFromPem(certificate.Pem);
            using var ecdsa = parsed.GetECDsaPublicKey();
            using var rsa = parsed.GetRSAPublicKey();
            AsymmetricAlgorithm? own = ecdsa;
            own ??= rsa;
            if (own == null)
            {
                problems.Add($"The key of '{name}' is in {parts[0]}, and is not an RSA or ECDSA key, which Sigyll can use there.");
                continue;
            }

            var reference = new SigningKeyReference(parts[0], parts[1], ecdsa != null ? "ECDSA" : "RSA", own.KeySize);
            try
            {
                using var stored = await _signingProvider.GetPublicKeyAsync(reference, ct);
                if (!stored.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(own.ExportSubjectPublicKeyInfo()))
                {
                    problems.Add($"The key '{parts[1]}' in {parts[0]} is not the key of '{name}'.");
                    continue;
                }
                var level = _signingProvider is IKeyProtectionReporter reporter
                    ? await reporter.GetSecurityLevelAsync(reference, ct)
                    : CertSecurityLevel.CloudKms;
                if (isCa && target is { RequireHardwareKeys: true } && !level.IsHardware())
                    problems.Add($"Trust domain '{target.Name}' requires CA keys held in an HSM, and the key of CA '{name}' in {parts[0]} is not.");
                found[thumbprint] = new RemoteKey(hint, level);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                _logger.LogWarning(ex, "Could not look up the key of '{Name}' ({Hint}) for an import", name, hint);
                problems.Add($"The key of '{name}' could not be looked up in {parts[0]}: {ex.Message}");
                // A key store that doesn't answer won't for the rest either.
                if (ex is HttpRequestException { StatusCode: null } or OperationCanceledException) break;
            }
        }
        return found;
    }

    /// <summary>
    /// The frameworks a file's trust domain followed, with their settings as each framework reads them. A file
    /// from before trust frameworks follows TEFCA when it says names may carry an exchange purpose, and none when
    /// it says they may not or says nothing. A framework this Sigyll does not know, settings it cannot read and a
    /// pair that cannot be followed together are <paramref name="problems"/>: such a file is not imported.
    /// </summary>
    internal static List<(TrustFramework Framework, string Settings)> FrameworksOf(ManifestTrustDomain trustDomain, List<string> problems)
    {
        var listed = trustDomain.Frameworks
            ?? (trustDomain.UsesExchangePurposes == true ? [new ManifestFramework { Id = TefcaFramework.FrameworkId }] : []);

        var adopted = new List<(TrustFramework Framework, string Settings)>();
        foreach (var entry in listed)
        {
            if (TrustFrameworks.Find(entry.Id) is not { } framework)
            {
                problems.Add($"The file's trust domain follows a framework this Sigyll does not know ('{entry.Id}'), so its rules could not be kept. " +
                             "Import it into a Sigyll that knows the framework.");
                continue;
            }
            if (adopted.Any(a => a.Framework == framework))
            {
                problems.Add($"The file lists the {framework.Name} framework twice.");
                continue;
            }
            var settings = framework.ReadSettings(entry.Settings?.GetRawText());
            if (!settings.Usable)
            {
                problems.Add($"The file's settings for the {framework.Name} framework can't be used: {settings.Error}");
                continue;
            }
            if (TrustFrameworks.Conflict(framework, adopted.Select(a => a.Framework)) is { } other)
            {
                problems.Add(TrustFrameworks.ConflictMessage(framework, other));
                continue;
            }
            adopted.Add((framework, settings.Json!));
        }
        return adopted;
    }

    /// <summary>Everything that decides whether the file can be imported, read from the file and the database.</summary>
    private async Task<CheckResult> CheckAsync(
        SigyllDbContext db, TreeManifest manifest, IReadOnlyDictionary<string, byte[]> files, int? targetTrustDomainId,
        OperatorIdentity identity, CancellationToken ct)
    {
        var problems = new List<string>();
        var isTrustDomain = manifest.Scope == TreeArchive.TrustDomainScope;
        var name = manifest.TrustDomain.Name?.Trim() ?? string.Empty;

        TrustDomain? target = null;
        // A CA export goes into a trust domain that is here, and follows that trust domain's frameworks.
        List<(TrustFramework Framework, string Settings)> frameworks = [];
        if (isTrustDomain)
        {
            if (name.Length == 0)
                problems.Add("The export names no trust domain.");
            else if (await db.TrustDomains.AnyAsync(t => t.Name == name, ct))
                problems.Add($"A trust domain named '{name}' already exists here. An export is only imported as a new trust domain.");
            if (manifest.Cas.Any(c => c.IssuerOnly))
                problems.Add("A trust domain export can't hold issuer-only CAs.");
            frameworks = FrameworksOf(manifest.TrustDomain, problems);
        }
        else if (targetTrustDomainId is int id)
        {
            target = await db.TrustDomains.FirstOrDefaultAsync(t => t.Id == id, ct);
            if (target == null)
                problems.Add("The trust domain to import into was not found.");
        }
        else
        {
            problems.Add("Choose the trust domain to import this CA into.");
        }

        // The file's own shape: every certificate present, matching its entry, and tied to a CA in the file.
        var certificates = new Dictionary<string, ParsedCertificate>(StringComparer.OrdinalIgnoreCase);
        var entries = manifest.Cas.Select(c => (c.Thumbprint, c.Name, c.HasKey))
            .Concat(manifest.Certificates.Select(c => (c.Thumbprint, c.Name, c.HasKey))).ToList();
        foreach (var (thumbprint, entryName, hasKey) in entries)
        {
            if (string.IsNullOrWhiteSpace(thumbprint) || !thumbprint.All(char.IsAsciiHexDigit))
            {
                problems.Add($"'{entryName}' has no usable thumbprint in the manifest.");
                continue;
            }
            if (certificates.ContainsKey(thumbprint))
            {
                problems.Add($"Certificate {thumbprint} ('{entryName}') is in the manifest twice.");
                continue;
            }
            if (!files.TryGetValue(TreeArchive.CertificatePath(thumbprint), out var pem))
            {
                problems.Add($"The certificate file for '{entryName}' is missing from the zip.");
                continue;
            }
            try
            {
                var text = Encoding.UTF8.GetString(pem);
                using var parsed = X509Certificate2.CreateFromPem(text);
                if (!string.Equals(parsed.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase))
                {
                    problems.Add($"The certificate file for '{entryName}' is not the certificate the manifest names.");
                    continue;
                }
                certificates[thumbprint] = new ParsedCertificate(text, parsed.Thumbprint, parsed.SerialNumber,
                    parsed.NotBefore.ToUniversalTime(), parsed.NotAfter.ToUniversalTime());
            }
            catch (CryptographicException)
            {
                problems.Add($"The certificate file for '{entryName}' can't be read.");
                continue;
            }
            if (hasKey && (manifest.KeyProtection == null || !files.ContainsKey(TreeArchive.KeyPath(thumbprint))))
                problems.Add($"The key file for '{entryName}' is missing from the zip.");
        }

        // The certificates a CA had before it was signed again: the same subject and key as the one it has.
        var superseded = new Dictionary<string, List<ParsedCertificate>>(StringComparer.OrdinalIgnoreCase);
        foreach (var ca in manifest.Cas.Where(c => c.SupersededCertificates is { Count: > 0 } && certificates.ContainsKey(c.Thumbprint)))
        {
            using var current = X509Certificate2.CreateFromPem(certificates[ca.Thumbprint].Pem);
            var earlier = new List<ParsedCertificate>();
            try
            {
                foreach (var pem in ca.SupersededCertificates!)
                {
                    using var parsed = X509Certificate2.CreateFromPem(pem);
                    if (!parsed.SubjectName.RawData.AsSpan().SequenceEqual(current.SubjectName.RawData)
                        || !parsed.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(current.PublicKey.ExportSubjectPublicKeyInfo()))
                        problems.Add($"An earlier certificate of CA '{ca.Name}' in the file is not that CA's.");
                    else if (earlier.All(e => e.Thumbprint != parsed.Thumbprint))
                        earlier.Add(new ParsedCertificate(pem, parsed.Thumbprint, parsed.SerialNumber,
                            parsed.NotBefore.ToUniversalTime(), parsed.NotAfter.ToUniversalTime()));
                }
            }
            catch (CryptographicException)
            {
                problems.Add($"An earlier certificate of CA '{ca.Name}' in the file can't be read.");
            }
            superseded[ca.Thumbprint] = earlier;
        }

        var caThumbprints = manifest.Cas.Select(c => c.Thumbprint).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var ca in manifest.Cas)
        {
            if (ca.ParentThumbprint != null && !caThumbprints.Contains(ca.ParentThumbprint))
                problems.Add($"CA '{ca.Name}' names an issuing CA that is not in the file.");
            if (ca.IssuerOnly && ca.HasKey)
                problems.Add($"CA '{ca.Name}' is marked issuer-only but has a key in the file.");
        }
        if (HasParentCycle(manifest.Cas))
            problems.Add("The CAs in the file issue each other in a loop.");
        foreach (var issued in manifest.Certificates.Where(c => !caThumbprints.Contains(c.IssuerThumbprint)))
            problems.Add($"Certificate '{issued.Name}' names an issuing CA that is not in the file.");
        foreach (var crl in manifest.Crls)
        {
            if (!caThumbprints.Contains(crl.CaThumbprint))
                problems.Add($"CRL #{crl.CrlNumber} names a CA that is not in the file.");
            else if (!files.ContainsKey(TreeArchive.CrlPath(crl.CaThumbprint, crl.CrlNumber)))
                problems.Add($"The file for CRL #{crl.CrlNumber} is missing from the zip.");
        }
        if (manifest.Profiles.Any(p => string.IsNullOrWhiteSpace(p.Name)))
            problems.Add("A certificate profile in the file has no name.");

        // What is already stored. Thumbprints are unique across all trust domains.
        var thumbprints = certificates.Keys.ToList();
        var storedCas = await db.CaCertificates.Include(c => c.TrustDomain)
            .Where(c => thumbprints.Contains(c.Thumbprint)).ToListAsync(ct);
        var storedIssued = await db.IssuedCertificates.Include(c => c.IssuingCaCertificate).ThenInclude(c => c.TrustDomain)
            .Where(c => thumbprints.Contains(c.Thumbprint)).ToListAsync(ct);

        var existingIssuers = new Dictionary<string, CaCertificate>(StringComparer.OrdinalIgnoreCase);
        var issuerOnly = manifest.Cas.Where(c => c.IssuerOnly).Select(c => c.Thumbprint).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var already = new List<string>();
        foreach (var stored in storedCas)
        {
            // A CA above the exported one may already be where the export is going; it is used as it is.
            if (issuerOnly.Contains(stored.Thumbprint) && target != null && stored.TrustDomainId == target.Id)
                existingIssuers[stored.Thumbprint] = stored;
            else
                already.Add($"'{stored.Name}' (trust domain '{stored.TrustDomain.Name}')");
        }
        already.AddRange(storedIssued.Select(c => $"'{c.Name}' (trust domain '{c.IssuingCaCertificate.TrustDomain.Name}')"));
        if (already.Count > 0)
        {
            var shown = string.Join(", ", already.Take(5));
            problems.Add($"{already.Count} of the file's certificates are already stored here, and an import doesn't merge: " +
                         $"{shown}{(already.Count > 5 ? ", and others" : "")}.");
        }

        if (target is { RequireHardwareKeys: true })
        {
            foreach (var ca in manifest.Cas.Where(c => c.HasKey))
                problems.Add($"Trust domain '{target.Name}' requires CA keys held in an HSM, and the file holds the key of CA '{ca.Name}'.");
        }

        // The profiles the file brings, and those its trust domain offers by name.
        var profileNames = manifest.Profiles.Select(p => p.Name)
            .Concat(manifest.TrustDomain.CertificateProfiles ?? []).Distinct().ToList();
        var existingProfiles = await db.CertificateProfiles.Where(p => profileNames.Contains(p.Name)).ToDictionaryAsync(p => p.Name, ct);
        // A profile the file brings that is here under another name is found by its id, which a rename leaves alone.
        var broughtById = manifest.Profiles.Where(p => !existingProfiles.ContainsKey(p.Name))
            .GroupBy(p => p.PublicId, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Select(p => p.Name).ToList(), StringComparer.Ordinal);
        if (broughtById.Count > 0)
        {
            foreach (var here in await db.CertificateProfiles.Where(p => broughtById.Keys.Contains(p.PublicId)).ToListAsync(ct))
            {
                foreach (var broughtName in broughtById[here.PublicId])
                    existingProfiles[broughtName] = here;
            }
            // The id of a profile merged here since leads to the one that stayed; made again, it would take that id over.
            foreach (var merged in await db.CertificateProfileFormerNames.Include(f => f.CertificateProfile)
                         .Where(f => f.PublicId != null && broughtById.Keys.Contains(f.PublicId)).ToListAsync(ct))
            {
                foreach (var broughtName in broughtById[merged.PublicId!])
                    existingProfiles.TryAdd(broughtName, merged.CertificateProfile);
            }
        }

        // A profile the file brings is held to what the profile editor accepts.
        var newProfiles = manifest.Profiles.Where(p => !existingProfiles.ContainsKey(p.Name)).ToList();
        foreach (var profile in newProfiles)
        {
            if (CertificateProfileService.Settle(profile) is { } problem)
                problems.Add($"Certificate profile '{profile.Name}' can't be created: {problem}");
        }

        List<string> heldElsewhere = [], leftOut = [];
        var remoteKeys = await RemoteKeysAsync(
            manifest, certificates, target, identity.Has(Permission.Administer), heldElsewhere, leftOut, problems, ct);

        var needsAdministrator = new List<string>();
        if (isTrustDomain)
            needsAdministrator.Add("it creates a trust domain");
        if (newProfiles.Count > 0)
            needsAdministrator.Add("it creates certificate profiles");
        if (heldElsewhere.Count > 0)
            needsAdministrator.Add("it names keys in the key store Sigyll signs with");

        var exportedCaName = manifest.ExportedCaThumbprint != null
            ? manifest.Cas.FirstOrDefault(c => string.Equals(c.Thumbprint, manifest.ExportedCaThumbprint, StringComparison.OrdinalIgnoreCase))?.Name
            : null;
        var preview = new TreeImportPreview(
            isTrustDomain,
            isTrustDomain ? name : target?.Name ?? name,
            exportedCaName,
            manifest.ExportedAt,
            manifest.Cas.Count(c => !c.IssuerOnly),
            manifest.Cas.Count(c => c.IssuerOnly),
            manifest.Certificates.Count,
            manifest.Crls.Count,
            entries.Count(e => e.HasKey),
            manifest.TrustDomain.BaseUrls,
            newProfiles.Select(p => p.Name).ToList(),
            heldElsewhere,
            problems)
        {
            KeysLeftOut = leftOut,
            NeedsAdministratorBecause = needsAdministrator,
        };
        return new CheckResult(preview, target, existingIssuers, existingProfiles, certificates, frameworks, remoteKeys, superseded);
    }

    private static bool HasParentCycle(List<ManifestCa> cas)
    {
        var parentOf = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var ca in cas) parentOf.TryAdd(ca.Thumbprint, ca.ParentThumbprint);
        foreach (var ca in cas)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (var next = ca.Thumbprint; next != null; next = parentOf.GetValueOrDefault(next))
            {
                if (!seen.Add(next)) return true;
            }
        }
        return false;
    }

    private static DateTime Utc(DateTime value) =>
        value.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(value, DateTimeKind.Utc) : value.ToUniversalTime();

    private static DateTime? Utc(DateTime? value) => value is DateTime v ? Utc(v) : null;
}
