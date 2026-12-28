#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Pqc;

namespace Sigyll.Common.Services.Signing;

/// <summary>
/// The hash a CA signs with. It belongs to the CA: every certificate and CRL one CA signs uses the same hash, whatever
/// certificate profile the certificate came from. A CA with no hash chosen uses the one that goes with its key (RSA
/// and P-256: SHA-256, P-384: SHA-384, P-521: SHA-512). A post-quantum CA uses none: its algorithm has its own.
/// Everything that signs with a CA's key asks here.
/// </summary>
public static class CaSignatureHash
{
    public const string Sha256 = "SHA256";
    public const string Sha384 = "SHA384";
    public const string Sha512 = "SHA512";

    /// <summary>The hashes a CA can be set to sign with.</summary>
    public static IReadOnlyList<string> Choices { get; } = [Sha256, Sha384, Sha512];

    /// <summary>The identity the audit trail shows when Sigyll gives a CA its hash itself.</summary>
    public static OperatorIdentity FillActor { get; } = OperatorIdentity.System("signature-hash-fill");

    /// <summary>Whether a key of this algorithm signs with a hash that can be chosen; a post-quantum key does not.</summary>
    public static bool Applies(string? keyAlgorithm) => !PqcAlgorithms.IsPqc(keyAlgorithm);

    /// <summary>The name as stored (SHA256, SHA384, SHA512), or null when it is none of them.</summary>
    public static string? Normalize(string? name) =>
        Choices.FirstOrDefault(c => c.Equals(name?.Trim().Replace("-", ""), StringComparison.OrdinalIgnoreCase));

    /// <summary>The name as people write it: SHA-256.</summary>
    public static string Display(string name) => name.Insert(3, "-");

    /// <summary>The hash that goes with a key: its strength matches the key's. Null for a post-quantum key.</summary>
    public static string? DefaultFor(string? keyAlgorithm, int keySize)
    {
        if (!Applies(keyAlgorithm))
            return null;
        if (!string.Equals(keyAlgorithm, "ECDSA", StringComparison.OrdinalIgnoreCase))
            return Sha256;
        return keySize switch
        {
            >= 521 => Sha512,
            >= 384 => Sha384,
            _ => Sha256,
        };
    }

    /// <summary>The hash that goes with the key a profile makes; for a certificate that signs itself.</summary>
    public static HashAlgorithmName ForKeyOf(CertificateProfile profile) =>
        Named(DefaultFor(profile.KeyAlgorithm, profile.EcdsaCurve switch
        {
            "nistP256" => 256,
            "nistP521" => 521,
            "nistP384" => 384,
            // An ECDSA profile that names no curve makes a P-384 key, whatever its size says.
            _ when string.Equals(profile.KeyAlgorithm, "ECDSA", StringComparison.OrdinalIgnoreCase) => 384,
            _ => profile.KeySize,
        }));

    /// <summary>The hash that goes with a certificate's own key; for an issuer that is not a stored CA.</summary>
    public static HashAlgorithmName ForKeyOf(X509Certificate2 issuer)
    {
        var described = PqcAlgorithms.DescribeCertificate(issuer);
        return Named(DefaultFor(described.Algorithm, described.KeySize));
    }

    /// <summary>The hash the CA signs with, by name; null for a post-quantum CA.</summary>
    public static string? NameOf(CaCertificate ca) =>
        Applies(ca.KeyAlgorithm) ? Normalize(ca.SignatureHash) ?? DefaultFor(ca.KeyAlgorithm, ca.KeySize) : null;

    /// <summary>
    /// The hash the CA signs with. A post-quantum CA gets SHA-256, which its signature ignores: the APIs that build
    /// a certificate ask for a hash whoever signs.
    /// </summary>
    public static HashAlgorithmName Of(CaCertificate ca) => Named(NameOf(ca));

    private static HashAlgorithmName Named(string? name) => name switch
    {
        Sha384 => HashAlgorithmName.SHA384,
        Sha512 => HashAlgorithmName.SHA512,
        _ => HashAlgorithmName.SHA256,
    };

    /// <summary>
    /// Gives every CA from before the hash belonged to the CA the hash its certificates were signed with until now,
    /// so nothing changes without being said. That was the certificate profile's: where the profiles the CA's trust
    /// domain offers for certificates a CA signs all named one hash, the CA gets it. Where they named different ones
    /// or there are none, the CA gets the hash that goes with its key. Each is recorded in the audit trail. Run at
    /// start-up; a CA is handled once. Returns how many CAs were given a hash.
    /// </summary>
    public static async Task<int> FillAllAsync(SigyllDbContext db, CancellationToken ct = default)
    {
        var pending = await db.CaCertificates.Where(c => c.SignatureHashPending).OrderBy(c => c.Id).ToListAsync(ct);
        if (pending.Count == 0)
            return 0;

        var filled = 0;
        var usedByTrustDomain = new Dictionary<int, List<(string Profile, string Hash)>>();
        foreach (var ca in pending)
        {
            ca.SignatureHashPending = false;
            if (!Applies(ca.KeyAlgorithm))
                continue;

            if (!usedByTrustDomain.TryGetValue(ca.TrustDomainId, out var used))
            {
                used = (await TrustDomainProfiles.OfferedIn(db, ca.TrustDomainId).AsNoTracking()
                        .Where(p => p.CertificateType != CertificateType.RootCa)
                        .OrderBy(p => p.Name)
                        .Select(p => new { p.Name, p.HashAlgorithm })
                        .ToListAsync(ct))
                    .Select(p => (p.Name, Hash: Normalize(p.HashAlgorithm)))
                    .Where(p => p.Hash != null)
                    .Select(p => (p.Name, p.Hash!))
                    .ToList();
                usedByTrustDomain[ca.TrustDomainId] = used;
            }

            var keyDefault = DefaultFor(ca.KeyAlgorithm, ca.KeySize)!;
            var hashes = used.Select(p => p.Hash).Distinct().ToList();
            string detail;
            if (hashes.Count == 1)
            {
                ca.SignatureHash = hashes[0];
                detail = $"Signature hash set to {Display(hashes[0])}, the hash every certificate profile its trust domain offers used.";
            }
            else if (hashes.Count == 0)
            {
                ca.SignatureHash = null;
                detail = $"Signature hash set to {Display(keyDefault)}, the one that goes with its key: its trust domain offers no certificate profile that named a hash.";
            }
            else
            {
                ca.SignatureHash = null;
                detail = $"Signature hash set to {Display(keyDefault)}, the one that goes with its key: the certificate profiles its trust domain offers named different ones ("
                    + string.Join("; ", hashes.Select(h => $"{Display(h)}: {string.Join(", ", used.Where(p => p.Hash == h).Select(p => p.Profile))}"))
                    + "). Certificates from a profile that named another hash are signed differently from now on.";
            }

            db.AuditEvents.Add(new AuditEvent
            {
                Actor = FillActor.Name, ActorIsSystem = true, Action = AuditActions.CaSignatureHashSet, Succeeded = true,
                EntityType = "CaCertificate", EntityId = ca.Id, EntityName = ca.Name, Subject = ca.Subject,
                Thumbprint = ca.Thumbprint, TrustDomainId = ca.TrustDomainId,
                Detail = detail.Length > 2000 ? detail[..2000] : detail,
            });
            filled++;
        }

        // The hashes and their records go in together, so there is never one without the other.
        await db.SaveChangesAsync(ct);
        return filled;
    }
}

/// <summary>A CA's signature hash as its page shows it.</summary>
/// <param name="Applies">False for a post-quantum CA, which signs with no hash that can be chosen.</param>
/// <param name="Hash">The hash it signs with; null when none applies.</param>
/// <param name="Chosen">The hash was chosen for this CA; otherwise it follows the key.</param>
/// <param name="KeyDefault">The hash that goes with the CA's key.</param>
/// <param name="FixedByKeyService">The key is held in a key service, which may accept only the hash the key was made for.</param>
public sealed record CaSignatureHashView(
    int CaId, string CaName, string Key, bool Applies, string? Hash, bool Chosen, string? KeyDefault, bool FixedByKeyService);

/// <summary>Shows and changes the hash a CA signs with (<see cref="CaSignatureHash"/>).</summary>
public class CaSignatureHashService(
    IDbContextFactory<SigyllDbContext> dbFactory,
    IOperatorContext operatorContext,
    AuditTrail audit)
{
    public async Task<CaSignatureHashView?> GetAsync(int caId, CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.View);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var ca = await db.CaCertificates.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId, ct);
        if (ca == null)
            return null;

        return new CaSignatureHashView(ca.Id, ca.Name, ProfileKeys.NameOf(ca.KeyAlgorithm, ca.KeySize, null),
            CaSignatureHash.Applies(ca.KeyAlgorithm), CaSignatureHash.NameOf(ca), CaSignatureHash.Normalize(ca.SignatureHash) != null,
            CaSignatureHash.DefaultFor(ca.KeyAlgorithm, ca.KeySize), !string.IsNullOrEmpty(ca.StoreProviderHint));
    }

    /// <summary>
    /// Sets the hash the CA signs with from now on; null goes back to the one that goes with its key. Certificates
    /// and CRLs already signed stay as they are. Returns why nothing was changed, or null when it was.
    /// </summary>
    public async Task<string?> SetAsync(int caId, string? hash, CancellationToken ct = default)
    {
        var identity = await operatorContext.DemandAsync(Permission.Administer);

        var chosen = CaSignatureHash.Normalize(hash);
        if (!string.IsNullOrWhiteSpace(hash) && chosen == null)
            return $"'{hash}' is not a hash a CA can sign with. Choose one of {string.Join(", ", CaSignatureHash.Choices.Select(CaSignatureHash.Display))}.";

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var ca = await db.CaCertificates.FirstOrDefaultAsync(c => c.Id == caId, ct);
        if (ca == null)
            return "The CA was not found.";
        if (!CaSignatureHash.Applies(ca.KeyAlgorithm))
            return $"A {ca.KeyAlgorithm} CA signs with no hash that can be chosen.";

        var before = Describe(ca);
        if (CaSignatureHash.Normalize(ca.SignatureHash) == chosen)
            return null;

        ca.SignatureHash = chosen;
        ca.SignatureHashPending = false;
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(identity, AuditActions.CaSignatureHashChanged, "CaCertificate", caId,
            $"Signature hash changed. Now: {Describe(ca)}. Before: {before}. Certificates and CRLs signed from now on use it; those already signed stay as they are.",
            ct: ct);
        return null;

        static string Describe(CaCertificate ca) =>
            CaSignatureHash.Display(CaSignatureHash.NameOf(ca)!)
            + (CaSignatureHash.Normalize(ca.SignatureHash) == null ? " (the one that goes with its key)" : " (chosen)");
    }
}
