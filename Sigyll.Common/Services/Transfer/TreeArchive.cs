#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Sigyll.Common.Data.Entities;

namespace Sigyll.Common.Services.Transfer;

/// <summary>
/// The file one Sigyll instance exports and another imports: a zip holding <c>manifest.json</c>, each certificate
/// as PEM, each CRL as DER and, when the operator asked for them, the private keys Sigyll holds. Keys are
/// encrypted with a password the operator types (<see cref="TreeKeyEnvelope"/>); everything else is readable.
/// </summary>
public static class TreeArchive
{
    public const int FormatVersion = 1;
    public const string ManifestName = "manifest.json";
    public const string TrustDomainScope = "TrustDomain";
    public const string CaScope = "Ca";

    /// <summary>
    /// The length below which the export dialog warns that the password is short. Any password is accepted, as for
    /// the other key files Sigyll writes; the operator decides what the file is worth.
    /// </summary>
    public const int RecommendedPasswordLength = 12;

    private const int MaxEntries = 200_000;
    private const long MaxEntryBytes = 64L * 1024 * 1024;
    private const long MaxTotalBytes = 512L * 1024 * 1024;

    public static string CertificatePath(string thumbprint) => $"certificates/{thumbprint}.pem";
    public static string KeyPath(string thumbprint) => $"keys/{thumbprint}.key";
    public static string CrlPath(string caThumbprint, long crlNumber) => $"crls/{caThumbprint}-{crlNumber}.crl";

    public static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
        TypeInfoResolver = new DefaultJsonTypeInfoResolver { Modifiers = { ProfileWithoutDatabaseFields } }
    };

    /// <summary>A framework's stored settings as the manifest carries them; an empty object when they cannot be read as JSON.</summary>
    internal static JsonElement SettingsElement(string? settings)
    {
        try
        {
            using var document = JsonDocument.Parse(string.IsNullOrWhiteSpace(settings) ? "{}" : settings);
            return document.RootElement.Clone();
        }
        catch (JsonException)
        {
            using var empty = JsonDocument.Parse("{}");
            return empty.RootElement.Clone();
        }
    }

    /// <summary>A profile travels as its settings: not its row id, and not the rows that point at it.</summary>
    private static void ProfileWithoutDatabaseFields(JsonTypeInfo info)
    {
        if (info.Type != typeof(CertificateProfile)) return;
        foreach (var property in info.Properties.ToList())
        {
            if (property.Name is "id" or "issuedCertificates" or "sanLists" or "formerNames")
                info.Properties.Remove(property);
        }
    }

    /// <summary>Reads a zip's manifest and files into memory, refusing one that isn't a Sigyll export.</summary>
    /// <exception cref="InvalidDataException">The file is not a zip, has no manifest, is a newer format, or is too large.</exception>
    public static (TreeManifest Manifest, IReadOnlyDictionary<string, byte[]> Files) Read(byte[] zip)
    {
        var files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        ZipArchive archive;
        try
        {
            archive = new ZipArchive(new MemoryStream(zip, writable: false), ZipArchiveMode.Read);
        }
        catch (InvalidDataException)
        {
            throw new InvalidDataException("The file is not a zip file.");
        }

        using (archive)
        {
            if (archive.Entries.Count > MaxEntries)
                throw new InvalidDataException("The file holds too many entries to be a Sigyll export.");

            long total = 0;
            var chunk = new byte[81920];
            foreach (var entry in archive.Entries)
            {
                if (entry.FullName.EndsWith('/')) continue;
                using var buffer = new MemoryStream();
                try
                {
                    using var stream = entry.Open();
                    int read;
                    // The sizes a zip declares can lie, so count what actually comes out.
                    while ((read = stream.Read(chunk, 0, chunk.Length)) > 0)
                    {
                        total += read;
                        if (buffer.Length + read > MaxEntryBytes || total > MaxTotalBytes)
                            throw new InvalidDataException("The file is too large to import.");
                        buffer.Write(chunk, 0, read);
                    }
                }
                catch (InvalidDataException ex) when (!ex.Message.StartsWith("The file is too large", StringComparison.Ordinal))
                {
                    throw new InvalidDataException($"The zip file is damaged: '{entry.FullName}' can't be read.");
                }
                files[entry.FullName] = buffer.ToArray();
            }
        }

        if (!files.TryGetValue(ManifestName, out var manifestBytes))
            throw new InvalidDataException($"The zip has no {ManifestName}, so it is not a Sigyll export.");

        TreeManifest? manifest;
        try
        {
            manifest = JsonSerializer.Deserialize<TreeManifest>(manifestBytes, Json);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"The zip's {ManifestName} can't be read: {ex.Message}");
        }

        if (manifest?.TrustDomain == null || manifest.Scope is not (TrustDomainScope or CaScope))
            throw new InvalidDataException($"The zip's {ManifestName} is not a Sigyll export manifest.");
        if (manifest.FormatVersion != FormatVersion)
            throw new InvalidDataException(
                $"The export is format {manifest.FormatVersion}; this Sigyll reads format {FormatVersion}.");

        return (manifest, files);
    }

    /// <summary>Writes the manifest and files as a zip.</summary>
    public static byte[] Write(TreeManifest manifest, IEnumerable<KeyValuePair<string, byte[]>> files)
    {
        using var output = new MemoryStream();
        using (var archive = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true))
        {
            Add(archive, ManifestName, JsonSerializer.SerializeToUtf8Bytes(manifest, Json));
            foreach (var (name, bytes) in files)
                Add(archive, name, bytes);
        }
        return output.ToArray();
    }

    private static void Add(ZipArchive archive, string name, byte[] bytes)
    {
        var entry = archive.CreateEntry(name, CompressionLevel.Optimal);
        using var stream = entry.Open();
        stream.Write(bytes);
    }
}

/// <summary>What an export holds, and how its pieces fit together. Certificates are tied by thumbprint, never by row id.</summary>
public sealed class TreeManifest
{
    public int FormatVersion { get; set; } = TreeArchive.FormatVersion;
    public DateTime ExportedAt { get; set; }

    /// <summary><see cref="TreeArchive.TrustDomainScope"/> or <see cref="TreeArchive.CaScope"/>.</summary>
    public string Scope { get; set; } = TreeArchive.TrustDomainScope;

    /// <summary>For a CA export, the CA that was exported with everything under it.</summary>
    public string? ExportedCaThumbprint { get; set; }

    public ManifestTrustDomain TrustDomain { get; set; } = null!;

    /// <summary>Present when the export holds keys: how the password becomes the key that opens them.</summary>
    public ManifestKeyProtection? KeyProtection { get; set; }

    public List<CertificateProfile> Profiles { get; set; } = [];
    public List<ManifestCa> Cas { get; set; } = [];
    public List<ManifestCertificate> Certificates { get; set; } = [];
    public List<ManifestCrl> Crls { get; set; } = [];
}

/// <summary>A trust domain's settings. Where it publishes and its Vault settings belong to an instance and stay behind.</summary>
public sealed class ManifestTrustDomain
{
    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }
    public int CrlValidityDays { get; set; } = 7;
    public bool Enabled { get; set; } = true;
    public bool RequireHardwareKeys { get; set; }
    public PqcChainPolicy PqcChainPolicy { get; set; }

    /// <summary>Whether the CA makes keys for the portal's API clients. Null in a file from before the setting existed.</summary>
    public bool? ApiSoftwareP12 { get; set; }

    /// <summary>Whether that P12 holds the root too. Null in a file from before the setting existed.</summary>
    public bool? ApiP12IncludesRoot { get; set; }

    /// <summary>
    /// Read only, never written: a file from before trust frameworks said here whether names may carry an exchange
    /// purpose. True in such a file means the trust domain follows the TEFCA framework.
    /// </summary>
    public bool? UsesExchangePurposes { get; set; }

    /// <summary>
    /// The trust frameworks the trust domain adopted, each with its settings. Null in a file from before trust
    /// frameworks; <see cref="UsesExchangePurposes"/> then says the one thing such a file could.
    /// </summary>
    public List<ManifestFramework>? Frameworks { get; set; }

    /// <summary>
    /// The names of the certificate profiles the trust domain offers. Null in a file from before a trust domain
    /// had its own list; the imported trust domain then offers every profile, as a new one does.
    /// </summary>
    public List<string>? CertificateProfiles { get; set; }

    public List<string> BaseUrls { get; set; } = [];
}

/// <summary>A trust framework a trust domain adopted: the framework's id, and its settings there in the framework's own shape.</summary>
public sealed class ManifestFramework
{
    public string Id { get; set; } = string.Empty;
    public JsonElement? Settings { get; set; }
}

public sealed class ManifestKeyProtection
{
    public string Kdf { get; set; } = TreeKeyEnvelope.KdfName;
    public int Iterations { get; set; }
    public string Salt { get; set; } = string.Empty;
    public string Cipher { get; set; } = TreeKeyEnvelope.CipherName;

    /// <summary>A known value sealed with the key, so a wrong password is caught before anything is imported.</summary>
    public string Check { get; set; } = string.Empty;
}

/// <summary>One of a CA's published addresses.</summary>
public sealed class ManifestCaAddress
{
    public CaAddressKind Kind { get; set; }
    public string Url { get; set; } = string.Empty;

    /// <summary>Certificates the CA issues name it; otherwise it is only published at.</summary>
    public bool IsWritten { get; set; }
}

public sealed class ManifestCa
{
    public string Thumbprint { get; set; } = string.Empty;
    public string? ParentThumbprint { get; set; }
    public string? RenewalOfThumbprint { get; set; }

    /// <summary>
    /// A CA above the one that was exported. It is here so the exported CA has its issuers wherever it lands; it
    /// comes without a key, CRLs or the certificates it issued.
    /// </summary>
    public bool IssuerOnly { get; set; }

    /// <summary>The certificate profile the CA certificate was made with, by name. Null when none is on record.</summary>
    public string? ProfileName { get; set; }

    public string Name { get; set; } = string.Empty;
    public string Subject { get; set; } = string.Empty;
    public string KeyAlgorithm { get; set; } = "RSA";
    public int KeySize { get; set; }
    public string? CrlDistributionPoint { get; set; }
    public string? AuthorityInfoAccessUri { get; set; }

    /// <summary>
    /// Where the CA's CRL and certificate are published, and which of those its certificates name. Null in an
    /// export made before addresses belonged to the CA: the CA then gets its first addresses where it lands.
    /// </summary>
    public List<ManifestCaAddress>? PublishedAddresses { get; set; }

    /// <summary>
    /// The certificates (PEM) the CA had before it was signed again with the same key, which are revoked along with
    /// it. Null in an export made before they were kept.
    /// </summary>
    public List<string>? SupersededCertificates { get; set; }

    /// <summary>
    /// The hash the CA signs with (SHA256, SHA384, SHA512). Null for a post-quantum CA, and in an export made
    /// before the hash belonged to the CA: the CA then gets the hash its certificate profiles used where it lands.
    /// </summary>
    public string? SignatureHash { get; set; }

    public CertSecurityLevel CertSecurityLevel { get; set; }

    /// <summary>For a key held outside Sigyll (Vault Transit, KMS, an HSM): which store and which key. Not key material.</summary>
    public string? StoreProviderHint { get; set; }

    /// <summary>The zip holds this certificate's key, at <see cref="TreeArchive.KeyPath"/>.</summary>
    public bool HasKey { get; set; }

    public bool IsRevoked { get; set; }
    public DateTime? RevokedAt { get; set; }
    public int RevocationReason { get; set; }
    public int Version { get; set; } = 1;
    public bool Enabled { get; set; } = true;
    public bool AutoRenew { get; set; } = true;
    public bool IsArchived { get; set; }
    public DateTime? ArchivedAt { get; set; }
    public DateTime CreatedAt { get; set; }
}

public sealed class ManifestCertificate
{
    public string Thumbprint { get; set; } = string.Empty;
    public string IssuerThumbprint { get; set; } = string.Empty;
    public string? RenewalOfThumbprint { get; set; }
    public string? ProfileName { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Subject { get; set; } = string.Empty;
    public string? SubjectAltNames { get; set; }
    public string KeyAlgorithm { get; set; } = "RSA";
    public int KeySize { get; set; }
    public CertSecurityLevel CertSecurityLevel { get; set; }
    public string? StoreProviderHint { get; set; }
    public bool HasKey { get; set; }
    public bool IsRevoked { get; set; }
    public DateTime? RevokedAt { get; set; }
    public int RevocationReason { get; set; }
    public int Version { get; set; } = 1;
    public bool Enabled { get; set; } = true;
    public bool AutoRenew { get; set; } = true;
    public bool IsArchived { get; set; }
    public DateTime? ArchivedAt { get; set; }
    public DateTime CreatedAt { get; set; }
}

public sealed class ManifestCrl
{
    public string CaThumbprint { get; set; } = string.Empty;
    public long CrlNumber { get; set; }
    public DateTime ThisUpdate { get; set; }
    public DateTime NextUpdate { get; set; }
    public string SignatureAlgorithm { get; set; } = string.Empty;
    public string? FileName { get; set; }
    public bool SignatureValid { get; set; }
    public DateTime ImportedAt { get; set; }
    public List<ManifestRevocation> Revocations { get; set; } = [];
}

public sealed class ManifestRevocation
{
    public string SerialNumber { get; set; } = string.Empty;
    public string? Thumbprint { get; set; }
    public DateTime RevocationDate { get; set; }
    public int RevocationReason { get; set; }
}

/// <summary>A stored key as it travels: the PKCS #12 file Sigyll holds and the password that opens it.</summary>
public sealed record TreeStoredKey(byte[] P12, string? Password);

/// <summary>
/// Encrypts each key in an export with AES-256-GCM, under a key derived from the operator's password with
/// PBKDF2-HMAC-SHA256. The certificate's thumbprint is bound in, so a key file can't be moved to another
/// certificate. Sigyll never stores the password.
/// </summary>
public static class TreeKeyEnvelope
{
    public const string KdfName = "PBKDF2-HMAC-SHA256";
    public const string CipherName = "AES-256-GCM";
    public const int Iterations = 600_000;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const string CheckLabel = "sigyll-export-check";

    /// <summary>Starts an export: a new salt, the key it gives with <paramref name="password"/>, and what the manifest records.</summary>
    public static (byte[] Key, ManifestKeyProtection Protection) Create(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var key = Derive(password, salt, Iterations);
        return (key, new ManifestKeyProtection
        {
            Iterations = Iterations,
            Salt = Convert.ToBase64String(salt),
            Check = Convert.ToBase64String(Seal(key, CheckLabel, Encoding.UTF8.GetBytes(CheckLabel)))
        });
    }

    /// <summary>The key for an export being imported, or null when <paramref name="password"/> is not the one it was made with.</summary>
    public static byte[]? Open(ManifestKeyProtection protection, string password)
    {
        if (protection.Kdf != KdfName || protection.Cipher != CipherName || protection.Iterations is < 1 or > 10_000_000)
            throw new InvalidDataException("The export protects its keys in a way this Sigyll doesn't read.");
        byte[] key;
        try
        {
            key = Derive(password, Convert.FromBase64String(protection.Salt), protection.Iterations);
            Unseal(key, CheckLabel, Convert.FromBase64String(protection.Check));
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or ArgumentException)
        {
            return null;
        }
        return key;
    }

    public static byte[] SealKey(byte[] key, string thumbprint, TreeStoredKey stored) =>
        Seal(key, thumbprint, JsonSerializer.SerializeToUtf8Bytes(stored));

    /// <exception cref="CryptographicException">The key file was changed, or belongs to another certificate.</exception>
    public static TreeStoredKey OpenKey(byte[] key, string thumbprint, byte[] sealedKey) =>
        JsonSerializer.Deserialize<TreeStoredKey>(Unseal(key, thumbprint, sealedKey))
        ?? throw new CryptographicException("The key file is empty.");

    private static byte[] Derive(string password, byte[] salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, 32);

    private static byte[] Seal(byte[] key, string label, byte[] plaintext)
    {
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var output = new byte[NonceSize + TagSize + plaintext.Length];
        nonce.CopyTo(output, 0);
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext, output.AsSpan(NonceSize + TagSize), output.AsSpan(NonceSize, TagSize),
            Encoding.UTF8.GetBytes(label.ToUpperInvariant()));
        return output;
    }

    private static byte[] Unseal(byte[] key, string label, byte[] sealedBytes)
    {
        if (sealedBytes.Length < NonceSize + TagSize)
            throw new CryptographicException("The encrypted value is too short.");
        var plaintext = new byte[sealedBytes.Length - NonceSize - TagSize];
        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(sealedBytes.AsSpan(0, NonceSize), sealedBytes.AsSpan(NonceSize + TagSize),
            sealedBytes.AsSpan(NonceSize, TagSize), plaintext, Encoding.UTF8.GetBytes(label.ToUpperInvariant()));
        return plaintext;
    }
}
