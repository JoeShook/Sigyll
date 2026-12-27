#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services.Pqc;

namespace Sigyll.Common.Services;

/// <summary>One kind of key, as a certificate profile stores it.</summary>
/// <param name="Algorithm">"RSA", "ECDSA", or a post-quantum parameter set such as "ML-DSA-65".</param>
/// <param name="KeySize">RSA bits; a post-quantum parameter set's number; 0 for ECDSA.</param>
/// <param name="EcdsaCurve">"nistP256", "nistP384" or "nistP521" for ECDSA; otherwise null.</param>
public readonly record struct ProfileKey(string Algorithm, int KeySize, string? EcdsaCurve);

/// <summary>
/// The keys a certificate profile allows. A profile says what a certificate is for; more than one kind of key can
/// serve that purpose, so a profile carries a list of key names and one default, the key Sigyll makes when nobody
/// asks for another. Every way a certificate is issued is held to the list: a key Sigyll makes, a requester's CSR,
/// an API client's order and a recipe's entry.
///
/// A key's name is what API clients already send: <c>RSA-2048</c>, <c>ECDSA-P384</c>, or a post-quantum parameter
/// set by its own name (<c>ML-DSA-65</c>, <c>ML-KEM-1024</c>, <c>SLH-DSA-SHA2-128s</c>, a composite's id).
/// </summary>
public static class ProfileKeys
{
    /// <summary>The smallest and largest RSA key a name may give.</summary>
    public const int MinRsaBits = 2048, MaxRsaBits = 16384;

    private const char Separator = ';';

    private static readonly string[] ClassicalNames =
        ["RSA-2048", "RSA-3072", "RSA-4096", "ECDSA-P256", "ECDSA-P384", "ECDSA-P521"];

    private static readonly string[] AllNames =
        [.. ClassicalNames, .. PqcAlgorithms.ParameterSets.Select(p => p.Id)];

    /// <summary>Every key a profile's form offers, classical first.</summary>
    public static IReadOnlyList<string> All => AllNames;

    /// <summary>The key of that name, or null when the name is not a key's.</summary>
    public static ProfileKey? Parse(string? name)
    {
        var text = name?.Trim();
        if (string.IsNullOrEmpty(text)) return null;

        if (PqcAlgorithms.TryGet(text, out var pqc))
            return new ProfileKey(pqc.Id, pqc.KeySize, null);

        if (text.StartsWith("RSA-", StringComparison.OrdinalIgnoreCase)
            && int.TryParse(text.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out var bits)
            && bits is >= MinRsaBits and <= MaxRsaBits)
            return new ProfileKey("RSA", bits, null);

        return text.ToUpperInvariant() switch
        {
            "ECDSA-P256" => new ProfileKey("ECDSA", 0, "nistP256"),
            "ECDSA-P384" => new ProfileKey("ECDSA", 0, "nistP384"),
            "ECDSA-P521" => new ProfileKey("ECDSA", 0, "nistP521"),
            _ => null,
        };
    }

    /// <summary>The name written one way, or null when it is not a key's: <c>rsa-2048</c> is <c>RSA-2048</c>.</summary>
    public static string? Normalize(string? name) => Parse(name) is { } key ? NameOf(key) : null;

    public static string NameOf(ProfileKey key) => NameOf(key.Algorithm, key.KeySize, key.EcdsaCurve);

    /// <summary>The name of a key stored as an algorithm, a size and, for ECDSA, a curve.</summary>
    public static string NameOf(string? algorithm, int keySize, string? ecdsaCurve)
    {
        if (PqcAlgorithms.Canonicalize(algorithm, keySize) is { } pqc) return pqc;

        if (string.Equals(algorithm, "ECDSA", StringComparison.OrdinalIgnoreCase))
        {
            // A curve wins over a size; a profile with neither makes a P-384 key.
            var bits = ecdsaCurve?.ToLowerInvariant() switch
            {
                "nistp256" => 256,
                "nistp384" => 384,
                "nistp521" => 521,
                _ => keySize is 256 or 384 or 521 ? keySize : 384,
            };
            return $"ECDSA-P{bits}";
        }

        return $"{(string.IsNullOrWhiteSpace(algorithm) ? "RSA" : algorithm.ToUpperInvariant())}-{keySize}";
    }

    /// <summary>The name of the key in a certificate or a CSR.</summary>
    public static string NameOf(PublicKey key)
    {
        switch (key.Oid.Value)
        {
            case "1.2.840.113549.1.1.1":
                using (var rsa = key.GetRSAPublicKey())
                    return $"RSA-{rsa!.KeySize}";
            case "1.2.840.10045.2.1":
                using (var ecdsa = key.GetECDsaPublicKey())
                    return $"ECDSA-P{ecdsa!.KeySize}";
        }

        string? name = null;
        using (var ml = key.GetMLDsaPublicKey())
            name ??= ml?.Algorithm.Name;
        using (var slh = key.GetSlhDsaPublicKey())
            name ??= slh?.Algorithm.Name;
        using (var kem = key.GetMLKemPublicKey())
            name ??= kem?.Algorithm.Name;
        using (var composite = key.GetCompositeMLDsaPublicKey())
            name ??= composite?.Algorithm.Name;

        return PqcAlgorithms.Canonicalize(name, 0) ?? name ?? key.Oid.FriendlyName ?? key.Oid.Value ?? "unknown";
    }

    /// <summary>The key the profile makes when nobody asks for another.</summary>
    public static string DefaultOf(CertificateProfile profile) =>
        NameOf(profile.KeyAlgorithm, profile.KeySize, profile.EcdsaCurve);

    /// <summary>
    /// The keys the profile allows, its default first. A profile with no list of its own allows its default
    /// only, which is what every profile did before it could list more.
    /// </summary>
    public static IReadOnlyList<string> AllowedBy(CertificateProfile profile)
    {
        var allowed = new List<string> { DefaultOf(profile) };
        foreach (var name in Split(profile.AllowedKeys))
            if (!allowed.Contains(name, StringComparer.OrdinalIgnoreCase))
                allowed.Add(name);
        return allowed;
    }

    public static bool Allows(CertificateProfile profile, string keyName) =>
        AllowedBy(profile).Contains(keyName, StringComparer.OrdinalIgnoreCase);

    /// <summary>What to tell someone whose key the profile does not allow, or null when it does.</summary>
    public static string? Refusal(CertificateProfile profile, string keyName)
    {
        var allowed = AllowedBy(profile);
        if (allowed.Contains(keyName, StringComparer.OrdinalIgnoreCase)) return null;
        return $"Certificate Profile '{profile.Name}' does not allow a {keyName} key. It allows: {string.Join(", ", allowed)}.";
    }

    /// <summary>The names in a stored list, each written one way; a name that is not a key's is left out.</summary>
    public static IReadOnlyList<string> Split(string? stored) =>
        string.IsNullOrWhiteSpace(stored)
            ? []
            : stored.Split(Separator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(Normalize).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    /// <summary>
    /// A list as a profile stores it: the names besides <paramref name="defaultKey"/>, in the order
    /// <see cref="All"/> gives them, or null when the default is the only key.
    /// </summary>
    public static string? Join(IEnumerable<string> names, string defaultKey)
    {
        var others = names.Select(Normalize).OfType<string>()
            .Where(n => !n.Equals(defaultKey, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(Rank).ThenBy(n => n, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        return others.Length == 0 ? null : string.Join(Separator, others);
    }

    /// <summary>
    /// What is wrong with a profile's keys, or null when they fit together and fit what the certificate is for.
    /// A key that only encrypts (ML-KEM) and a key that signs make different certificates, so one profile does
    /// not allow both; and each key has to be able to do what the profile's key usages ask.
    /// </summary>
    public static string? ListProblem(IReadOnlyCollection<string> names, X509KeyUsageFlags keyUsage, bool isCa)
    {
        var unknown = names.Where(n => Parse(n) is null).ToArray();
        if (unknown.Length > 0)
            return $"Not a key Sigyll knows: {string.Join(", ", unknown)}.";

        var kems = names.Where(n => PqcAlgorithms.IsKem(n)).ToArray();
        if (kems.Length > 0 && kems.Length < names.Count)
            return $"{string.Join(", ", kems)} can only encrypt, and the other keys sign. They make different certificates, so give encryption a profile of its own.";

        foreach (var name in names)
        {
            var family = PqcAlgorithms.TryGet(name, out var pqc) ? pqc.Family : null;
            if (PqcAlgorithms.KeyUsageMismatch(family, keyUsage, isCa) is { } mismatch)
                return $"{name}: {mismatch}";
        }

        return null;
    }

    /// <summary>The profile with <paramref name="key"/> as the key it makes; a copy, so the stored profile is not touched.</summary>
    public static CertificateProfile WithKey(CertificateProfile profile, ProfileKey key)
    {
        var copy = profile.Copy();
        copy.KeyAlgorithm = key.Algorithm;
        copy.KeySize = key.KeySize;
        copy.EcdsaCurve = key.EcdsaCurve;
        // The copy allows what the profile allows, whichever of its keys is being made.
        copy.AllowedKeys = string.Join(Separator, AllowedBy(profile));
        return copy;
    }

    private static int Rank(string name)
    {
        var index = Array.FindIndex(AllNames, n => n.Equals(name, StringComparison.OrdinalIgnoreCase));
        return index < 0 ? int.MaxValue : index;
    }
}
