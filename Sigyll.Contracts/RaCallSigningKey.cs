#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Sigyll.Contracts;

/// <summary>
/// The signature algorithms a call token may be signed with, by their JOSE names. A token carries one signature;
/// each key is of one algorithm; the CA takes the algorithms on its list (<c>Ra:CallAlgorithms</c>).
/// </summary>
public static class RaCallAlgorithms
{
    public const string Es256 = "ES256";
    public const string MlDsa44 = "ML-DSA-44";
    public const string MlDsa65 = "ML-DSA-65";
    public const string MlDsa87 = "ML-DSA-87";

    /// <summary>Every algorithm this code can sign and check with.</summary>
    public static readonly IReadOnlyList<string> Known = [Es256, MlDsa44, MlDsa65, MlDsa87];

    /// <summary>What the CA takes when its settings do not say.</summary>
    public static readonly IReadOnlyList<string> DefaultAllowed = [Es256, MlDsa65];

    /// <summary>What the portal offers when it makes a key: the one every release reads, and the post-quantum one.</summary>
    public static readonly IReadOnlyList<string> Offered = [Es256, MlDsa65];

    public static bool IsKnown(string? algorithm) => algorithm is not null && Known.Contains(algorithm);

    public static bool IsMlDsa(string? algorithm) => algorithm is MlDsa44 or MlDsa65 or MlDsa87;

    /// <summary>
    /// Why this machine cannot sign or check with an algorithm; null when it can. ML-DSA comes from the operating
    /// system's cryptography, which has it from OpenSSL 3.5 on Linux and in recent Windows.
    /// </summary>
    public static string? Unavailable(string algorithm) =>
        !IsKnown(algorithm) ? $"'{algorithm}' is not an algorithm call tokens are signed with ({string.Join(", ", Known)})."
        : IsMlDsa(algorithm) && !MLDsa.IsSupported
            ? $"This machine has no {algorithm}: its cryptography library does not provide ML-DSA (on Linux that takes OpenSSL 3.5 or later)."
            : null;

    /// <summary>Reads a list of algorithms from settings. Empty or unset gives <see cref="DefaultAllowed"/>.</summary>
    /// <exception cref="FormatException">A name on the list is not a known algorithm.</exception>
    public static IReadOnlyList<string> Read(IEnumerable<string?>? configured)
    {
        var read = (configured ?? []).Where(a => !string.IsNullOrWhiteSpace(a)).Select(a => a!.Trim()).Distinct(StringComparer.Ordinal).ToList();
        if (read.FirstOrDefault(a => !IsKnown(a)) is { } unknown)
            throw new FormatException($"'{unknown}' is not an algorithm call tokens are signed with. Known: {string.Join(", ", Known)}.");
        return read.Count == 0 ? DefaultAllowed : read;
    }

    internal static MLDsaAlgorithm MlDsa(string algorithm) => algorithm switch
    {
        MlDsa44 => MLDsaAlgorithm.MLDsa44,
        MlDsa65 => MLDsaAlgorithm.MLDsa65,
        MlDsa87 => MLDsaAlgorithm.MLDsa87,
        _ => throw new ArgumentException($"'{algorithm}' is not an ML-DSA algorithm.", nameof(algorithm)),
    };

    internal static string NameOf(MLDsaAlgorithm algorithm) =>
        algorithm == MLDsaAlgorithm.MLDsa44 ? MlDsa44
        : algorithm == MLDsaAlgorithm.MLDsa65 ? MlDsa65
        : algorithm == MLDsaAlgorithm.MLDsa87 ? MlDsa87
        : throw new ArgumentException($"'{algorithm.Name}' is not an ML-DSA algorithm call tokens are signed with.", nameof(algorithm));
}

/// <summary>
/// A key a call token is signed or checked with, of either kind: EC P-256 (ES256) or ML-DSA. It knows its own
/// algorithm, so a token is never checked under an algorithm its key was not made for.
/// </summary>
public sealed class RaCallSigningKey : IDisposable
{
    private readonly ECDsa? _ec;
    private readonly MLDsa? _mlDsa;
    private readonly bool _owned;

    private RaCallSigningKey(ECDsa? ec, MLDsa? mlDsa, bool owned)
    {
        (_ec, _mlDsa, _owned) = (ec, mlDsa, owned);
        Algorithm = mlDsa is null ? RaCallAlgorithms.Es256 : RaCallAlgorithms.NameOf(mlDsa.Algorithm);
    }

    /// <summary>The JOSE name of the one algorithm this key signs with.</summary>
    public string Algorithm { get; }

    /// <summary>Wraps an EC P-256 key. The caller keeps it and disposes it unless <paramref name="owned"/>.</summary>
    public static RaCallSigningKey Of(ECDsa key, bool owned = false) => new(key, null, owned);

    /// <summary>Wraps an ML-DSA key. The caller keeps it and disposes it unless <paramref name="owned"/>.</summary>
    public static RaCallSigningKey Of(MLDsa key, bool owned = false) => new(null, key, owned);

    /// <summary>Makes a new key.</summary>
    /// <exception cref="PlatformNotSupportedException">This machine has no such algorithm; the message says why.</exception>
    public static RaCallSigningKey Generate(string algorithm)
    {
        Demand(algorithm);
        return RaCallAlgorithms.IsMlDsa(algorithm)
            ? new(null, MLDsa.GenerateKey(RaCallAlgorithms.MlDsa(algorithm)), true)
            : new(ECDsa.Create(ECCurve.NamedCurves.nistP256), null, true);
    }

    /// <summary>Opens a public key from its PEM (SubjectPublicKeyInfo), as the algorithm it was registered under.</summary>
    /// <exception cref="PlatformNotSupportedException">This machine has no such algorithm.</exception>
    /// <exception cref="CryptographicException">The PEM is not a key of that algorithm.</exception>
    public static RaCallSigningKey OpenPublic(string algorithm, string publicKeyPem)
    {
        Demand(algorithm);
        if (!RaCallAlgorithms.IsMlDsa(algorithm))
        {
            var ec = ECDsa.Create();
            try
            {
                ec.ImportFromPem(publicKeyPem);
                return new(ec, null, true);
            }
            catch
            {
                ec.Dispose();
                throw;
            }
        }
        var mlDsa = MLDsa.ImportFromPem(publicKeyPem);
        if (RaCallAlgorithms.NameOf(mlDsa.Algorithm) != algorithm)
        {
            var actual = mlDsa.Algorithm.Name;
            mlDsa.Dispose();
            throw new CryptographicException($"The key is an {actual} key, not {algorithm}.");
        }
        return new(null, mlDsa, true);
    }

    /// <summary>
    /// Opens a private key from what <see cref="ExportPrivate"/> gave: PKCS #8 for EC P-256, the 32-byte seed for
    /// ML-DSA.
    /// </summary>
    public static RaCallSigningKey OpenPrivate(string algorithm, ReadOnlySpan<byte> material)
    {
        Demand(algorithm);
        if (RaCallAlgorithms.IsMlDsa(algorithm))
            return new(null, MLDsa.ImportMLDsaPrivateSeed(RaCallAlgorithms.MlDsa(algorithm), material), true);
        var ec = ECDsa.Create();
        try
        {
            ec.ImportPkcs8PrivateKey(material, out _);
            return new(ec, null, true);
        }
        catch
        {
            ec.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Reads a private key handed over as PKCS #8 (PEM, or its base64 alone): EC P-256 or ML-DSA. An ML-DSA key
    /// must carry its seed, which is all that is kept of it.
    /// </summary>
    /// <exception cref="FormatException">It is neither, or an ML-DSA key without its seed; the message says which.</exception>
    public static RaCallSigningKey ReadPrivate(string text)
    {
        var trimmed = text.Trim();
        var base64 = trimmed;
        if (trimmed.Contains("-----BEGIN", StringComparison.Ordinal))
        {
            if (!PemEncoding.TryFind(trimmed, out var fields) || trimmed[fields.Label] != "PRIVATE KEY")
                throw new FormatException("The key must be an unencrypted PKCS #8 block (BEGIN PRIVATE KEY).");
            base64 = trimmed[fields.Base64Data];
        }
        byte[] pkcs8;
        try
        {
            pkcs8 = Convert.FromBase64String(string.Concat(base64.Where(c => !char.IsWhiteSpace(c))));
        }
        catch (FormatException)
        {
            throw new FormatException("The key does not read as PKCS #8, PEM with or without its BEGIN and END lines.");
        }

        var ec = ECDsa.Create();
        try
        {
            ec.ImportPkcs8PrivateKey(pkcs8, out _);
            // Reading its public half back checks the curve too: only P-256 signs ES256.
            RaCallKey.Parse(ec.ExportSubjectPublicKeyInfoPem());
            return new(ec, null, true);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            ec.Dispose();
        }

        if (!MLDsa.IsSupported)
            throw new FormatException(
                "The key is not an EC P-256 key. If it is an ML-DSA key, this machine cannot use it: its cryptography library does not provide ML-DSA.");
        MLDsa mlDsa;
        try
        {
            mlDsa = MLDsa.ImportPkcs8PrivateKey(pkcs8);
        }
        catch (CryptographicException)
        {
            throw new FormatException("The key is neither an EC P-256 key nor an ML-DSA key.");
        }
        try
        {
            RaCallAlgorithms.NameOf(mlDsa.Algorithm);
            // Only the seed is kept, so a key handed over without one cannot be held.
            using var seeded = MLDsa.ImportMLDsaPrivateSeed(mlDsa.Algorithm, mlDsa.ExportMLDsaPrivateSeed());
            return new(null, mlDsa, true);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            mlDsa.Dispose();
            throw new FormatException("The ML-DSA key must carry its seed (the PKCS #8 seed form); the expanded key alone is not taken.");
        }
    }

    /// <summary>The key's id (<c>kid</c>): its RFC 7638 thumbprint, the base64url SHA-256 of its JWK's required members.</summary>
    public string KeyId => _ec is not null
        ? RaCallKey.KeyIdOf(_ec)
        : Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(
            $$"""{"alg":"{{Algorithm}}","kty":"AKP","pub":"{{Base64Url.EncodeToString(_mlDsa!.ExportMLDsaPublicKey())}}"}""")));

    /// <summary>The public half as a JSON Web Key, with its expiry as <c>exp</c> when it has one.</summary>
    public string PublicJwk(DateTimeOffset? expires = null)
    {
        if (_ec is not null)
            return RaCallKey.PublicJwk(_ec, expires);
        var jwk = new Dictionary<string, object>
        {
            ["kty"] = "AKP", ["alg"] = Algorithm, ["pub"] = Base64Url.EncodeToString(_mlDsa!.ExportMLDsaPublicKey()), ["kid"] = KeyId, ["use"] = "sig",
        };
        if (expires is { } end)
            jwk["exp"] = end.ToUnixTimeSeconds();
        return JsonSerializer.Serialize(jwk);
    }

    /// <summary>The public half alone, as a PEM public key.</summary>
    public string PublicKeyPem() => _ec?.ExportSubjectPublicKeyInfoPem() ?? _mlDsa!.ExportSubjectPublicKeyInfoPem();

    /// <summary>The private half for keeping: PKCS #8 for EC P-256, the 32-byte seed for ML-DSA.</summary>
    public byte[] ExportPrivate() => _ec?.ExportPkcs8PrivateKey() ?? _mlDsa!.ExportMLDsaPrivateSeed();

    /// <summary>A certificate the key signs itself, as PEM: how the public half travels with its expiry.</summary>
    public string SelfSignedCertificatePem(string subject, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        var name = new X500DistinguishedName(subject);
        var request = _ec is not null ? new CertificateRequest(name, _ec, HashAlgorithmName.SHA256) : new CertificateRequest(name, _mlDsa!);
        using var certificate = request.CreateSelfSigned(notBefore, notAfter);
        return certificate.ExportCertificatePem();
    }

    public byte[] Sign(ReadOnlySpan<byte> data) => _ec is not null
        ? _ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
        : _mlDsa!.SignData(data.ToArray());

    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) => _ec is not null
        ? _ec.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
        : signature.Length == _mlDsa!.Algorithm.SignatureSizeInBytes && _mlDsa.VerifyData(data, signature);

    public void Dispose()
    {
        if (!_owned)
            return;
        _ec?.Dispose();
        _mlDsa?.Dispose();
    }

    private static void Demand(string algorithm)
    {
        if (RaCallAlgorithms.Unavailable(algorithm) is { } why)
            throw new PlatformNotSupportedException(why);
    }
}
