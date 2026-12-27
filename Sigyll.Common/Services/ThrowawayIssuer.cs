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
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services.Pqc;

namespace Sigyll.Common.Services;

/// <summary>
/// A self-signed CA made to sign one certificate and then thrown away: the issuer of a certificate that is meant to
/// be refused because nobody trusts who signed it. Its key lives only in memory for that one signature. It is never
/// stored as a CA, never published, and cannot sign anything again.
/// </summary>
internal sealed class ThrowawayIssuer : IDisposable
{
    /// <summary>
    /// The host in the CRL and issuer addresses of a certificate a throwaway CA signs. <c>.invalid</c> is reserved
    /// never to resolve, so the addresses the profile calls for are there and plainly lead nowhere: nothing is
    /// published for a CA that no longer exists.
    /// </summary>
    public const string AddressHost = "untrusted-test-ca.invalid";

    /// <summary>The words every throwaway CA's name starts with, so a reader of the certificate knows what signed it.</summary>
    public const string NamePrefix = "Untrusted test CA";

    private readonly CsrSigningKey _key;

    private ThrowawayIssuer(CsrSigningKey key, X509Certificate2 certificate)
    {
        _key = key;
        Certificate = certificate;
    }

    /// <summary>The CA's certificate, with its key.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>
    /// The addresses a certificate signed by a throwaway CA carries in place of a real CA's: one of each kind the
    /// profile includes.
    /// </summary>
    public static IssuanceAddresses Addresses(CertificateProfile profile) => new(
        profile.IncludeCdp ? [$"http://{AddressHost}/crls/untrusted-test-ca.crl"] : [],
        profile.IncludeAia ? [$"http://{AddressHost}/certs/untrusted-test-ca.cer"] : []);

    /// <summary>
    /// Makes a CA with a key of the same kind as the key it is about to certify, valid from a day before
    /// <paramref name="notBefore"/> to a day after <paramref name="notAfter"/>. A key that cannot sign (ML-KEM) gets
    /// an ECDSA P-384 issuer.
    /// </summary>
    public static ThrowawayIssuer Create(PublicKey subjectKey, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        var (algorithm, keySize) = KeyLike(subjectKey);
        var key = CsrSigningKey.Generate(algorithm, keySize);
        try
        {
            var name = new X500DistinguishedNameBuilder();
            name.AddCommonName($"{NamePrefix} {Convert.ToHexString(RandomNumberGenerator.GetBytes(4))}");
            name.AddOrganizationalUnitName("Made for one test certificate and discarded");
            name.AddOrganizationName("Not a certificate authority");

            var request = key.CreateRequest(name.Build());
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            request.CertificateExtensions.Add(
                new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

            using var signed = request.CreateSelfSigned(notBefore.AddDays(-1), notAfter.AddDays(1));
            // The certificate is rebuilt around the key held here, so both are let go of together.
            using var bare = X509CertificateLoader.LoadCertificate(signed.RawData);
            return new ThrowawayIssuer(key, key.AttachPrivateKey(bare));
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private static (string Algorithm, int KeySize) KeyLike(PublicKey subjectKey)
    {
        switch (subjectKey.Oid.Value)
        {
            case "1.2.840.113549.1.1.1":
                using (var rsa = subjectKey.GetRSAPublicKey())
                    return ("RSA", rsa!.KeySize is 3072 or 4096 ? rsa.KeySize : 2048);
            case "1.2.840.10045.2.1":
                using (var ecdsa = subjectKey.GetECDsaPublicKey())
                    return ("ECDSA", ecdsa!.KeySize is 256 or 521 ? ecdsa.KeySize : 384);
        }

        string? name = null;
        using (var ml = subjectKey.GetMLDsaPublicKey())
            name ??= ml?.Algorithm.Name;
        using (var slh = subjectKey.GetSlhDsaPublicKey())
            name ??= slh?.Algorithm.Name;
        using (var composite = subjectKey.GetCompositeMLDsaPublicKey())
            name ??= composite?.Algorithm.Name;

        return name != null && PqcAlgorithms.Canonicalize(name, 0) is { } pqc && !PqcAlgorithms.IsKem(pqc)
            ? (pqc, 0)
            : ("ECDSA", 384);
    }

    public void Dispose()
    {
        Certificate.Dispose();
        _key.Dispose();
    }
}
