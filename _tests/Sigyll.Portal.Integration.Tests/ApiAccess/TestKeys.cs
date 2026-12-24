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

namespace Sigyll.Portal.Integration.Tests.ApiAccess;

/// <summary>Public keys in the form an app's owner uploads: a certificate the key signed itself.</summary>
internal static class TestKeys
{
    /// <summary>A self-signed certificate for <paramref name="key"/> as PEM, good for 90 days unless told otherwise.</summary>
    public static string Certificate(AsymmetricAlgorithm key, DateTimeOffset? notAfter = null, DateTimeOffset? notBefore = null)
    {
        using var certificate = SelfSigned(key, notAfter, notBefore);
        return certificate.ExportCertificatePem();
    }

    public static X509Certificate2 SelfSigned(AsymmetricAlgorithm key, DateTimeOffset? notAfter = null, DateTimeOffset? notBefore = null)
    {
        var request = key switch
        {
            RSA rsa => new CertificateRequest("CN=test app", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            ECDsa ec => new CertificateRequest("CN=test app", ec, HashAlgorithmName.SHA256),
            _ => throw new ArgumentException("An RSA or an EC key.", nameof(key)),
        };
        var end = notAfter ?? DateTimeOffset.UtcNow.AddDays(90);
        return request.CreateSelfSigned(notBefore ?? end.AddDays(-365), end);
    }

    /// <summary>A JWK's <c>exp</c>: 90 days from now, in seconds since 1970-01-01 UTC.</summary>
    public static long Exp() => DateTimeOffset.UtcNow.AddDays(90).ToUnixTimeSeconds();
}
