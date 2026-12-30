#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Sigyll.Common.Services.Pqc;
using X509Extensions = Org.BouncyCastle.Asn1.X509.X509Extensions;

namespace Sigyll.Common.Services;

/// <summary>What is checked of a CRL that comes in from elsewhere: who signed it, and its number.</summary>
internal static class CrlSignature
{
    /// <summary>Whether the key of the certificate in <paramref name="caPem"/> signed <paramref name="crl"/>.</summary>
    public static bool IsBy(string caPem, X509Crl crl)
    {
        try
        {
            // A post-quantum key is checked by .NET, as for certificates; null means the key is not one.
            using var ca = X509Certificate2.CreateFromPem(caPem);
            if (PqcCertificateVerifier.TryVerify(crl.GetEncoded(), ca.RawData) is { } verified)
                return verified;
            crl.Verify(new X509CertificateParser().ReadCertificate(ca.RawData).GetPublicKey());
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Whether <paramref name="crlBytes"/> is a CRL numbered <paramref name="number"/> that the key of the
    /// certificate in <paramref name="caPem"/> signed.</summary>
    public static bool IsBy(string caPem, byte[] crlBytes, long number)
    {
        try
        {
            var crl = new X509CrlParser().ReadCrl(crlBytes);
            return crl != null && NumberOf(crl) == number && IsBy(caPem, crl);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// The CRL's number: 0 when it has none, null when it is one Sigyll can't continue from. RFC 5280 allows 20
    /// octets; Sigyll counts in 64 bits, and the CA's next CRL needs a higher number.
    /// </summary>
    public static long? NumberOf(X509Crl crl)
    {
        var extension = crl.GetExtensionValue(X509Extensions.CrlNumber);
        if (extension == null) return 0;
        var number = DerInteger.GetInstance(X509ExtensionUtilities.FromExtensionValue(extension)).PositiveValue;
        return number.BitLength < 63 ? number.LongValueExact : null;
    }
}
