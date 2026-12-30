#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Shouldly;
using Sigyll.Common.Services;
using Sigyll.Common.ViewModels;
using Sigyll.Portal.Services;

namespace Sigyll.Signing.Tests;

public class PortalCsrParserTests
{
    [Fact]
    public void Parse_ReadsEverySanTypeThePortalCanRequest()
    {
        var pem = CsrWithSans(
            new SanEntry(SanType.Uri, "https://fhir.example.org/fhir/r4"),
            new SanEntry(SanType.Dns, "fhir.example.org"),
            new SanEntry(SanType.Email, "ops@example.org"),
            new SanEntry(SanType.IpAddress, "10.1.2.3"),
            new SanEntry(SanType.Npi, "1234567893"));

        var parsed = CsrParser.Parse(pem);

        parsed.SubjectDn.ShouldBe("CN=fhir.example.org");
        parsed.Sans.Select(s => (s.Type, s.Value)).ShouldBe(
        [
            ("Uri", "https://fhir.example.org/fhir/r4"),
            ("Dns", "fhir.example.org"),
            ("Email", "ops@example.org"),
            ("IpAddress", "10.1.2.3"),
            ("Npi", "1234567893"),
        ]);
    }

    [Fact]
    public void Parse_KeepsUriSanVerbatim()
    {
        // SSRAA compares the SAN URI to the client's iss as an exact string, so no trailing slash may be added.
        var parsed = CsrParser.Parse(CsrWithSans(new SanEntry(SanType.Uri, "https://client.example.org")));

        parsed.Sans.ShouldHaveSingleItem().Value.ShouldBe("https://client.example.org");
    }

    [Fact]
    public void ReadSubjectAltNames_SkipsOtherNamesThatAreNotNpi()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            {
                writer.WriteObjectIdentifier("1.3.6.1.4.1.311.20.2.3"); // Microsoft UPN
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                    writer.WriteCharacterString(UniversalTagNumber.UTF8String, "user@example.org");
            }
            writer.WriteCharacterString(UniversalTagNumber.IA5String, "fhir.example.org",
                new Asn1Tag(TagClass.ContextSpecific, 2));
        }

        var sans = CsrParser.ReadSubjectAltNames(writer.Encode());

        sans.ShouldHaveSingleItem().Type.ShouldBe("Dns");
    }

    [Theory]
    [InlineData("Dns", "DNS")]
    [InlineData("Uri", "URI")]
    [InlineData("IpAddress", "IP Address")]
    [InlineData("Npi", "NPI")]
    public void SanTypeDisplayName_ShowsFriendlyLabels(string token, string label)
    {
        CsrParser.SanTypeDisplayName(token).ShouldBe(label);
    }

    [Theory]
    [InlineData("CN=fhir.example.org", false, "fhir.example.org")]
    [InlineData("CN=fhir.example.org, O=Clinic", false, null)]
    [InlineData("", true, null)]
    public void Parse_ReadsACsr_WhoseSignatureThisSystemCannotCheck(string subject, bool empty, string? commonNameOnly)
    {
        var parsed = CsrParser.Parse(SlhDsaCsr(subject));

        (parsed.SubjectDn, parsed.SubjectIsEmpty, parsed.SubjectCommonNameOnly).ShouldBe((subject, empty, commonNameOnly));
        parsed.Sans.Select(s => (s.Type, s.Value)).ShouldBe([("Dns", "fhir.example.org"), ("Uri", "https://fhir.example.org/r4")]);
    }

    [Fact]
    public void Parse_RefusesAMalformedCsr_AlsoWithSuchAnAlgorithm()
    {
        var der = SlhDsaCsrDer("CN=fhir.example.org");

        Should.Throw<CryptographicException>(() => CsrParser.Parse(PemEncoding.WriteString("CERTIFICATE REQUEST", der[..^5])));
        // The subject's first part is no longer a set.
        var broken = (byte[])der.Clone();
        broken[der.AsSpan().IndexOf((byte)0x31)] = 0x05;
        Should.Throw<CryptographicException>(() => CsrParser.Parse(PemEncoding.WriteString("CERTIFICATE REQUEST", broken)));
    }

    [Fact]
    public void Parse_RefusesACsr_WhoseSignatureIsWrong_OrOfNoKnownAlgorithm()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var der = new CertificateRequest("CN=fhir.example.org", key, HashAlgorithmName.SHA256).CreateSigningRequest();

        var wrong = (byte[])der.Clone();
        wrong[^1] ^= 1;
        Should.Throw<CryptographicException>(() => CsrParser.Parse(PemEncoding.WriteString("CERTIFICATE REQUEST", wrong)));

        // ecdsa-with-SHA256 is 1.2.840.10045.4.3.2; nothing is 1.2.840.10045.4.3.127, for the CA either.
        var unknown = (byte[])der.Clone();
        unknown[der.AsSpan().LastIndexOf(new byte[] { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 2 }) + 7] = 0x7F;
        Should.Throw<NotSupportedException>(() => CsrParser.Parse(PemEncoding.WriteString("CERTIFICATE REQUEST", unknown)));
    }

    private static string SlhDsaCsr(string subject) => PemEncoding.WriteString("CERTIFICATE REQUEST", SlhDsaCsrDer(subject));

    /// <summary>
    /// A CSR for an SLH-DSA key. Where the system has the algorithm it is a real one; where it does not (Windows), the
    /// key and the signature are of the right size and say nothing, which such a system cannot tell.
    /// </summary>
    private static byte[] SlhDsaCsrDer(string subject)
    {
        var sans = SanExtensionBuilder.Build([new SanEntry(SanType.Dns, "fhir.example.org"), new SanEntry(SanType.Uri, "https://fhir.example.org/r4")])!;
        if (SlhDsa.IsSupported)
        {
            using var key = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
            var request = new CertificateRequest(subject, key);
            request.CertificateExtensions.Add(sans);
            return request.CreateSigningRequest();
        }

        const string slhDsaSha2_128s = "2.16.840.1.101.3.4.3.20";
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteInteger(0);
                writer.WriteEncodedValue(new X500DistinguishedName(subject).RawData);
                using (writer.PushSequence())
                {
                    using (writer.PushSequence()) writer.WriteObjectIdentifier(slhDsaSha2_128s);
                    writer.WriteBitString(new byte[32]);
                }
                using (writer.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 0)))
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier("1.2.840.113549.1.9.14"); // extensionRequest
                    using (writer.PushSetOf())
                    using (writer.PushSequence())
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(sans.Oid!.Value!);
                        writer.WriteOctetString(sans.RawData);
                    }
                }
            }
            using (writer.PushSequence()) writer.WriteObjectIdentifier(slhDsaSha2_128s);
            writer.WriteBitString(new byte[7856]);
        }
        return writer.Encode();
    }

    private static string CsrWithSans(params SanEntry[] sans)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=fhir.example.org", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(SanExtensionBuilder.Build(sans)!);
        return request.CreateSigningRequestPem();
    }
}
