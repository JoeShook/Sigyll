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
using Shouldly;
using Sigyll.Contracts;
using Sigyll.Portal.Services;

namespace Sigyll.Signing.Tests;

/// <summary>The CSR in the portal's request form: names read from one CSR are never sent with another.</summary>
public class PortalCsrReadingTests
{
    [Fact]
    public void ChangingTheCsr_ClearsTheSubject_AndAsksForItToBeReadAgain()
    {
        var csr = new CsrReading { Pem = Csr("CN=a.example.test", "a.example.test") };
        csr.Subject.ShouldBeNull();
        csr.Read();
        (csr.Subject, csr.MustReadAgain).ShouldBe(("CN=a.example.test", false));

        csr.Pem = Csr("", "b.example.test");
        (csr.Subject, csr.MustReadAgain).ShouldBe((null, true));

        // Reading replaces the earlier names, typed ones too. A CSR without a subject was read all the same.
        csr.Names.Add(new ApiSanEntry { Type = "Dns", Value = "typed.example.test" });
        csr.Read();
        (csr.Subject, csr.MustReadAgain).ShouldBe(("", false));
        csr.Names.Select(n => n.Value).ShouldBe(["b.example.test"]);
    }

    [Fact]
    public void ACsrThatCannotBeRead_KeepsAskingForOneThatCan()
    {
        var first = Csr("CN=a.example.test", "a.example.test");
        var csr = new CsrReading { Pem = first };
        csr.Read();
        csr.Pem = "hello";
        Should.Throw<CryptographicException>(csr.Read);
        (csr.Subject, csr.MustReadAgain).ShouldBe((null, true));

        // Typing on does not make the earlier names this CSR's.
        csr.Pem = "hello again";
        csr.MustReadAgain.ShouldBeTrue();
        csr.Pem = first;
        csr.Read();
        csr.MustReadAgain.ShouldBeFalse();
    }

    [Fact]
    public void NamesTypedWithoutReadingTheCsr_AreNotHeldUp()
    {
        var csr = new CsrReading { Pem = Csr("CN=a.example.test", "a.example.test") };
        csr.Names.Add(new ApiSanEntry { Type = "Dns", Value = "typed.example.test" });

        csr.Pem = Csr("CN=b.example.test", "b.example.test");

        csr.MustReadAgain.ShouldBeFalse();
        csr.Names.ShouldHaveSingleItem().Value.ShouldBe("typed.example.test");
    }

    [Fact]
    public void TheSameTextAgain_IsNoChange()
    {
        var pem = Csr("CN=a.example.test", "a.example.test");
        var csr = new CsrReading { Pem = pem };
        csr.Read();
        csr.Pem = new string(pem);
        (csr.Subject, csr.MustReadAgain).ShouldBe(("CN=a.example.test", false));
    }

    [Theory]
    [InlineData(null, "(no subject)")]
    [InlineData("", "(no subject)")]
    [InlineData("  ", "(no subject)")]
    [InlineData("CN=app, O=Clinic", "CN=app, O=Clinic")]
    public void ASubject_IsShownAsItIs_OrSaidToBeMissing(string? subject, string shown) =>
        RequestWording.Subject(subject).ShouldBe(shown);

    private static string Csr(string subject, string dnsName)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(dnsName);
        request.CertificateExtensions.Add(names.Build());
        return request.CreateSigningRequestPem();
    }
}
