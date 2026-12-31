#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;

namespace Sigyll.Common.Data.Entities;

public enum CertificateType : byte
{
    RootCa = 0,
    IntermediateCa = 1,
    EndEntityClient = 2,
    EndEntityServer = 3
}

public class CertificateProfile
{
    public int Id { get; set; }

    /// <summary>
    /// What the portal, its API clients and exports know this by (<see cref="PublicIds"/>). Set when the row is
    /// made, never changed, never given to another.
    /// </summary>
    public string PublicId { get; set; } = PublicIds.New(PublicIds.Profile);

    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }
    public CertificateType CertificateType { get; set; }
    /// <summary>
    /// With <see cref="KeySize"/> and <see cref="EcdsaCurve"/>, the profile's default key: the one Sigyll makes
    /// when nobody asks for another.
    /// </summary>
    public string KeyAlgorithm { get; set; } = "RSA";
    public int KeySize { get; set; } = 2048;

    /// <summary>
    /// The other keys the profile allows besides its default, by name and semicolon-delimited
    /// (<c>RSA-3072;ECDSA-P384;ML-DSA-65</c>); null when the default is the only one. Read it through
    /// <see cref="Services.ProfileKeys.AllowedBy"/>, which puts the default first.
    /// </summary>
    public string? AllowedKeys { get; set; }

    public int ValidityDays { get; set; } = 365;
    public int KeyUsageFlags { get; set; } = (int)X509KeyUsageFlags.DigitalSignature;
    public bool IsKeyUsageCritical { get; set; } = true;

    /// <summary>
    /// Semicolon-delimited OIDs (e.g., "1.3.6.1.5.5.7.3.2;1.3.6.1.5.5.7.3.1").
    /// </summary>
    public string? ExtendedKeyUsageOids { get; set; }

    public bool IsBasicConstraintsCa { get; set; }
    public bool IsBasicConstraintsCritical { get; set; } = true;
    public int? PathLengthConstraint { get; set; }
    public bool IsExtendedKeyUsageCritical { get; set; }

    /// <summary>
    /// Semicolon-delimited certificate policy OIDs written into the certificatePolicies extension (2.5.29.32),
    /// e.g. a trust framework's policy identifiers. Null or empty leaves the extension out.
    /// See <see cref="Services.CertificatePolicyExtension"/>.
    /// </summary>
    public string? CertificatePolicyOids { get; set; }

    /// <summary>
    /// "nistP256", "nistP384", or "nistP521". Only used when KeyAlgorithm is "ECDSA".
    /// </summary>
    public string? EcdsaCurve { get; set; }

    public string HashAlgorithm { get; set; } = "SHA256";

    public string? SubjectTemplate { get; set; }
    public bool IncludeCdp { get; set; }

    /// <summary>
    /// URL template for CRL Distribution Point, e.g. "http://crl.example.com/{CAName}.crl".
    /// </summary>
    public string? CdpUrlTemplate { get; set; }

    public bool IncludeAia { get; set; }

    /// <summary>
    /// URL template for Authority Information Access, e.g. "http://crl.example.com/{CAName}.cer".
    /// </summary>
    public string? AiaUrlTemplate { get; set; }

    /// <summary>
    /// Semicolon-delimited SAN types: "URI;DNS;Email;IP". Each listed type is required at
    /// issuance — requests must include at least one SAN entry of every listed type — and no other type is
    /// taken, unless a framework the trust domain adopted makes it optional. Blank takes any type.
    /// </summary>
    public string? SubjectAltNameTypes { get; set; }

    /// <summary>
    /// When true, this is a system-seeded profile that cannot be deleted (only cloned).
    /// </summary>
    public bool IsPreset { get; set; }

    /// <summary>
    /// RA-portal policy flag: when true, requests for this profile (classification) may be
    /// auto-issued after successful domain validation (Let's-Encrypt-style), without human review.
    /// Surfaced to the portal via the catalog API; the CA remains the source of truth.
    /// </summary>
    public bool AllowAutoIssue { get; set; }

    /// <summary>
    /// RA-portal policy flag: when true, requests for this profile always require human RA
    /// approval before issuance (e.g. UDAP client certs that need organizational vetting).
    /// </summary>
    public bool RequiresRaApproval { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public ICollection<IssuedCertificate> IssuedCertificates { get; set; } = new List<IssuedCertificate>();
    public ICollection<SanList> SanLists { get; set; } = new List<SanList>();

    /// <summary>The profiles merged into this one: what refers to one of them by its id is led here.</summary>
    public ICollection<CertificateProfileFormerName> FormerNames { get; set; } = new List<CertificateProfileFormerName>();

    /// <summary>The profile's settings as a new object that no database context tracks and no row points at. It keeps the ids, so one saved as a new profile takes a new <see cref="PublicId"/> first.</summary>
    public CertificateProfile Copy()
    {
        var copy = (CertificateProfile)MemberwiseClone();
        copy.IssuedCertificates = new List<IssuedCertificate>();
        copy.SanLists = new List<SanList>();
        copy.FormerNames = new List<CertificateProfileFormerName>();
        return copy;
    }
}
