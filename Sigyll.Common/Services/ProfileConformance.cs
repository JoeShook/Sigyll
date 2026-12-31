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
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services.Tefca;
using Sigyll.Common.Validators;
using Sigyll.Common.ViewModels;

namespace Sigyll.Common.Services;

/// <summary>
/// Compares a certificate with the certificate profile it was issued from. The issuance core runs it on every
/// certificate it has just built, before storing or returning it, so a certificate that lacks something its profile
/// calls for is refused whichever page or API asked for it. The same check reads certificates issued earlier.
/// </summary>
public static class ProfileConformance
{
    private const string SubjectAltNameOid = "2.5.29.17";
    private const string SubjectKeyIdentifierOid = "2.5.29.14";
    private const string AuthorityKeyIdentifierOid = "2.5.29.35";

    /// <summary>
    /// What the certificate lacks or has differently from its profile, each as a sentence fragment that reads after
    /// "The certificate"; empty when it satisfies the profile.
    /// </summary>
    /// <param name="issuer">The CA that signed it, or null for a self-signed certificate.</param>
    /// <param name="longestLifetime">When set, the longest the certificate may be valid.</param>
    /// <param name="optionalSanTypes">The types of name the trust domain's frameworks let any certificate carry.</param>
    public static IReadOnlyList<string> Check(
        X509Certificate2 certificate, CertificateProfile profile, X509Certificate2? issuer, TimeSpan? longestLifetime = null,
        IReadOnlyCollection<SanType>? optionalSanTypes = null)
    {
        var findings = new List<string>();

        CheckKey(certificate, profile, findings);
        CheckBasicConstraints(certificate, profile, findings);
        CheckKeyUsage(certificate, profile, findings);
        CheckExtendedKeyUsage(certificate, profile, findings);

        var missingPolicies = CertificatePolicyExtension.Parse(profile.CertificatePolicyOids)
            .Except(CertificatePolicyExtension.Read(certificate), StringComparer.Ordinal).ToList();
        if (missingPolicies.Count > 0)
            findings.Add($"lacks certificate policy {string.Join(", ", missingPolicies)}");

        var sanTypes = ReadSanTypes(certificate).ToList();
        var knownSanTypes = sanTypes.OfType<SanType>().ToList();
        var missingSans = IssuanceValidator.FindMissingSanTypes(profile.SubjectAltNameTypes, knownSanTypes);
        if (missingSans.Count > 0)
            findings.Add("lacks a Subject Alternative Name of type "
                + string.Join(", ", missingSans.Select(IssuanceValidator.SanTypeDisplayName)));
        var unlistedSans = IssuanceValidator.FindUnlistedSanTypes(profile.SubjectAltNameTypes, knownSanTypes, optionalSanTypes);
        if (unlistedSans.Count > 0)
            findings.Add("has a Subject Alternative Name of type "
                + string.Join(", ", unlistedSans.Select(IssuanceValidator.SanTypeDisplayName)) + " that the profile does not list");
        if (sanTypes.Contains(null) && !string.IsNullOrWhiteSpace(profile.SubjectAltNameTypes))
            findings.Add("has a Subject Alternative Name of another type that the profile does not list");

        // In UTC: local times a daylight-saving change apart would be an hour out.
        var lifetime = certificate.NotAfter.ToUniversalTime() - certificate.NotBefore.ToUniversalTime();
        if (lifetime <= TimeSpan.Zero)
            findings.Add("ends before it starts");
        // Certificate times hold whole seconds, so a lifetime can round a little over what was asked for.
        else if (longestLifetime is { } longest && lifetime > longest + TimeSpan.FromSeconds(2))
            findings.Add($"is valid for longer than the profile's {profile.ValidityDays} days");

        if (issuer != null)
        {
            // A self-signed certificate has no issuer to publish a CRL or a certificate for it.
            if (profile.IncludeCdp && TefcaConformanceChecker.ReadCdpUrls(certificate).Count == 0)
                findings.Add("has no CRL address (CRL Distribution Point)");
            if (profile.IncludeAia && TefcaConformanceChecker.ReadAiaUrls(certificate).Count == 0)
                findings.Add("has no issuer address (Authority Information Access)");

            if (!certificate.IssuerName.RawData.AsSpan().SequenceEqual(issuer.SubjectName.RawData))
                findings.Add($"names '{certificate.Issuer}' as its issuer, not '{issuer.Subject}'");
            else if (AuthorityKeyId(certificate) is { } authorityKey && SubjectKeyId(issuer) is { } issuerKey
                     && !authorityKey.AsSpan().SequenceEqual(issuerKey))
                findings.Add("points at a different key of its issuer (authority key identifier)");

            if (certificate.NotAfter.ToUniversalTime() > issuer.NotAfter.ToUniversalTime())
                findings.Add("outlives its issuer");
        }

        return findings;
    }

    /// <summary>One sentence for a refusal or a report row, or null when there are no findings.</summary>
    public static string? Describe(IReadOnlyList<string> findings) =>
        findings.Count == 0 ? null : "The certificate " + string.Join("; ", findings) + ".";

    private static void CheckBasicConstraints(X509Certificate2 certificate, CertificateProfile profile, List<string> findings)
    {
        var basic = certificate.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
        if (basic == null)
        {
            findings.Add("has no basic constraints");
            return;
        }

        if (basic.CertificateAuthority != profile.IsBasicConstraintsCa)
            findings.Add(profile.IsBasicConstraintsCa ? "is not marked as a CA" : "is marked as a CA");
        else if (profile.IsBasicConstraintsCa)
        {
            var wanted = profile.PathLengthConstraint;
            var found = basic.HasPathLengthConstraint ? basic.PathLengthConstraint : (int?)null;
            if (wanted != found)
                findings.Add($"has path length {Show(found)}, not {Show(wanted)}");
        }

        if (basic.Critical != profile.IsBasicConstraintsCritical)
            findings.Add(profile.IsBasicConstraintsCritical
                ? "does not mark basic constraints critical" : "marks basic constraints critical");

        static string Show(int? length) => length?.ToString() ?? "unlimited";
    }

    private static void CheckKey(X509Certificate2 certificate, CertificateProfile profile, List<string> findings)
    {
        var key = ProfileKeys.NameOf(certificate.PublicKey);
        if (!ProfileKeys.Allows(profile, key))
            findings.Add($"has a {key} key, and the profile allows {string.Join(", ", ProfileKeys.AllowedBy(profile))}");
    }

    private static void CheckKeyUsage(X509Certificate2 certificate, CertificateProfile profile, List<string> findings)
    {
        var wanted = (X509KeyUsageFlags)profile.KeyUsageFlags;
        var usage = certificate.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        if (usage == null)
        {
            findings.Add("has no key usage");
            return;
        }

        if (usage.KeyUsages != wanted)
            findings.Add($"has key usage {usage.KeyUsages}, not {wanted}");
        if (usage.Critical != profile.IsKeyUsageCritical)
            findings.Add(profile.IsKeyUsageCritical ? "does not mark key usage critical" : "marks key usage critical");
    }

    private static void CheckExtendedKeyUsage(X509Certificate2 certificate, CertificateProfile profile, List<string> findings)
    {
        var wanted = (profile.ExtendedKeyUsageOids ?? string.Empty)
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.Ordinal);
        var found = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .SelectMany(e => e.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>())
            .Select(o => o.Value ?? string.Empty)
            .ToHashSet(StringComparer.Ordinal);

        var missing = wanted.Except(found).Order(StringComparer.Ordinal).ToList();
        var extra = found.Except(wanted).Order(StringComparer.Ordinal).ToList();
        if (missing.Count > 0)
            findings.Add($"lacks extended key usage {string.Join(", ", missing)}");
        if (extra.Count > 0)
            findings.Add($"has extended key usage {string.Join(", ", extra)} that the profile does not list");
    }

    /// <summary>The type of each name the certificate carries; null for one of a type no profile can list.</summary>
    private static IEnumerable<SanType?> ReadSanTypes(X509Certificate2 certificate)
    {
        var extension = certificate.Extensions[SubjectAltNameOid];
        if (extension == null)
            yield break;

        foreach (var name in GeneralNames.GetInstance(Asn1Object.FromByteArray(extension.RawData)).GetNames())
        {
            switch (name.TagNo)
            {
                case GeneralName.UniformResourceIdentifier: yield return SanType.Uri; break;
                case GeneralName.DnsName: yield return SanType.Dns; break;
                case GeneralName.Rfc822Name: yield return SanType.Email; break;
                case GeneralName.IPAddress: yield return SanType.IpAddress; break;
                default: yield return NpiNumber.TryRead(name, out _) ? SanType.Npi : null; break;
            }
        }
    }

    private static byte[]? SubjectKeyId(X509Certificate2 certificate) =>
        certificate.Extensions[SubjectKeyIdentifierOid] is { } extension
            ? Asn1OctetString.GetInstance(Asn1Object.FromByteArray(extension.RawData)).GetOctets()
            : null;

    private static byte[]? AuthorityKeyId(X509Certificate2 certificate) =>
        certificate.Extensions[AuthorityKeyIdentifierOid] is { } extension
            ? AuthorityKeyIdentifier.GetInstance(Asn1Object.FromByteArray(extension.RawData)).GetKeyIdentifier()
            : null;
}
