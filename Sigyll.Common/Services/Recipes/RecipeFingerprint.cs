#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Sigyll.Common.Data.Entities;

namespace Sigyll.Common.Services.Recipes;

/// <summary>
/// A short value that stands for everything that decides what one entry of a recipe makes: the entry itself and
/// what its profile puts in a certificate. Two fingerprints that differ mean a certificate made then and one made
/// now would not be alike, whether the recipe was edited or its profile was. A client keeps the fingerprint a
/// certificate was made from and compares it with the entry's now.
/// </summary>
public static class RecipeFingerprint
{
    /// <summary>
    /// What a profile says that does not reach a certificate made from a recipe: what it is called, who may use
    /// it, and its keys, since the entry names its own key.
    /// </summary>
    private static readonly HashSet<string> NotInACertificate =
    [
        nameof(CertificateProfile.Id), nameof(CertificateProfile.Name), nameof(CertificateProfile.Description),
        nameof(CertificateProfile.IsPreset), nameof(CertificateProfile.CreatedAt),
        nameof(CertificateProfile.AllowAutoIssue), nameof(CertificateProfile.RequiresRaApproval),
        nameof(CertificateProfile.KeyAlgorithm), nameof(CertificateProfile.KeySize), nameof(CertificateProfile.EcdsaCurve),
        nameof(CertificateProfile.AllowedKeys), nameof(CertificateProfile.ValidityDays),
    ];

    /// <summary>Every other plain value of a profile, by name. A setting added to profiles later is taken in without a change here.</summary>
    private static readonly PropertyInfo[] ProfileSettings =
    [
        .. typeof(CertificateProfile).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(p => !NotInACertificate.Contains(p.Name) && IsPlain(Nullable.GetUnderlyingType(p.PropertyType) ?? p.PropertyType))
            .OrderBy(p => p.Name, StringComparer.Ordinal),
    ];

    /// <summary>The fingerprint of <paramref name="entry"/>, whose <see cref="CertificateRecipeEntry.CertificateProfile"/> must be loaded.</summary>
    public static string Of(CertificateRecipeEntry entry)
    {
        var profile = entry.CertificateProfile;
        var text = new StringBuilder()
            .Append("label=").Append(entry.Label).Append('\n')
            .Append("key=").Append(entry.KeyAlgorithm).Append('\n')
            .Append("validityDays=").Append(entry.ValidityDays ?? profile.ValidityDays).Append('\n')
            .Append("fault=").Append(entry.Fault).Append('\n');
        foreach (var setting in ProfileSettings)
            text.Append(setting.Name).Append('=')
                .Append(Convert.ToString(setting.GetValue(profile), System.Globalization.CultureInfo.InvariantCulture)).Append('\n');
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text.ToString())))[..16];
    }

    private static bool IsPlain(Type type) => type.IsPrimitive || type.IsEnum || type == typeof(string);
}
