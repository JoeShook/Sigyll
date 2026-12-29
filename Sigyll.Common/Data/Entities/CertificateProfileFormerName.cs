#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Data.Entities;

/// <summary>
/// The name of a certificate profile that was merged into another. The profile that stayed answers to it, so the
/// portal, its API clients and their grants, which know a profile by name, go on working.
/// </summary>
public class CertificateProfileFormerName
{
    public int Id { get; set; }

    /// <summary>The name the merged profile had. No profile may take it while it is listed.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// The id the merged profile had (<see cref="PublicIds"/>): what refers to it by id is led to the profile that
    /// stayed. Null for a profile merged before profiles had ids.
    /// </summary>
    public string? PublicId { get; set; }

    /// <summary>The profile that answers to the name now.</summary>
    public int CertificateProfileId { get; set; }
    public CertificateProfile CertificateProfile { get; set; } = null!;

    public DateTime MergedAt { get; set; } = DateTime.UtcNow;

    /// <summary>The operator who merged it.</summary>
    public string? MergedBy { get; set; }
}
