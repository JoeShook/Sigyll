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
/// A certificate profile that was merged into another. What refers to it by its id is led to the profile that
/// stayed, so the portal's grants and requests for it go on working. Its name is kept for the record, and so
/// that a preset merged away is not made again.
/// </summary>
public class CertificateProfileFormerName
{
    public int Id { get; set; }

    /// <summary>What the merged profile was called. For people to read; nothing is looked up by it.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// The id the merged profile had (<see cref="PublicIds"/>): what refers to it by id is led to the profile that
    /// stayed. Null for a profile merged before profiles had ids.
    /// </summary>
    public string? PublicId { get; set; }

    /// <summary>The profile it was merged into.</summary>
    public int CertificateProfileId { get; set; }
    public CertificateProfile CertificateProfile { get; set; } = null!;

    public DateTime MergedAt { get; set; } = DateTime.UtcNow;

    /// <summary>The operator who merged it.</summary>
    public string? MergedBy { get; set; }
}
