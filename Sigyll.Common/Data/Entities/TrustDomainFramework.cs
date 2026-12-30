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
/// A trust framework a trust domain adopted (<see cref="Services.Frameworks.TrustFramework"/>). The framework
/// itself is code; this row says the trust domain follows it and holds its settings there.
/// </summary>
public class TrustDomainFramework
{
    public int Id { get; set; }

    public int TrustDomainId { get; set; }
    public TrustDomain TrustDomain { get; set; } = null!;

    /// <summary>The framework's id in code, such as <c>tefca</c>. It never changes.</summary>
    public string FrameworkId { get; set; } = string.Empty;

    /// <summary>The framework's settings for this trust domain, as JSON in the shape the framework defines; <c>{}</c> for none.</summary>
    public string Settings { get; set; } = "{}";

    /// <summary>When the trust domain adopted the framework (UTC), and who had it do so.</summary>
    public DateTime AdoptedAt { get; set; } = DateTime.UtcNow;
    public string AdoptedBy { get; set; } = string.Empty;
}
