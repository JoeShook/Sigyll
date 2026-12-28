#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Data.Entities;

/// <summary>
/// A name a trust domain had before it was renamed. The portal's grants, requests and API clients know a trust
/// domain by name; it answers to the names it had, so a rename does not take a grant away.
/// </summary>
public class TrustDomainFormerName
{
    public int Id { get; set; }

    /// <summary>The name the trust domain had. No other trust domain may take it while it is listed.</summary>
    public string Name { get; set; } = string.Empty;

    public int TrustDomainId { get; set; }
    public TrustDomain TrustDomain { get; set; } = null!;

    public DateTime RenamedAt { get; set; } = DateTime.UtcNow;

    /// <summary>The operator who renamed it.</summary>
    public string? RenamedBy { get; set; }
}
