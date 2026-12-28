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
/// The name of a preset certificate profile this install has been given. A preset is made once: renamed or
/// deleted since, it is not made again under the name it came with.
/// </summary>
public class SeededProfilePreset
{
    /// <summary>The name the preset came with.</summary>
    public string Name { get; set; } = string.Empty;

    public DateTime SeededAt { get; set; } = DateTime.UtcNow;
}
