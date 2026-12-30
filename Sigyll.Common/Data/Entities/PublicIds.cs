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
/// The id something outside this database knows a trust domain, a certificate profile or a recipe by: the portal,
/// its API clients, an export. Made once when the row is made, never changed and never given to another, so what
/// refers to it by this id still means it after a rename. A name is for people to read; it is not a reference.
/// The prefix says what kind of thing the id is (<c>td_</c>, <c>prof_</c>, <c>rcp_</c>).
/// </summary>
public static class PublicIds
{
    public const string TrustDomain = "td";
    public const string Profile = "prof";
    public const string Recipe = "rcp";
    public const string RecipeEntry = "rce";

    public const int MaxLength = 64;

    public static string New(string prefix) => $"{prefix}_{Guid.NewGuid():N}";
}
