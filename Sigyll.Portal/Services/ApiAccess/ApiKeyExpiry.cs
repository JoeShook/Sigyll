#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>How an API client's key stands against its expiry, in the words the pages show.</summary>
/// <param name="Tone">The look of the tag: <c>good</c>, <c>warn</c> or <c>bad</c>.</param>
/// <param name="Label">A few words for the tag: "Expires in 12 days".</param>
public sealed record ApiKeyExpiry(string Tone, string Label)
{
    /// <summary>How long before its expiry a key is shown as needing a replacement.</summary>
    public static readonly TimeSpan SoonWindow = TimeSpan.FromDays(30);

    public bool NeedsReplacing => Tone != "good";

    public static ApiKeyExpiry Of(ApiClientKey key, DateTime now)
    {
        var left = key.ExpiresAt - now;
        if (left <= TimeSpan.Zero)
            return new("bad", "Expired");
        if (left > SoonWindow)
            return new("good", "Good");
        var days = (int)left.TotalDays;
        return new("warn", days switch
        {
            0 => "Expires today",
            1 => "Expires tomorrow",
            _ => $"Expires in {days} days",
        });
    }

    /// <summary>The key of <paramref name="client"/> that most needs a replacement, when one does.</summary>
    public static ApiClientKey? MostUrgent(ApiClient client, DateTime now) =>
        client.Keys.Where(k => Of(k, now).NeedsReplacing).MinBy(k => k.ExpiresAt);
}
