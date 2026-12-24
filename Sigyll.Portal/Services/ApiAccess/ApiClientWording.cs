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

/// <summary>The words and tones the pages use for an API client, kept in one place so they say the same everywhere.</summary>
public static class ApiClientWording
{
    public const string KeyPlaceholder = "-----BEGIN CERTIFICATE----- ... or a JWK with \"exp\"";

    /// <summary>The look of the status tag (<see cref="RequestWording"/> tones).</summary>
    public static string Tone(ApiClientStatus status) => status switch
    {
        ApiClientStatus.Approved => RequestWording.Good,
        ApiClientStatus.Suspended => RequestWording.Bad,
        _ => RequestWording.Warn,
    };

    /// <summary>What the status means for the owner.</summary>
    public static string StatusNote(ApiClient client) => client.Status switch
    {
        ApiClientStatus.Pending => "Waiting for staff to approve it. Until then it cannot get a token.",
        ApiClientStatus.Approved => $"Approved {client.DecidedAt?.ToString(ApiClientKeyParser.DateFormat)}. It can get tokens.",
        _ => $"Suspended {client.DecidedAt?.ToString(ApiClientKeyParser.DateFormat)}. It cannot get tokens; contact staff.",
    };
}
