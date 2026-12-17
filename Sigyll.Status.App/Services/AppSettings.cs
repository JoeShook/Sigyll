#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Status.App.Services;

/// <summary>Which Sigyll this app talks to. Kept on the device between runs.</summary>
public sealed class AppSettings
{
    private const string ServerKey = "sigyll-server";

    /// <summary>A local AppHost, until the operator types another address.</summary>
    public const string DefaultServer = "https://sigyll.dev.localhost:7200";

    public string Server
    {
        get => Preferences.Default.Get(ServerKey, DefaultServer);
        set => Preferences.Default.Set(ServerKey, Normalize(value));
    }

    /// <summary>An address with a scheme and no trailing slash; null when it is not an https address.</summary>
    public static string? TryNormalize(string? address)
    {
        if (string.IsNullOrWhiteSpace(address))
            return null;
        var text = address.Trim();
        if (!text.Contains("://", StringComparison.Ordinal))
            text = "https://" + text;
        return Uri.TryCreate(text, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps
            ? uri.GetLeftPart(UriPartial.Authority)
            : null;
    }

    private static string Normalize(string address) =>
        TryNormalize(address) ?? throw new ArgumentException("The server address must be an https address.", nameof(address));
}
