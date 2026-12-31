#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Components;

namespace Sigyll.Portal.Services;

/// <summary>
/// The address people and apps reach this portal at, from the settings. Links in mail, the token endpoint's issuer,
/// the address a DPoP proof must name and the ACME server's URLs are built from it, never from the host a request
/// says it was sent to: whoever sends a request chooses that. Only in Development may it be left unset, and then
/// it is the request's.
/// </summary>
public sealed class PublicAddress(IConfiguration configuration, NavigationManager navigation)
{
    public const string Setting = "Portal:PublicUrl";

    /// <summary>The issuer of access tokens, where it was set on its own. It is the public address where that one is not set.</summary>
    public const string IssuerSetting = "ApiAccess:Issuer";

    /// <summary>The configured address, with a slash at its end; null when there is none.</summary>
    public static Uri? Configured(IConfiguration configuration) =>
        Read(configuration, Setting) ?? Read(configuration, IssuerSetting);

    /// <summary>The issuer: its own setting, or else the public address; null when neither is set.</summary>
    public static Uri? Issuer(IConfiguration configuration) =>
        Read(configuration, IssuerSetting) ?? Read(configuration, Setting);

    /// <summary>What is wrong with the settings, or null. Checked at start-up, so a mistake shows there.</summary>
    public static string? Problem(IConfiguration configuration, bool development)
    {
        foreach (var setting in new[] { Setting, IssuerSetting })
        {
            if (configuration[setting] is not { Length: > 0 } value) continue;
            if (!Uri.TryCreate(value, UriKind.Absolute, out var address)
                || (address.Scheme != Uri.UriSchemeHttps && !(development && address.Scheme == Uri.UriSchemeHttp))
                || address.Query.Length > 0 || address.Fragment.Length > 0)
                return $"{setting} must be a full https address without a query, such as https://portal.example.org.";
        }

        return development || Configured(configuration) is not null
            ? null
            : $"Set {Setting} to the address people and apps reach this portal at, such as https://portal.example.org. " +
              "The links in mail and the address apps prove themselves to are built from it.";
    }

    /// <summary>The full address of one of the portal's pages, for a link that leaves the portal.</summary>
    public string Page(string path) =>
        (Configured(configuration) is { } address ? new Uri(address, path) : navigation.ToAbsoluteUri(path)).AbsoluteUri;

    /// <summary>The full address an app calls for a token. It is where the issuer is, as discovery and a DPoP proof have it.</summary>
    public string TokenEndpoint =>
        (Issuer(configuration) is { } address ? new Uri(address, ApiAccess.ApiAccess.TokenPath) : navigation.ToAbsoluteUri(ApiAccess.ApiAccess.TokenPath)).AbsoluteUri;

    private static Uri? Read(IConfiguration configuration, string setting) =>
        configuration[setting] is { Length: > 0 } value ? new Uri(value.TrimEnd('/') + "/") : null;
}
