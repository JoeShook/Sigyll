#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Services.Downloads;

/// <summary>
/// Decides whether an address lies under a safe download URL, and how it is then fetched. An entry is a scheme, a
/// host, a port and a folder. An address is covered when its host and port are the entry's and its path is in the
/// entry's folder. An https entry also covers the http address of the same host, which is then fetched over https:
/// certificates often name http addresses that the same site serves over https too. An http entry covers http only.
/// </summary>
public static class SafeDownloadList
{
    public const int MaxUrlLength = 500;

    /// <summary>
    /// The entry as it is stored, or why it can't be one: <c>https://pki.example.com/</c> or, for part of a site,
    /// <c>https://pki.example.com/crls/</c>.
    /// </summary>
    public static (string? Url, string? Error) Normalize(string? typed)
    {
        var text = typed?.Trim() ?? string.Empty;
        if (text.Length == 0)
            return (null, "Type the URL: https://, the host, and a folder if only part of the site is meant.");
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || string.IsNullOrEmpty(uri.Host))
            return (null, $"'{text}' is not a full URL. A safe download URL starts with https:// or http://.");
        if (uri.UserInfo.Length > 0)
            return (null, "Leave out the user name and password: a safe download URL is a host and a folder.");
        if (uri.Query.Length > 0 || uri.Fragment.Length > 0)
            return (null, "Leave out everything from the ? or # on: a safe download URL is a host and a folder.");
        if (HasEncodedSeparator(uri.AbsolutePath))
            return (null, "The folder holds an encoded slash or dot. Type it plainly.");

        var folder = uri.AbsolutePath.EndsWith('/') ? uri.AbsolutePath : uri.AbsolutePath + "/";
        var url = $"{uri.Scheme}://{Authority(uri)}{folder}";
        return url.Length > MaxUrlLength ? (null, $"The URL is longer than {MaxUrlLength} characters.") : (url, null);
    }

    /// <summary>
    /// The address to fetch when <paramref name="address"/> lies under one of <paramref name="entries"/>, or null
    /// when it lies under none. The result differs from the address only by its scheme, when an https entry covers
    /// an http address.
    /// </summary>
    public static Uri? Resolve(IEnumerable<string> entries, string? address) =>
        Uri.TryCreate(address?.Trim(), UriKind.Absolute, out var uri) ? Resolve(entries, uri) : null;

    /// <inheritdoc cref="Resolve(IEnumerable{string}, string?)"/>
    public static Uri? Resolve(IEnumerable<string> entries, Uri address)
    {
        if (!address.IsAbsoluteUri || address.Scheme is not ("http" or "https") || string.IsNullOrEmpty(address.Host)
            || address.UserInfo.Length > 0 || HasEncodedSeparator(address.AbsolutePath))
            return null;

        Uri? upgraded = null;
        foreach (var entry in entries)
        {
            if (!Uri.TryCreate(entry, UriKind.Absolute, out var safe)
                || !string.Equals(safe.IdnHost, address.IdnHost, StringComparison.OrdinalIgnoreCase)
                || !address.AbsolutePath.StartsWith(safe.AbsolutePath, StringComparison.Ordinal))
                continue;

            // The same scheme and port: fetched as it is written.
            if (safe.Scheme == address.Scheme && safe.Port == address.Port)
                return address;

            // An https entry takes the plain http address of its host, over https at the entry's port.
            if (safe.Scheme == "https" && address.Scheme == "http" && address.IsDefaultPort)
                upgraded ??= new UriBuilder(address) { Scheme = "https", Port = safe.IsDefaultPort ? -1 : safe.Port }.Uri;
        }

        return upgraded;
    }

    /// <summary>The entry among <paramref name="entries"/> that covers the address, for showing which one did.</summary>
    public static string? CoveredBy(IEnumerable<string> entries, string? address) =>
        entries.FirstOrDefault(entry => Resolve([entry], address) != null);

    private static string Authority(Uri uri) =>
        uri.IsDefaultPort ? uri.IdnHost.ToLowerInvariant() : $"{uri.IdnHost.ToLowerInvariant()}:{uri.Port}";

    // A folder is compared as text, so a slash, backslash or dot written in code would not mean what it reads as.
    private static bool HasEncodedSeparator(string path) =>
        path.Contains('\\')
        || path.Contains("%2f", StringComparison.OrdinalIgnoreCase)
        || path.Contains("%5c", StringComparison.OrdinalIgnoreCase)
        || path.Contains("%2e", StringComparison.OrdinalIgnoreCase);
}
