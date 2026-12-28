#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Components;

namespace Sigyll.UI.Components.Shared;

/// <summary>How the search box of a <see cref="ListFilter"/> narrows a list held in memory.</summary>
public static class ListFilterText
{
    /// <summary>
    /// True when every word typed is somewhere in the row's text, in any order and any case. Nothing typed
    /// matches every row.
    /// </summary>
    public static bool Matches(string? typed, params string?[] rowText)
    {
        if (string.IsNullOrWhiteSpace(typed))
        {
            return true;
        }

        foreach (var word in typed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            var found = false;
            foreach (var text in rowText)
            {
                if (text != null && text.Contains(word, StringComparison.OrdinalIgnoreCase))
                {
                    found = true;
                    break;
                }
            }

            if (!found)
            {
                return false;
            }
        }

        return true;
    }
}

/// <summary>Keeps a filter in the page's address, so a refresh, Back and a copied link show the same rows.</summary>
public static class ListFilterAddress
{
    /// <summary>The value a name has in an address, or null when it is not there.</summary>
    public static string? Read(string uri, string key)
    {
        var mark = uri.IndexOf('?');
        if (mark < 0)
        {
            return null;
        }

        var query = uri[(mark + 1)..];
        var hash = query.IndexOf('#');
        if (hash >= 0)
        {
            query = query[..hash];
        }

        foreach (var pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var equals = pair.IndexOf('=');
            var name = Uri.UnescapeDataString((equals < 0 ? pair : pair[..equals]).Replace('+', ' '));
            if (string.Equals(name, key, StringComparison.Ordinal))
            {
                return equals < 0 ? string.Empty : Uri.UnescapeDataString(pair[(equals + 1)..].Replace('+', ' '));
            }
        }

        return null;
    }

    /// <summary>
    /// Puts the value under its name in the address, or takes the name out for an empty value. The page is not
    /// loaded again and no step is added to the browser's history: Back leaves the list, it does not undo typing.
    /// </summary>
    public static void Write(NavigationManager navigation, string key, string value)
    {
        var current = Read(navigation.Uri, key) ?? string.Empty;
        if (string.Equals(current, value, StringComparison.Ordinal))
        {
            return;
        }

        navigation.NavigateTo(
            navigation.GetUriWithQueryParameter(key, value.Length == 0 ? null : value),
            new NavigationOptions { ReplaceHistoryEntry = true });
    }
}
