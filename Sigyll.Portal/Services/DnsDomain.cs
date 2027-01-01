#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace Sigyll.Portal.Services;

/// <summary>A DNS domain as someone typed it, brought to the one form the portal keeps and compares.</summary>
public static class DnsDomain
{
    /// <summary>The longest a DNS name can be in text.</summary>
    public const int MaxLength = 253;

    private const int MaxLabelLength = 63;
    private static readonly IdnMapping Idn = new();

    /// <summary>
    /// The domain in lower case, without a leading wildcard and without a dot at either end, names in other scripts
    /// in their ASCII form. False, with what to tell the person, when it is not a domain an organization could control.
    /// </summary>
    public static bool TryNormalize(string? typed, [NotNullWhen(true)] out string? domain, [NotNullWhen(false)] out string? problem)
    {
        domain = null;
        var name = (typed ?? "").Trim();
        if (name.StartsWith("*.", StringComparison.Ordinal))
            name = name[2..];
        name = name.TrimEnd('.');
        if (name.Length == 0)
        {
            problem = "Enter a domain, such as example.org.";
            return false;
        }

        try
        {
            name = Idn.GetAscii(name).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            problem = $"'{typed!.Trim()}' is not a domain name.";
            return false;
        }

        var labels = name.Split('.');
        if (name.Length > MaxLength || labels.Any(l => !IsLabel(l)))
        {
            problem = $"'{typed!.Trim()}' is not a domain name. Enter it as DNS has it, such as example.org, without https:// or a path.";
            return false;
        }
        if (labels.Length < 2)
        {
            problem = $"'{name}' is a whole top-level domain. Enter the organization's own domain, such as example.{name}.";
            return false;
        }
        if (labels[^1].All(char.IsAsciiDigit))
        {
            problem = "Enter a domain name, not an IP address.";
            return false;
        }

        domain = name;
        problem = null;
        return true;
    }

    private static bool IsLabel(string label) =>
        label.Length is > 0 and <= MaxLabelLength
        && label[0] != '-' && label[^1] != '-'
        && label.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-');
}
