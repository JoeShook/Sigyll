#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>
/// The names an API client may ask for. Staff can give a client a list of URI prefixes; every subject
/// alternative name in its orders must then be a URI under one of them. A client with no prefixes has no such
/// limit: its certificate profiles alone decide. Everything that reads or checks the rule asks here.
/// </summary>
public sealed record ApiNameRule(IReadOnlyList<string> UriPrefixes)
{
    public const int MaxPrefixes = 10;
    public const int MaxPrefixLength = 500;

    /// <summary>The problem code an order gets when it asks for a name outside the rule.</summary>
    public const string ProblemCode = "name-not-allowed";

    public static readonly ApiNameRule None = new([]);

    /// <summary>Whether the client has a limit at all.</summary>
    public bool Limits => UriPrefixes.Count > 0;

    /// <summary>The rule as it is stored: one prefix per line, or null when there is none.</summary>
    public string? Stored => Limits ? string.Join('\n', UriPrefixes) : null;

    /// <summary>The rule a client holds.</summary>
    public static ApiNameRule Of(string? stored) =>
        string.IsNullOrWhiteSpace(stored) ? None : new(Lines(stored));

    /// <summary>
    /// Reads what staff typed, one prefix per line. Each must be an http or https address that ends in a slash,
    /// so a prefix can never also match a longer host name. Throws <see cref="ApiClientException"/> otherwise.
    /// </summary>
    public static ApiNameRule Parse(string? text)
    {
        var prefixes = Lines(text ?? "").Distinct(StringComparer.Ordinal).ToList();
        if (prefixes.Count > MaxPrefixes)
            throw new ApiClientException($"An app can have at most {MaxPrefixes} prefixes.");
        foreach (var prefix in prefixes)
        {
            if (prefix.Length > MaxPrefixLength)
                throw new ApiClientException($"A prefix can be at most {MaxPrefixLength} characters.");
            if (!Uri.TryCreate(prefix, UriKind.Absolute, out var uri)
                || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
                || uri.Host.Length == 0 || uri.Query.Length > 0 || uri.Fragment.Length > 0 || uri.UserInfo.Length > 0
                || prefix.Any(char.IsWhiteSpace))
                throw new ApiClientException($"'{prefix}' is not an http or https address. Write a prefix like https://app.example.org/client/.");
            if (!prefix.EndsWith('/'))
                throw new ApiClientException($"'{prefix}' must end with a slash, so it cannot also match another host or a longer path name.");
        }
        return new(prefixes);
    }

    /// <summary>
    /// The first name of an order the rule does not allow, or null when it allows them all. Under a rule only URI
    /// names are allowed, and each must start with a prefix exactly as written.
    /// </summary>
    public (string Type, string Value)? FirstRefused(IEnumerable<(string Type, string Value)> names)
    {
        if (!Limits) return null;
        foreach (var name in names)
        {
            if (!string.Equals(name.Type, "uri", StringComparison.OrdinalIgnoreCase)
                || !UriPrefixes.Any(p => name.Value.Length > p.Length && name.Value.StartsWith(p, StringComparison.Ordinal)))
                return name;
        }
        return null;
    }

    /// <summary>What an order is told when it asks for <paramref name="refused"/>.</summary>
    public string Refusal((string Type, string Value) refused) =>
        $"This app may ask only for uri names that start with {string.Join(" or ", UriPrefixes)}. Not allowed: {refused.Type} '{refused.Value}'.";

    private static List<string> Lines(string text) =>
        [.. text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];
}
