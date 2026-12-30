#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Contracts;

/// <summary>
/// What TEFCA asks of the names of a certificate, whoever asks for it: the one place that says it, in words for a
/// person. The CA's TEFCA framework refuses an order by these, and the portal tells a requester by the same ones
/// before a request is sent, so the two cannot disagree. Asked only for a trust domain that follows TEFCA; the
/// settings are that trust domain's.
/// </summary>
public static class TefcaNames
{
    /// <summary>
    /// Why these URI names may not be issued, or null: one carries a code that TEFCA does not list. Any
    /// certificate, a server's too.
    /// </summary>
    public static string? Unlisted(IEnumerable<string?> uriNames, TefcaFrameworkSettings settings)
    {
        var unlisted = ExchangePurposeSan.Scan(uriNames, settings.ExchangePurposeQueryParameter).Codes
            .Where(code => !ExchangePurposeSan.IsListed(code)).Order(StringComparer.Ordinal).ToList();
        return unlisted.Count == 0 ? null
            : $"Not a TEFCA exchange purpose: {string.Join(", ", unlisted)}. A name may carry only a code on TEFCA's list.";
    }

    /// <summary>
    /// Why a client certificate with these URI names may not be issued, or null: none of them carries an exchange
    /// purpose. A name with purposes that conflict is not what is missing; that is refused for itself.
    /// </summary>
    public static string? Missing(IEnumerable<string?> uriNames, TefcaFrameworkSettings settings)
    {
        var scan = ExchangePurposeSan.Scan(uriNames, settings.ExchangePurposeQueryParameter);
        return scan.Codes.Count > 0 || scan.AmbiguousSans.Count > 0 ? null
            : "A client certificate in a trust domain that follows TEFCA carries an exchange purpose, and none of its URI names does. " +
              $"Add a code such as T-TRTMNT as {Places(settings)} of a URI name.";
    }

    /// <summary>Where in a URI name a purpose is read, as a phrase: "the fragment or the last path segment".</summary>
    public static string Places(TefcaFrameworkSettings settings) => settings.ExchangePurposeQueryParameter is { } parameter
        ? $"the fragment, the last path segment or the '{parameter}' query parameter"
        : "the fragment or the last path segment";
}
