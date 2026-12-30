#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sigyll.Contracts;

/// <summary>
/// A trust framework a trust domain adopted, as the catalogue carries it: the framework's id, which never changes,
/// and its settings for that trust domain as JSON, in the shape the framework defines.
/// </summary>
public sealed class CatalogFramework
{
    private static readonly JsonElement NoSettings = JsonDocument.Parse("{}").RootElement.Clone();

    /// <summary>The framework's id, such as <c>tefca</c>.</summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>The framework's settings for the trust domain; an empty object when it has none.</summary>
    public JsonElement Settings { get; set; } = NoSettings;
}

/// <summary>
/// The settings of the TEFCA framework (<see cref="FrameworkId"/>) for one trust domain. The CA keeps them with the
/// trust domain and the catalogue carries them, so the CA and the portal read a name the same way.
/// </summary>
public sealed class TefcaFrameworkSettings
{
    /// <summary>The id of the TEFCA framework. It never changes.</summary>
    public const string FrameworkId = "tefca";

    /// <summary>How the settings are written as JSON: camel case, with a setting that is not set left out.</summary>
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>
    /// The name of the query parameter that can carry an exchange purpose in a URI name
    /// (<c>?&lt;name&gt;=T-TRTMNT</c>), matched case-sensitively. Not set, a purpose is read from the fragment and
    /// the last path segment only.
    /// </summary>
    public string? ExchangePurposeQueryParameter { get; set; }
}
