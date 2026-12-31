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
using Sigyll.Common.Services.Issuance;
using Sigyll.Common.ViewModels;

namespace Sigyll.Common.Services.Frameworks;

/// <summary>
/// A trust framework: the business rules of one community or programme, such as TEFCA, written as a module with
/// an id that never changes. A trust domain adopts the frameworks it follows
/// (<see cref="Data.Entities.TrustDomainFramework"/>), and a framework's rules and settings touch only the trust
/// domains that adopted it. A rule that fits only some trust domains goes into a framework, not into a column of
/// every trust domain. Every framework is listed in <see cref="TrustFrameworks"/> and nowhere else.
/// </summary>
public abstract class TrustFramework
{
    /// <summary>The settings JSON of a framework that has none, or whose settings are all left as they start.</summary>
    public const string NoSettings = "{}";

    /// <summary>What trust domains, the catalogue and exports know the framework by. Lower case; never changed.</summary>
    public abstract string Id { get; }

    /// <summary>What people read.</summary>
    public abstract string Name { get; }

    /// <summary>A sentence for the trust domain editor: what adopting the framework does.</summary>
    public abstract string Description { get; }

    /// <summary>
    /// The ids of the frameworks a trust domain cannot follow together with this one. Either of a pair may name
    /// the other (<see cref="TrustFrameworks.Conflict"/>).
    /// </summary>
    public virtual IReadOnlyCollection<string> ConflictsWith => [];

    /// <summary>
    /// The types of name a certificate may carry in a trust domain that follows this framework though its profile
    /// does not list them: ones the framework makes optional, which a profile cannot say, since a type it lists is
    /// required.
    /// </summary>
    public virtual IReadOnlyList<SanType> OptionalSanTypes => [];

    /// <summary>
    /// Reads a trust domain's settings for this framework from their JSON (null or blank for none): the settings,
    /// tidied, with the JSON to keep, or why they cannot be used, in words for the operator.
    /// </summary>
    public abstract FrameworkSettingsReading ReadSettings(string? json);

    /// <summary>
    /// The same for settings held as an object of this framework's settings type, as an editor holds them. The
    /// object is left as it is; <see cref="FrameworkSettingsReading.Settings"/> is a tidied copy.
    /// </summary>
    public abstract FrameworkSettingsReading CheckSettings(object settings);

    /// <summary>
    /// The rules this framework adds to the issuance gate in a trust domain with these settings, as
    /// <see cref="ReadSettings"/> returned them.
    /// </summary>
    public abstract IReadOnlyList<IssuanceRule> Rules(object settings);
}

/// <summary>
/// What <see cref="TrustFramework.ReadSettings"/> made of a settings JSON: <see cref="Settings"/> and the
/// <see cref="Json"/> to keep, or <see cref="Error"/>.
/// </summary>
public sealed record FrameworkSettingsReading(object? Settings, string? Json, string? Error)
{
    public bool Usable => Error is null;
}

/// <summary>A trust framework whose settings are a <typeparamref name="TSettings"/>.</summary>
public abstract class TrustFramework<TSettings> : TrustFramework where TSettings : class, new()
{
    // A setting this version does not know is an error, not something to skip: a newer version may have meant a rule by it.
    private static readonly JsonSerializerOptions Reading = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        // The same setting given twice does not say which is meant.
        AllowDuplicateProperties = false,
    };

    private static readonly JsonSerializerOptions Writing = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>Tidies the settings in place (trims, turns blank into not set) and says what is wrong with them, or null.</summary>
    protected virtual string? Check(TSettings settings) => null;

    /// <summary>The rules this framework adds to the issuance gate in a trust domain with these settings.</summary>
    protected abstract IReadOnlyList<IssuanceRule> Rules(TSettings settings);

    /// <summary>The JSON kept for <paramref name="settings"/>. Does not check them; <see cref="TrustFramework.ReadSettings"/> does.</summary>
    public static string Write(TSettings settings) => JsonSerializer.Serialize(settings, Writing);

    public sealed override FrameworkSettingsReading ReadSettings(string? json)
    {
        TSettings settings;
        try
        {
            settings = string.IsNullOrWhiteSpace(json) ? new TSettings()
                : JsonSerializer.Deserialize<TSettings>(json, Reading) ?? throw new JsonException("The settings are null.");
        }
        catch (JsonException)
        {
            return new FrameworkSettingsReading(null, null,
                $"The settings of the {Name} framework cannot be read. They may have been written by a newer Sigyll.");
        }

        return Check(settings) is { } wrong
            ? new FrameworkSettingsReading(null, null, wrong)
            : new FrameworkSettingsReading(settings, Write(settings), null);
    }

    public sealed override FrameworkSettingsReading CheckSettings(object settings) =>
        ReadSettings(Write(settings as TSettings ?? throw new ArgumentException($"Not the settings of the {Name} framework.", nameof(settings))));

    public sealed override IReadOnlyList<IssuanceRule> Rules(object settings) =>
        Rules(settings as TSettings ?? throw new ArgumentException($"Not the settings of the {Name} framework.", nameof(settings)));
}
