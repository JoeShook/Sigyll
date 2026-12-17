#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Globalization;

namespace Sigyll.Common.Services;

/// <summary>
/// Which build of Sigyll is running, so an operator can tell whether a deployment has landed. The version is the
/// one in <c>Directory.Build.props</c>, compiled into the assembly. The revision is the
/// source commit the image was built from (environment variable <c>SIGYLL_REVISION</c>, set by the Dockerfile's
/// <c>SOURCE_REVISION</c> build argument); a build without one, such as a project run from an IDE, has none.
/// </summary>
public sealed record BuildInfo(string Version, string? Revision, DateTime? BuiltUtc, DateTime StartedUtc)
{
    public const string RevisionVariable = "SIGYLL_REVISION";

    public static BuildInfo Current { get; } = Read();

    /// <summary>The revision, shortened to 12 characters when it is a full commit id, or "local build".</summary>
    public string RevisionText => string.IsNullOrWhiteSpace(Revision)
        ? "local build"
        : Revision.Trim() is { Length: > 12 } full && full.All(Uri.IsHexDigit) ? full[..12] : Revision.Trim();

    /// <summary>For example "1.10.0 (9e0643c2a1b4), built 2026-12-17 00:07 UTC".</summary>
    public string Summary =>
        $"{Version} ({RevisionText})" + (BuiltUtc is { } built ? $", built {Stamp(built)}" : string.Empty);

    /// <summary>
    /// The version without build metadata: the SDK appends "+commit" to the informational version when it builds
    /// inside a git checkout, and the revision is shown separately.
    /// </summary>
    public static string VersionOf(string? informationalVersion)
    {
        var text = informationalVersion?.Trim();
        if (string.IsNullOrEmpty(text)) return "unknown";
        var plus = text.IndexOf('+');
        return plus < 0 ? text : text[..plus];
    }

    public string StartedText => Stamp(StartedUtc);

    private static string Stamp(DateTime utc) =>
        utc.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC";

    private static BuildInfo Read()
    {
        DateTime? built = null;
        try
        {
            // The application's own file is written when it is compiled.
            var entry = System.Reflection.Assembly.GetEntryAssembly()?.Location;
            if (!string.IsNullOrEmpty(entry) && File.Exists(entry))
                built = File.GetLastWriteTimeUtc(entry);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
        }

        DateTime started;
        try
        {
            started = System.Diagnostics.Process.GetCurrentProcess().StartTime.ToUniversalTime();
        }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException or System.ComponentModel.Win32Exception)
        {
            started = DateTime.UtcNow;
        }

        var version = VersionOf(System.Reflection.CustomAttributeExtensions
            .GetCustomAttribute<System.Reflection.AssemblyInformationalVersionAttribute>(typeof(BuildInfo).Assembly)
            ?.InformationalVersion);

        return new BuildInfo(version, Environment.GetEnvironmentVariable(RevisionVariable), built, started);
    }
}
