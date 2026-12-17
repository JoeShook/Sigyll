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
/// Which build of Sigyll is running, so an operator can tell whether a deployment has landed. The revision is the
/// source commit the image was built from (environment variable <c>SIGYLL_REVISION</c>, set by the Dockerfile's
/// <c>SOURCE_REVISION</c> build argument); a build without one, such as a project run from an IDE, has none.
/// </summary>
public sealed record BuildInfo(string? Revision, DateTime? BuiltUtc, DateTime StartedUtc)
{
    public const string RevisionVariable = "SIGYLL_REVISION";

    public static BuildInfo Current { get; } = Read();

    /// <summary>The revision, shortened to 12 characters when it is a full commit id, or "local build".</summary>
    public string RevisionText => string.IsNullOrWhiteSpace(Revision)
        ? "local build"
        : Revision.Trim() is { Length: > 12 } full && full.All(Uri.IsHexDigit) ? full[..12] : Revision.Trim();

    /// <summary>For example "9e0643c2a1b4, built 2026-12-17 00:07 UTC".</summary>
    public string Summary => BuiltUtc is { } built ? $"{RevisionText}, built {Stamp(built)}" : RevisionText;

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

        return new BuildInfo(Environment.GetEnvironmentVariable(RevisionVariable), built, started);
    }
}
