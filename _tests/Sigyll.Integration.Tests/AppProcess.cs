#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Diagnostics;

namespace Sigyll.Tests;

/// <summary>
/// An app of this repository, as built for this test run, started as a process of its own with only the settings
/// given: for a start that is refused, which ends the process.
/// </summary>
public static class AppProcess
{
    /// <summary>Nothing listens here, so an app that gets as far as its database ends there.</summary>
    public const string NoDatabase = "Host=127.0.0.1;Port=1;Database=none;Username=none;Timeout=3";

    /// <summary>Starts it, waits for it to end, and returns its exit code and everything it wrote.</summary>
    public static async Task<(int ExitCode, string Log)> RunToEndAsync(string dll, string environment, params (string Name, string Value)[] settings)
    {
        // User secrets are looked for here, so the ones on this machine are neither read nor needed.
        var home = Directory.CreateTempSubdirectory("sigyll-start-").FullName;
        try
        {
            var start = new ProcessStartInfo("dotnet", dll)
            {
                WorkingDirectory = AppContext.BaseDirectory, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
            };
            // What the other tests of this run set for their own app is not this one's.
            foreach (var name in start.Environment.Keys.Where(name => name.Contains("__")).ToList())
                start.Environment.Remove(name);
            start.Environment["ASPNETCORE_ENVIRONMENT"] = environment;
            start.Environment["DOTNET_ENVIRONMENT"] = environment;
            start.Environment["ASPNETCORE_URLS"] = "http://127.0.0.1:0";
            start.Environment["APPDATA"] = home;
            start.Environment["HOME"] = home;
            foreach (var (name, value) in settings)
                start.Environment[name] = value;

            using var app = Process.Start(start)!;
            var output = app.StandardOutput.ReadToEndAsync();
            var errors = app.StandardError.ReadToEndAsync();
            using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            try
            {
                await app.WaitForExitAsync(limit.Token);
            }
            catch (OperationCanceledException)
            {
                app.Kill(entireProcessTree: true);
                throw new TimeoutException($"{dll} did not end in time:\n{await output}{await errors}");
            }
            return (app.ExitCode, await output + await errors);
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }
}
