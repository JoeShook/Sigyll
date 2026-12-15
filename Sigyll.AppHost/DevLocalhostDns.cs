#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.ComponentModel;
using System.Diagnostics;
using System.Net;

namespace Sigyll.AppHost;

/// <summary>
/// Makes the dev hostnames resolve on macOS.
/// </summary>
/// <remarks>
/// <para>
/// sigyll.dev.localhost and sigyll-portal.dev.localhost are the dashboard URLs and the passkey Relying Party
/// IDs. Windows and Linux map every *.localhost name to loopback. macOS resolves the single name
/// <c>localhost</c> and leaves the rest unanswered, so Safari and <c>Dns.GetHostAddresses</c> cannot open
/// the apps. Chrome resolves the suffix on its own.
/// </para>
/// <para>
/// When the names already point at loopback (a resolver file, dnsmasq, or /etc/hosts), startup does nothing.
/// Otherwise it sends the <c>.localhost</c> suffix to 127.0.0.1: Homebrew dnsmasq on port 53 and
/// <c>/etc/resolver/localhost</c>, which is what macOS uses for one domain. The two dev names are written to
/// <c>/etc/hosts</c> when that resolver cannot be started. Writing the resolver and the hosts file needs an
/// administrator password. Canceling the password leaves DNS as it is and the AppHost still starts.
/// </para>
/// </remarks>
internal static class DevLocalhostDns
{
    public const string SigyllHost = "sigyll.dev.localhost";
    public const string PortalHost = "sigyll-portal.dev.localhost";

    const string DropIn = """
        # Every name under .localhost answers as loopback. macOS does not do this itself.
        # /etc/resolver/localhost sends only that domain here.
        # Added by Sigyll.AppHost.
        listen-address=127.0.0.1
        bind-interfaces
        port=53
        no-resolv
        no-hosts
        address=/localhost/127.0.0.1
        local=/localhost/

        """;

    public static void Ensure(IDistributedApplicationBuilder builder)
    {
        if (builder.ExecutionContext.IsPublishMode || !OperatingSystem.IsMacOS())
            return;

        if (DevHostsResolve())
            return;

        Console.Error.WriteLine(
            "[sigyll] sigyll.dev.localhost and sigyll-portal.dev.localhost do not resolve to 127.0.0.1.");

        try
        {
            Repair();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[sigyll] Dev hostname DNS was left unchanged: {ex.Message}");
        }

        if (DevHostsResolve(attempts: 5))
        {
            Console.WriteLine(
                "[sigyll] sigyll.dev.localhost and sigyll-portal.dev.localhost resolve to 127.0.0.1.");
            return;
        }

        Console.Error.WriteLine(
            "[sigyll] Safari opens the dev URLs once those names resolve to 127.0.0.1. " +
            "Chrome resolves *.localhost on its own.");
    }

    static void Repair()
    {
        var brew = FindBrew();
        var prefix = brew is null ? null : BrewPrefix(brew);
        var installed = prefix is not null && DnsmasqInstalled(prefix);

        if (brew is not null && prefix is not null && !installed && !LoopbackDnsAnswers())
        {
            Console.Error.WriteLine(
                "[sigyll] Installing dnsmasq with Homebrew so every *.localhost name resolves to 127.0.0.1.");
            if (TryRun(brew, ["install", "dnsmasq"], TimeSpan.FromMinutes(10), inheritOutput: true, out _, out _))
                installed = DnsmasqInstalled(prefix);
            else
                Console.Error.WriteLine(
                    "[sigyll] dnsmasq was not installed. The two dev hostnames will be added to /etc/hosts.");
        }

        var wroteDropIn = false;
        if (installed && prefix is not null)
        {
            try
            {
                wroteDropIn = EnsureDropIn(prefix);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"[sigyll] Could not write the dnsmasq drop-in: {ex.Message}");
                installed = false;
            }
        }

        var answering = LoopbackDnsAnswers();
        var useDnsmasq = installed || answering;

        if (useDnsmasq)
        {
            Console.Error.WriteLine(
                "[sigyll] Pointing .localhost at 127.0.0.1. macOS asks for an administrator password.");
        }
        else
        {
            Console.Error.WriteLine(
                "[sigyll] Adding the dev hostnames to /etc/hosts. macOS asks for an administrator password.");
        }

        Console.Out.Flush();
        Console.Error.Flush();

        var scriptPath = Path.Combine(Path.GetTempPath(), $"sigyll-dev-localhost-dns-{Guid.NewGuid():N}.sh");
        File.WriteAllText(scriptPath, RepairScript(
            hostsFirst: !useDnsmasq,
            writeResolver: useDnsmasq && !ResolverPointsAtLoopback(),
            restartDnsmasq: installed && (wroteDropIn || !answering),
            brew: brew ?? ""));

        try
        {
            RunAdminScript(scriptPath);
        }
        finally
        {
            try
            {
                File.Delete(scriptPath);
            }
            catch (IOException)
            {
            }
        }
    }

    static bool DevHostsResolve(int attempts = 1)
    {
        for (var i = 0; i < attempts; i++)
        {
            if (ResolvesToLoopback(SigyllHost) && ResolvesToLoopback(PortalHost))
                return true;
            if (i + 1 < attempts)
                Thread.Sleep(TimeSpan.FromMilliseconds(400));
        }

        return false;
    }

    static bool ResolvesToLoopback(string name)
    {
        try
        {
            var task = Dns.GetHostAddressesAsync(name);
            if (!task.Wait(TimeSpan.FromSeconds(2)))
            {
                _ = task.ContinueWith(
                    static t => _ = t.Exception,
                    CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted,
                    TaskScheduler.Default);
                return false;
            }

            var addresses = task.GetAwaiter().GetResult();
            return addresses.Length > 0 && addresses.All(static address => IPAddress.IsLoopback(address));
        }
        catch (Exception ex) when (ex is AggregateException or System.Net.Sockets.SocketException)
        {
            return false;
        }
    }

    static bool LoopbackDnsAnswers()
    {
        if (!File.Exists("/usr/bin/dig"))
            return false;

        if (!TryRun(
                "/usr/bin/dig",
                ["+short", "+time=1", "+tries=1", "@127.0.0.1", SigyllHost, "A"],
                TimeSpan.FromSeconds(5),
                inheritOutput: false,
                out var stdout,
                out _))
            return false;

        return stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Any(line => line == "127.0.0.1");
    }

    static bool ResolverPointsAtLoopback()
    {
        const string path = "/etc/resolver/localhost";
        if (!File.Exists(path))
            return false;

        try
        {
            foreach (var line in File.ReadLines(path))
            {
                var trimmed = line.Trim();
                if (trimmed.StartsWith("nameserver ", StringComparison.Ordinal)
                    && trimmed["nameserver ".Length..].Trim() == "127.0.0.1")
                    return true;
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }

        return false;
    }

    /// <summary>True when a new drop-in was written and dnsmasq has to be restarted to read it.</summary>
    static bool EnsureDropIn(string prefix)
    {
        var dir = Path.Combine(prefix, "etc", "dnsmasq.d");
        Directory.CreateDirectory(dir);
        foreach (var file in Directory.EnumerateFiles(dir, "*.conf"))
        {
            try
            {
                if (File.ReadAllText(file).Contains("address=/localhost/", StringComparison.Ordinal))
                    return false;
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        File.WriteAllText(Path.Combine(dir, "sigyll-localhost.conf"), DropIn);
        return true;
    }

    static bool DnsmasqInstalled(string prefix) =>
        File.Exists(Path.Combine(prefix, "opt", "dnsmasq", "sbin", "dnsmasq"))
        || File.Exists(Path.Combine(prefix, "sbin", "dnsmasq"));

    static string? FindBrew()
    {
        foreach (var path in new[] { "/opt/homebrew/bin/brew", "/usr/local/bin/brew" })
        {
            if (File.Exists(path))
                return path;
        }

        return null;
    }

    static string? BrewPrefix(string brew)
    {
        if (!TryRun(brew, ["--prefix"], TimeSpan.FromSeconds(20), inheritOutput: false, out var stdout, out _))
            return null;

        var prefix = stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .FirstOrDefault();
        return prefix is not null && prefix.StartsWith('/') ? prefix : null;
    }

    static void RunAdminScript(string scriptPath)
    {
        // quoted form of the path keeps spaces out of the shell. The password dialog belongs to osascript;
        // startup keeps going when it is canceled.
        bool ok;
        string stdout, stderr;
        if (Environment.IsPrivilegedProcess)
        {
            ok = TryRun("/bin/bash", [scriptPath], TimeSpan.FromMinutes(2), inheritOutput: true, out stdout, out stderr);
        }
        else
        {
            ok = TryRun(
                "/usr/bin/osascript",
                [
                    "-e", "on run argv",
                    "-e", "do shell script \"/bin/bash \" & quoted form of (item 1 of argv) with administrator privileges",
                    "-e", "end run",
                    "--", scriptPath,
                ],
                TimeSpan.FromMinutes(4),
                inheritOutput: false,
                out stdout,
                out stderr);
        }
        if (ok)
            return;

        var detail = stderr.Trim().Length > 0 ? stderr.Trim() : stdout.Trim();
        if (detail.Contains("User canceled", StringComparison.OrdinalIgnoreCase)
            || detail.Contains("(-128)", StringComparison.Ordinal))
        {
            Console.Error.WriteLine(
                "[sigyll] The administrator password was canceled. Dev hostname DNS was left as it is.");
            return;
        }

        Console.Error.WriteLine(detail.Length > 0
            ? $"[sigyll] {detail}"
            : "[sigyll] The local resolver was not updated.");
    }

    static string RepairScript(bool hostsFirst, bool writeResolver, bool restartDnsmasq, string brew) =>
        """
        #!/bin/bash
        # Sigyll.AppHost: send *.localhost to 127.0.0.1 so the dev hostnames resolve.
        # /bin/bash on macOS is 3.2. Keep this script compatible with it.
        set -u

        HOSTS_FIRST=__HOSTS_FIRST__
        WRITE_RESOLVER=__WRITE_RESOLVER__
        RESTART_DNSMASQ=__RESTART_DNSMASQ__
        BREW=__BREW__

        write_resolver() {
          /bin/mkdir -p /etc/resolver
          /bin/cat > /etc/resolver/localhost <<'EOF'
        nameserver 127.0.0.1
        EOF
        }

        name_mapped() {
          /usr/bin/awk -v name="$1" '
            /^[[:space:]]*#/ { next }
            $1 == "127.0.0.1" || $1 == "::1" {
              for (i = 2; i <= NF; i++) if ($i == name) found = 1
            }
            END { exit (found ? 0 : 1) }
          ' /etc/hosts
        }

        dev_names_resolve() {
          /usr/bin/dscacheutil -q host -a name __SIGYLL_HOST__ | /usr/bin/awk '/^ip_address:/ { print $2 }' | /usr/bin/grep -qx '127.0.0.1' \
            && /usr/bin/dscacheutil -q host -a name __PORTAL_HOST__ | /usr/bin/awk '/^ip_address:/ { print $2 }' | /usr/bin/grep -qx '127.0.0.1'
        }

        flush() {
          /usr/bin/dscacheutil -flushcache || true
          /usr/bin/killall -HUP mDNSResponder || true
        }

        ensure_hosts() {
          if /usr/bin/grep -qF '# BEGIN Sigyll.AppHost dev hostnames' /etc/hosts; then
            return 0
          fi
          if name_mapped __SIGYLL_HOST__ && name_mapped __PORTAL_HOST__; then
            return 0
          fi
          /bin/cat >> /etc/hosts <<'EOF'

        # BEGIN Sigyll.AppHost dev hostnames
        # macOS leaves *.localhost unresolved. These are the Sigyll dev dashboard names.
        127.0.0.1 __SIGYLL_HOST__ __PORTAL_HOST__
        ::1 __SIGYLL_HOST__ __PORTAL_HOST__
        # END Sigyll.AppHost dev hostnames
        EOF
        }

        if [ "$HOSTS_FIRST" = 1 ]; then
          ensure_hosts
          flush
          exit 0
        fi

        if [ "$WRITE_RESOLVER" = 1 ]; then
          write_resolver
        fi

        if [ "$RESTART_DNSMASQ" = 1 ] && [ -n "$BREW" ]; then
          "$BREW" services restart dnsmasq || "$BREW" services start dnsmasq || true
        fi

        flush
        ok=0
        i=0
        while [ "$i" -lt 8 ]; do
          if dev_names_resolve; then
            ok=1
            break
          fi
          i=$((i + 1))
          /bin/sleep 1
        done

        if [ "$ok" != 1 ]; then
          ensure_hosts
          flush
        fi
        """
        .Replace("__HOSTS_FIRST__", hostsFirst ? "1" : "0", StringComparison.Ordinal)
        .Replace("__WRITE_RESOLVER__", writeResolver ? "1" : "0", StringComparison.Ordinal)
        .Replace("__RESTART_DNSMASQ__", restartDnsmasq ? "1" : "0", StringComparison.Ordinal)
        .Replace("__BREW__", ShellQuote(brew), StringComparison.Ordinal)
        .Replace("__SIGYLL_HOST__", SigyllHost, StringComparison.Ordinal)
        .Replace("__PORTAL_HOST__", PortalHost, StringComparison.Ordinal);

    static string ShellQuote(string value) => "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";

    static bool TryRun(
        string file,
        IReadOnlyList<string> args,
        TimeSpan timeout,
        bool inheritOutput,
        out string stdout,
        out string stderr)
    {
        stdout = "";
        stderr = "";
        var start = new ProcessStartInfo(file)
        {
            UseShellExecute = false,
            RedirectStandardOutput = !inheritOutput,
            RedirectStandardError = !inheritOutput,
        };
        foreach (var arg in args)
            start.ArgumentList.Add(arg);

        try
        {
            using var process = Process.Start(start);
            if (process is null)
                return false;

            var outputTask = inheritOutput ? Task.FromResult("") : process.StandardOutput.ReadToEndAsync();
            var errorTask = inheritOutput ? Task.FromResult("") : process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(timeout))
            {
                process.Kill(entireProcessTree: true);
                _ = outputTask.ContinueWith(static t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
                _ = errorTask.ContinueWith(static t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
                stderr = $"{file} timed out.";
                return false;
            }

            stdout = outputTask.GetAwaiter().GetResult();
            stderr = errorTask.GetAwaiter().GetResult();
            if (process.ExitCode == 0)
                return true;

            if (!inheritOutput && stderr.Length == 0)
                stderr = stdout;
            return false;
        }
        catch (Win32Exception ex)
        {
            stderr = ex.Message;
            return false;
        }
    }
}
