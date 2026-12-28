#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Sigyll.Contracts;

/// <summary>What this process offers when it opens a TLS connection: the protocol versions and key exchange groups
/// in its first handshake message.</summary>
public sealed record TlsClientOffer(IReadOnlyList<string> Versions, IReadOnlyList<string> Groups)
{
    /// <summary>The offered groups a quantum computer could break: everything that is not ML-KEM or a hybrid with it.</summary>
    public IReadOnlyList<string> ClassicalGroups => Groups.Where(g => !PostQuantumTls.IsPostQuantumGroup(g)).ToArray();

    /// <summary>Offered versions older than TLS 1.3. Post-quantum key exchange exists only in TLS 1.3.</summary>
    public IReadOnlyList<string> OldVersions => Versions.Where(v => v != "TLS 1.3").ToArray();

    /// <summary>True when every connection this process opens either uses post-quantum key exchange or fails.</summary>
    public bool PostQuantumOnly => Groups.Count > 0 && ClassicalGroups.Count == 0 && OldVersions.Count == 0;
}

/// <summary>
/// The setting <c>Tls:PostQuantumOnly</c>: every TLS connection this process opens (to the CA, the sign-in provider,
/// cloud key and storage services, mail, the database when it uses TLS) must use TLS 1.3 with a post-quantum key
/// exchange, and fails when the other side can't.
/// <para>.NET has no setting for key exchange groups, so on Linux this works through OpenSSL's configuration, which
/// covers the whole process: there is no exception list per host, and connections this process accepts follow the
/// same rule. On Windows and macOS the list of groups belongs to the operating system; the setting then only checks.</para>
/// <para>The check does not trust the configuration: the process opens a connection to itself and reads what it
/// offered. With the setting on, the app does not start unless the offer is post-quantum only.</para>
/// </summary>
public static class PostQuantumTls
{
    public const string SettingName = "Tls:PostQuantumOnly";

    /// <summary>The groups offered, in order of preference. Hybrids, so a flaw found in ML-KEM alone breaks nothing.</summary>
    public const string OpenSslGroups = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024";

    private static readonly Lazy<TlsClientOffer?> Probed = new(() =>
    {
        // On its own thread: a page asks for this while it is drawn, and waiting there on a task that has to come
        // back to the page's own context would never end.
        try { return Task.Run(() => ProbeAsync()).GetAwaiter().GetResult(); }
        catch (Exception e) when (e is IOException or SocketException or InvalidDataException or TimeoutException
                                      or OperationCanceledException)
        {
            return null;
        }
    });

    /// <summary>Whether the setting is on for this process.</summary>
    public static bool Required { get; private set; }

    /// <summary>What this process offers, read once; null when it could not be read.</summary>
    public static TlsClientOffer? Offer => Probed.Value;

    /// <summary>One line for a status page.</summary>
    public static string Summary => Offer switch
    {
        null => "Could not be checked",
        { PostQuantumOnly: true } offer => $"Post-quantum only ({string.Join(", ", offer.Groups)})",
        var offer when offer.Groups.Any(IsPostQuantumGroup) =>
            "Post-quantum preferred, classical still allowed",
        _ => "Classical only",
    };

    /// <summary>The detail behind <see cref="Summary"/>: what is offered, and whether the setting is on.</summary>
    public static string OfferDetail => Offer is not { } offer
        ? "What this process offers in a TLS handshake could not be read."
        : $"Offers {string.Join(", ", offer.Versions)} with {(offer.Groups.Count == 0 ? "no groups" : string.Join(", ", offer.Groups))}. "
          + (Required
              ? $"{SettingName} is on: a connection to a server without post-quantum key exchange fails."
              : $"{SettingName} is off. Turning it on makes every connection post-quantum or fail (Linux with OpenSSL 3.5 or newer).");

    /// <summary>
    /// Call first thing at start-up, before anything opens a connection or touches a key. With the setting on,
    /// points OpenSSL at a configuration that offers only TLS 1.3 and post-quantum groups, then checks the result.
    /// </summary>
    /// <exception cref="InvalidOperationException">The setting is on and this process would still offer a classical
    /// key exchange or an older TLS version.</exception>
    public static void Apply(bool required)
    {
        Required = required;
        if (!required) return;

        if (OperatingSystem.IsLinux() && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("OPENSSL_CONF")))
        {
            var path = Path.Combine(Path.GetTempPath(), $"sigyll-openssl-{Environment.ProcessId}.cnf");
            File.WriteAllText(path, OpenSslConfiguration);
            // Environment.SetEnvironmentVariable changes only .NET's copy; OpenSSL reads the process's own.
            if (setenv("OPENSSL_CONF", path, 1) != 0)
                throw new InvalidOperationException($"{SettingName} is on, but OPENSSL_CONF could not be set.");
        }

        var offer = Offer ?? throw new InvalidOperationException(
            $"{SettingName} is on, but what this process offers in a TLS handshake could not be read.");
        if (offer.PostQuantumOnly) return;

        var problems = new List<string>();
        if (offer.Groups.Count == 0) problems.Add("no key exchange groups");
        if (offer.ClassicalGroups.Count > 0) problems.Add($"classical groups ({string.Join(", ", offer.ClassicalGroups)})");
        if (offer.OldVersions.Count > 0) problems.Add($"older versions ({string.Join(", ", offer.OldVersions)})");
        throw new InvalidOperationException(
            $"{SettingName} is on, but this process still offers {string.Join(" and ", problems)}. "
            + (OperatingSystem.IsLinux()
                ? "It needs OpenSSL 3.5 or newer, and when OPENSSL_CONF is already set, that file must limit "
                  + $"MinProtocol to TLSv1.3 and Groups to {OpenSslGroups}."
                : "On this operating system the groups are a system setting: leave only the ML-KEM groups enabled "
                  + "and allow only TLS 1.3, or run Sigyll in its Linux container."));
    }

    /// <summary>The whole OpenSSL configuration used when the setting is on: the default provider, TLS 1.3 only,
    /// post-quantum groups only.</summary>
    public const string OpenSslConfiguration = $"""
        openssl_conf = openssl_init

        [openssl_init]
        providers = provider_sect
        ssl_conf = ssl_sect

        [provider_sect]
        default = default_sect

        [default_sect]
        activate = 1

        [ssl_sect]
        system_default = system_default_sect

        [system_default_sect]
        MinProtocol = TLSv1.3
        Groups = {OpenSslGroups}

        """;

    public static bool IsPostQuantumGroup(string name) => name.Contains("MLKEM", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Opens a TLS connection from this process to a listener in this process and reads the first handshake
    /// message. Nothing leaves the machine and the handshake is never completed.
    /// </summary>
    public static async Task<TlsClientOffer> ProbeAsync(CancellationToken ct = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start(1);
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var client = Task.Run(async () =>
        {
            try
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
                await using var tls = new SslStream(tcp.GetStream());
                await tls.AuthenticateAsClientAsync(
                    new SslClientAuthenticationOptions { TargetHost = "offer-check.invalid" }, timeout.Token);
            }
            catch (Exception e) when (e is IOException or SocketException or System.Security.Authentication.AuthenticationException
                                          or OperationCanceledException or ObjectDisposedException)
            {
                // Expected: the listener reads the first message and hangs up.
            }
        }, CancellationToken.None);

        byte[] hello;
        using (var accepted = await listener.AcceptTcpClientAsync(timeout.Token))
            hello = await ReadClientHelloAsync(accepted.GetStream(), timeout.Token);
        await client;
        return ParseClientHello(hello);
    }

    /// <summary>Reads TLS records until one whole handshake message (the ClientHello) has arrived, and returns it.</summary>
    private static async Task<byte[]> ReadClientHelloAsync(Stream stream, CancellationToken ct)
    {
        var message = new MemoryStream();
        var header = new byte[5];
        while (true)
        {
            await stream.ReadExactlyAsync(header, ct);
            if (header[0] != 22) throw new InvalidDataException("The first TLS record was not a handshake record.");
            var fragment = new byte[BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3))];
            await stream.ReadExactlyAsync(fragment, ct);
            message.Write(fragment);

            if (message.Length < 4) continue;
            var soFar = message.GetBuffer();
            var length = (soFar[1] << 16) | (soFar[2] << 8) | soFar[3];
            if (message.Length >= 4 + length) return message.ToArray()[..(4 + length)];
        }
    }

    /// <summary>Reads the versions and groups out of a ClientHello handshake message (RFC 8446 section 4.1.2).</summary>
    public static TlsClientOffer ParseClientHello(ReadOnlySpan<byte> message)
    {
        try
        {
            if (message[0] != 1) throw new InvalidDataException("Not a ClientHello.");
            var body = message[4..];
            var legacyVersion = BinaryPrimitives.ReadUInt16BigEndian(body);
            var at = 2 + 32;                                                   // version, random
            at += 1 + body[at];                                                // session id
            at += 2 + BinaryPrimitives.ReadUInt16BigEndian(body[at..]);        // cipher suites
            at += 1 + body[at];                                                // compression methods

            var versions = new List<string>();
            var groups = new List<string>();
            var sawVersions = false;
            if (at < body.Length)
            {
                var end = at + 2 + BinaryPrimitives.ReadUInt16BigEndian(body[at..]);
                at += 2;
                while (at + 4 <= end)
                {
                    var type = BinaryPrimitives.ReadUInt16BigEndian(body[at..]);
                    var data = body.Slice(at + 4, BinaryPrimitives.ReadUInt16BigEndian(body[(at + 2)..]));
                    at += 4 + data.Length;

                    if (type == 10)                                            // supported_groups
                    {
                        for (var i = 2; i + 2 <= data.Length; i += 2)
                            if (BinaryPrimitives.ReadUInt16BigEndian(data[i..]) is var group && !IsGrease(group))
                                groups.Add(GroupName(group));
                    }
                    else if (type == 43)                                       // supported_versions
                    {
                        sawVersions = true;
                        for (var i = 1; i + 2 <= data.Length; i += 2)
                            if (BinaryPrimitives.ReadUInt16BigEndian(data[i..]) is var version && !IsGrease(version))
                                versions.Add(VersionName(version));
                    }
                }
            }

            if (!sawVersions) versions.Add(VersionName(legacyVersion));
            return new TlsClientOffer(versions, groups);
        }
        catch (Exception e) when (e is IndexOutOfRangeException or ArgumentOutOfRangeException)
        {
            throw new InvalidDataException("The ClientHello was cut short.", e);
        }
    }

    /// <summary>Placeholder values some clients add to keep servers tolerant of unknown ones (RFC 8701).</summary>
    private static bool IsGrease(ushort value) => (value & 0x0F0F) == 0x0A0A && (value >> 8) == (value & 0xFF);

    private static string VersionName(ushort version) => version switch
    {
        0x0304 => "TLS 1.3",
        0x0303 => "TLS 1.2",
        0x0302 => "TLS 1.1",
        0x0301 => "TLS 1.0",
        _ => $"0x{version:X4}",
    };

    private static string GroupName(ushort group) => group switch
    {
        0x11EC => "X25519MLKEM768",
        0x11EB => "SecP256r1MLKEM768",
        0x11ED => "SecP384r1MLKEM1024",
        0x0200 => "MLKEM512",
        0x0201 => "MLKEM768",
        0x0202 => "MLKEM1024",
        23 => "secp256r1",
        24 => "secp384r1",
        25 => "secp521r1",
        29 => "x25519",
        30 => "x448",
        0x0100 => "ffdhe2048",
        0x0101 => "ffdhe3072",
        0x0102 => "ffdhe4096",
        0x0103 => "ffdhe6144",
        0x0104 => "ffdhe8192",
        _ => $"0x{group:X4}",
    };

    [DllImport("libc", SetLastError = true)]
    private static extern int setenv(string name, string value, int overwrite);
}
