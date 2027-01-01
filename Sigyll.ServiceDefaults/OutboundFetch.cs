#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Sigyll.ServiceDefaults;

/// <summary>
/// Limits on fetching URLs that come from people or certificates and not from the deployment: AIA and CRL URLs written
/// in certificates, the domains requesters ask to validate, and the sign-in provider a portal admin enters.
/// Configuration section <c>OutboundFetch</c>.
/// </summary>
public sealed class OutboundFetchOptions
{
    /// <summary>Refuse private, loopback, carrier-grade NAT and other special-purpose addresses unless the host is in <see cref="AllowedHosts"/>.</summary>
    public bool BlockPrivateAddresses { get; set; } = true;

    /// <summary>Host names that may resolve to private or loopback addresses: an exact name, or ".example.com" for its subdomains.</summary>
    public string[] AllowedHosts { get; set; } = [];

    /// <summary>Largest response body read, in bytes.</summary>
    public long MaxResponseBytes { get; set; } = 20 * 1024 * 1024;

    /// <summary>Redirects followed per request.</summary>
    public int MaxRedirects { get; set; } = 3;
}

/// <summary>Thrown when a fetch target resolves only to addresses the policy refuses.</summary>
/// <param name="host">The host that was refused, as the address named it.</param>
/// <param name="canBeAllowed">Whether listing the host in <see cref="OutboundFetchOptions.AllowedHosts"/> lifts the
/// refusal; false for addresses that are always refused.</param>
public sealed class OutboundFetchBlockedException(string message, string host, bool canBeAllowed) : Exception(message)
{
    public string Host { get; } = host;

    public bool CanBeAllowed { get; } = canBeAllowed;
}

/// <summary>
/// HTTP clients for untrusted URLs. The address check runs when each connection is made, after DNS resolution and
/// for every redirect, so a host can't pass the check and then resolve somewhere else. Link-local addresses (cloud
/// metadata services), multicast and unspecified addresses are always refused; allow-listing a host can't override
/// that. An IPv6 address that stands for an IPv4 one (NAT64, 6to4) is judged by the IPv4 address it leads to.
/// </summary>
public static class OutboundFetch
{
    public const string SectionName = "OutboundFetch";

    /// <summary>Registers a named client that fetches under the <c>OutboundFetch</c> configuration.</summary>
    /// <param name="followRedirects">False for a caller that decides about each redirect itself and so must see it.</param>
    public static IHttpClientBuilder AddOutboundFetchClient(
        this IServiceCollection services, string name, IConfiguration configuration, bool followRedirects = true)
    {
        var options = configuration.GetSection(SectionName).Get<OutboundFetchOptions>() ?? new OutboundFetchOptions();
        if (!followRedirects)
            options.MaxRedirects = 0;
        return services.AddHttpClient(name, client => client.MaxResponseContentBufferSize = options.MaxResponseBytes)
            .ConfigurePrimaryHttpMessageHandler(() => CreateHandler(options));
    }

    /// <summary>A handler that connects under the <c>OutboundFetch</c> configuration, for a client made elsewhere.</summary>
    public static SocketsHttpHandler CreateHandler(IConfiguration configuration) =>
        CreateHandler(configuration.GetSection(SectionName).Get<OutboundFetchOptions>() ?? new OutboundFetchOptions());

    public static SocketsHttpHandler CreateHandler(OutboundFetchOptions options) => new()
    {
        // A proxy would make the connection, so the address check would only ever see the proxy.
        UseProxy = false,
        AllowAutoRedirect = options.MaxRedirects > 0,
        MaxAutomaticRedirections = Math.Max(1, options.MaxRedirects),
        PooledConnectionLifetime = TimeSpan.FromMinutes(1),
        ConnectCallback = (context, ct) => ConnectAsync(context.DnsEndPoint, options, ct),
    };

    private static async ValueTask<Stream> ConnectAsync(DnsEndPoint endPoint, OutboundFetchOptions options, CancellationToken ct)
    {
        var host = endPoint.Host;
        var addresses = IPAddress.TryParse(host, out var literal) ? [literal] : await Dns.GetHostAddressesAsync(host, ct);
        var blockPrivate = options.BlockPrivateAddresses && !IsAllowedHost(host, options.AllowedHosts);
        var permitted = addresses.Where(a => !IsRefused(a, blockPrivate)).ToArray();
        if (permitted.Length == 0)
            throw new OutboundFetchBlockedException(
                $"Refused to fetch from {host}: it resolves only to addresses Sigyll won't connect to "
                + $"({string.Join(", ", addresses.Select(a => a.ToString()))}). "
                + "A private or loopback host can be allowed in OutboundFetch:AllowedHosts.",
                host, canBeAllowed: addresses.Any(a => !IsRefused(a, blockPrivate: false)));

        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(permitted, endPoint.Port, ct);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    public static bool IsAllowedHost(string host, IEnumerable<string> allowedHosts) =>
        allowedHosts.Any(allowed => !string.IsNullOrWhiteSpace(allowed) && (allowed.StartsWith('.')
            ? host.EndsWith(allowed, StringComparison.OrdinalIgnoreCase)
            : host.Equals(allowed, StringComparison.OrdinalIgnoreCase)));

    /// <summary>Whether an address is refused: always for link-local, multicast and unspecified; private ones when asked.</summary>
    public static bool IsRefused(IPAddress address, bool blockPrivate)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        else if (EmbeddedIPv4(address) is { } reached) address = reached;

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            if (b[0] == 169 && b[1] == 254) return true;                    // link-local, cloud metadata
            if (b[0] == 0 || b[0] >= 224) return true;                      // unspecified, multicast, reserved, broadcast
            if (!blockPrivate) return false;
            return b[0] == 10 || b[0] == 127                                // private, loopback
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)                // private
                || (b[0] == 192 && b[1] == 168)                             // private
                || (b[0] == 100 && b[1] >= 64 && b[1] <= 127)               // carrier-grade NAT
                || (b[0] == 192 && b[1] == 0 && b[2] is 0 or 2)             // protocol assignments, documentation
                || (b[0] == 192 && b[1] == 88 && b[2] == 99)                // former 6to4 relays
                || (b[0] == 198 && b[1] is 18 or 19)                        // benchmarking
                || (b[0] == 198 && b[1] == 51 && b[2] == 100)               // documentation
                || (b[0] == 203 && b[1] == 0 && b[2] == 113);               // documentation
        }

        if (address.IsIPv6LinkLocal || address.IsIPv6Multicast || address.Equals(IPAddress.IPv6None)
            || address.Equals(IPAddress.IPv6Any)) return true;
        if (!blockPrivate) return false;
        return IPAddress.IsLoopback(address) || address.IsIPv6SiteLocal || address.IsIPv6UniqueLocal
            || SpecialPurposeIPv6.Any(network => network.Contains(address));
    }

    /// <summary>IPv6 ranges with no public host in them (IANA special-purpose registry).</summary>
    private static readonly IPNetwork[] SpecialPurposeIPv6 =
    [
        IPNetwork.Parse("64:ff9b:1::/48"),   // NAT64 inside one network
        IPNetwork.Parse("100::/64"),         // discard only
        IPNetwork.Parse("2001::/23"),        // protocol assignments, Teredo among them
        IPNetwork.Parse("2001:db8::/32"),    // documentation
        IPNetwork.Parse("3fff::/20"),        // documentation
        IPNetwork.Parse("5f00::/16"),        // segment routing
    ];

    private static readonly IPNetwork Nat64 = IPNetwork.Parse("64:ff9b::/96");
    private static readonly IPNetwork SixToFour = IPNetwork.Parse("2002::/16");
    private static readonly IPNetwork IPv4Compatible = IPNetwork.Parse("::/96");

    /// <summary>The IPv4 address a connection to this IPv6 address ends up at, or null for an ordinary one.</summary>
    private static IPAddress? EmbeddedIPv4(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetworkV6) return null;
        var b = address.GetAddressBytes();
        if (Nat64.Contains(address)) return new IPAddress(b.AsSpan(12, 4));
        if (SixToFour.Contains(address)) return new IPAddress(b.AsSpan(2, 4));
        // "::" and "::1" are in this range too, and are what they say.
        return IPv4Compatible.Contains(address) && !address.Equals(IPAddress.IPv6Any) && !IPAddress.IsLoopback(address)
            ? new IPAddress(b.AsSpan(12, 4)) : null;
    }
}
