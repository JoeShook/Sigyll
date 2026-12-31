#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Text;
using Microsoft.Extensions.Options;
using Sigyll.ServiceDefaults;

namespace Sigyll.Portal.Services.Acme;

/// <summary>The outcome of an http-01 fetch: valid, or the ACME error that describes why not.</summary>
public sealed record AcmeValidationResult(bool Valid, string? ErrorType = null, string? Detail = null)
{
    public static readonly AcmeValidationResult Ok = new(true);
    public static AcmeValidationResult Fail(string type, string detail) => new(false, type, detail);
}

/// <summary>
/// Fetches an http-01 challenge response (RFC 8555 section 8.3) from the host being validated. The host name is the
/// client's choice, so the fetch is tightly bounded: plain HTTP on port 80 only, no proxy, public addresses only
/// (checked on the addresses actually connected to, after DNS resolution), a short time limit, a small response,
/// and a few redirects that must each meet the same rules.
/// </summary>
public class AcmeHttp01Validator(
    IHttpClientFactory httpClientFactory, IOptionsMonitor<AcmeOptions> options, ILogger<AcmeHttp01Validator> logger)
{
    public const string ClientName = "acme-http01";
    public const string WellKnownPath = "/.well-known/acme-challenge/";

    /// <summary>
    /// The handler behind <see cref="ClientName"/>: no proxy, no automatic redirects (the validator follows them
    /// itself so each hop is checked), and a connection only to an address the outbound fetch rules allow.
    /// </summary>
    public static SocketsHttpHandler CreateHandler(AcmeOptions.Http01Options http01)
    {
        var handler = OutboundFetch.CreateHandler(new OutboundFetchOptions
        {
            BlockPrivateAddresses = !http01.AllowPrivateAddresses,
            AllowedHosts = [],
            MaxRedirects = 0,
        });
        handler.AllowAutoRedirect = false;
        handler.UseCookies = false;
        handler.AutomaticDecompression = DecompressionMethods.None;
        handler.ConnectTimeout = TimeSpan.FromSeconds(Math.Clamp(http01.TimeoutSeconds, 1, 30));
        handler.MaxResponseHeadersLength = 16;   // kilobytes
        return handler;
    }

    /// <summary>Fetches the challenge response for <paramref name="token"/> from <paramref name="dnsName"/> and
    /// compares it with <paramref name="keyAuthorization"/>.</summary>
    public virtual async Task<AcmeValidationResult> ValidateAsync(
        string dnsName, string token, string keyAuthorization, CancellationToken ct = default)
    {
        var http01 = options.CurrentValue.Http01;
        var url = new Uri($"http://{dnsName}{WellKnownPath}{token}");
        var client = httpClientFactory.CreateClient(ClientName);

        for (var hop = 0; ; hop++)
        {
            if (CheckUrl(url) is { } refusal)
                return AcmeValidationResult.Fail("connection", refusal);

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(http01.TimeoutSeconds, 1, 30)));
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, url);
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);

                if ((int)response.StatusCode is 301 or 302 or 303 or 307 or 308)
                {
                    if (hop >= Math.Max(0, http01.MaxRedirects))
                        return AcmeValidationResult.Fail("connection", $"Too many redirects fetching {url}.");
                    if (response.Headers.Location is not { } location)
                        return AcmeValidationResult.Fail("connection", $"{url} redirected without a Location.");
                    url = location.IsAbsoluteUri ? location : new Uri(url, location);
                    continue;
                }

                if (response.StatusCode != HttpStatusCode.OK)
                    return AcmeValidationResult.Fail("unauthorized",
                        $"{url} answered {(int)response.StatusCode}; expected 200 with the key authorization.");

                var body = await ReadLimitedAsync(response, Math.Max(128, http01.MaxResponseBytes), timeout.Token);
                if (body is null)
                    return AcmeValidationResult.Fail("unauthorized",
                        $"The response from {url} is larger than a key authorization.");

                // RFC 8555 section 8.3: ignore whitespace after the key authorization.
                return string.Equals(body.TrimEnd(), keyAuthorization, StringComparison.Ordinal)
                    ? AcmeValidationResult.Ok
                    : AcmeValidationResult.Fail("unauthorized",
                        $"The response from {url} is not the key authorization for this challenge.");
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                return AcmeValidationResult.Fail("connection", $"Timed out fetching {url}.");
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or OutboundFetchBlockedException)
            {
                logger.LogInformation(ex, "http-01 fetch of {Url} failed", url);
                // One answer for a name that does not resolve and one that resolves to an address not connected to:
                // the difference would tell the client which names exist on this server's own network.
                var noPublicAddress = ex is OutboundFetchBlockedException or { InnerException: OutboundFetchBlockedException }
                    or HttpRequestException { HttpRequestError: HttpRequestError.NameResolutionError };
                return AcmeValidationResult.Fail("connection", noPublicAddress
                    ? $"{url.Host} does not resolve to a public address this server will connect to."
                    : $"Could not fetch {url}: {(ex as HttpRequestException)?.HttpRequestError.ToString() ?? "connection failed"}.");
            }
        }
    }

    /// <summary>Why a URL may not be fetched, or null: plain HTTP, port 80, a host name, no credentials.</summary>
    public static string? CheckUrl(Uri url)
    {
        if (!url.IsAbsoluteUri || url.Scheme != Uri.UriSchemeHttp)
            return $"Only plain http URLs are fetched for http-01; refused {url.GetLeftPart(UriPartial.Authority)}.";
        if (url.Port != 80)
            return $"http-01 is fetched on port 80 only; refused port {url.Port}.";
        if (!string.IsNullOrEmpty(url.UserInfo))
            return "http-01 URLs must not carry credentials.";
        if (url.HostNameType != UriHostNameType.Dns)
            return "http-01 is fetched from a DNS name, not an IP address.";
        return null;
    }

    private static async Task<string?> ReadLimitedAsync(HttpResponseMessage response, int maxBytes, CancellationToken ct)
    {
        if (response.Content.Headers.ContentLength > maxBytes)
            return null;
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        var buffer = new byte[maxBytes + 1];
        var read = 0;
        while (read < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(read), ct);
            if (n == 0) break;
            read += n;
        }
        return read > maxBytes ? null : Encoding.UTF8.GetString(buffer, 0, read);
    }
}
