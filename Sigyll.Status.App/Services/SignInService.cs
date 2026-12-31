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
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using System.Web;

namespace Sigyll.Status.App.Services;

/// <summary>
/// Signs the operator in through the system browser (OAuth 2.0 authorization code with PKCE) and keeps the
/// tokens in the device's secure storage. The app never sees a password or a passkey: Sigyll's own sign-in
/// page does that, in the browser.
/// </summary>
public sealed class SignInService(AppSettings settings, HttpClient http)
{
    private const string ClientId = "sigyll-status-app";
    private const string Scope = "status.read offline_access";
    private const string AccessKey = "sigyll-access-token";
    private const string RefreshKey = "sigyll-refresh-token";
    private const string MobileCallback = "sigyll-status://callback";

    private string? _accessToken;

    public async Task<bool> IsSignedInAsync() =>
        _accessToken != null || await ReadAsync(RefreshKey) != null || await ReadAsync(AccessKey) != null;

    /// <summary>The access token to call Sigyll with, or null when the operator has to sign in.</summary>
    public async Task<string?> GetAccessTokenAsync() => _accessToken ??= await ReadAsync(AccessKey);

    public async Task SignInAsync(CancellationToken ct = default)
    {
        var verifier = Base64Url(RandomNumberGenerator.GetBytes(32));
        var challenge = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        var state = Base64Url(RandomNumberGenerator.GetBytes(16));

        string redirect, code;
        if (DeviceInfo.Idiom == DeviceIdiom.Desktop)
        {
            // A desktop has no app-owned address scheme to rely on, so the browser is sent back to this
            // machine on a port picked for this one sign-in.
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            redirect = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/callback";
            await Browser.Default.OpenAsync(AuthorizeUrl(redirect, challenge, state), BrowserLaunchMode.External);
            code = ReadCode(await WaitForCallbackAsync(listener, ct), state);
        }
        else
        {
            redirect = MobileCallback;
            var result = await WebAuthenticator.Default.AuthenticateAsync(new WebAuthenticatorOptions
            {
                Url = AuthorizeUrl(redirect, challenge, state),
                CallbackUrl = new Uri(MobileCallback),
            }, ct);
            code = ReadCode(result.Properties, state);
        }

        await StoreAsync(await TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = redirect,
            ["client_id"] = ClientId,
            ["code_verifier"] = verifier,
        }, ct));
    }

    /// <summary>Trades the refresh token for a new access token; false when the operator has to sign in again.</summary>
    public async Task<bool> RefreshAsync(CancellationToken ct = default)
    {
        var refresh = await ReadAsync(RefreshKey);
        if (refresh == null)
            return false;
        try
        {
            await StoreAsync(await TokenAsync(new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = refresh,
                ["client_id"] = ClientId,
            }, ct));
            return true;
        }
        catch (SignInException)
        {
            SignOut();
            return false;
        }
    }

    public void SignOut()
    {
        _accessToken = null;
        SecureStorage.Default.Remove(AccessKey);
        SecureStorage.Default.Remove(RefreshKey);
    }

    private Uri AuthorizeUrl(string redirect, string challenge, string state)
    {
        var query = HttpUtility.ParseQueryString(string.Empty);
        query["client_id"] = ClientId;
        query["response_type"] = "code";
        query["redirect_uri"] = redirect;
        query["scope"] = Scope;
        query["code_challenge"] = challenge;
        query["code_challenge_method"] = "S256";
        query["state"] = state;
        return new Uri($"{settings.Server}/connect/authorize?{query}");
    }

    private async Task<TokenResponse> TokenAsync(Dictionary<string, string> form, CancellationToken ct)
    {
        using var response = await http.PostAsync($"{settings.Server}/connect/token", new FormUrlEncodedContent(form), ct);
        var tokens = await ReadTokenResponseAsync(response, ct);
        if (!response.IsSuccessStatusCode || string.IsNullOrEmpty(tokens?.AccessToken))
            throw new SignInException(tokens?.ErrorDescription ?? tokens?.Error ?? $"Sigyll answered {(int)response.StatusCode}.");
        return tokens;
    }

    private static async Task<TokenResponse?> ReadTokenResponseAsync(HttpResponseMessage response, CancellationToken ct)
    {
        try { return await response.Content.ReadFromJsonAsync<TokenResponse>(ct); }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or NotSupportedException) { return null; }
    }

    private async Task StoreAsync(TokenResponse tokens)
    {
        _accessToken = tokens.AccessToken;
        await SecureStorage.Default.SetAsync(AccessKey, tokens.AccessToken!);
        if (!string.IsNullOrEmpty(tokens.RefreshToken))
            await SecureStorage.Default.SetAsync(RefreshKey, tokens.RefreshToken);
    }

    private static async Task<string?> ReadAsync(string key)
    {
        try { return await SecureStorage.Default.GetAsync(key); }
        catch (Exception) { return null; }   // storage the device will not open reads as signed out
    }

    /// <summary>Waits for the browser to come back, answers it with a page to close, and returns what it brought.</summary>
    private static async Task<IDictionary<string, string>> WaitForCallbackAsync(TcpListener listener, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(5));
        try
        {
            while (true)
            {
                using var client = await listener.AcceptTcpClientAsync(timeout.Token);
                await using var stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                var requestLine = await reader.ReadLineAsync(timeout.Token) ?? string.Empty;

                // "GET /callback?code=...&state=... HTTP/1.1"; a browser may also ask for /favicon.ico.
                var parts = requestLine.Split(' ');
                var isCallback = parts.Length >= 2 && parts[1].StartsWith("/callback", StringComparison.Ordinal);
                var title = isCallback && parts[1].Contains("error=", StringComparison.Ordinal) ? "Not signed in" : "Signed in";
                var body = isCallback
                    ? $"<!doctype html><meta charset=utf-8><title>Sigyll Status</title><body style=\"font-family:sans-serif;margin:3rem\"><h1>{title}</h1><p>You can close this window and go back to Sigyll Status.</p>"
                    : string.Empty;
                var head = isCallback
                    ? $"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\nConnection: close\r\n\r\n"
                    : "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                await stream.WriteAsync(Encoding.UTF8.GetBytes(head + body), timeout.Token);
                if (!isCallback)
                    continue;

                var queryStart = parts[1].IndexOf('?');
                var query = HttpUtility.ParseQueryString(queryStart < 0 ? string.Empty : parts[1][(queryStart + 1)..]);
                return query.AllKeys.Where(k => k != null).ToDictionary(k => k!, k => query[k] ?? string.Empty);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new SignInException("Sign-in was not finished in the browser within five minutes.");
        }
    }

    private static string ReadCode(IDictionary<string, string> callback, string state)
    {
        if (callback.TryGetValue("error", out var error))
            throw new SignInException(callback.TryGetValue("error_description", out var why) && why.Length > 0 ? why : error);
        if (!callback.TryGetValue("state", out var returned) || returned != state)
            throw new SignInException("The answer from the browser was not for this sign-in.");
        return callback.TryGetValue("code", out var code) && code.Length > 0
            ? code
            : throw new SignInException("Sigyll sent no sign-in code.");
    }

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private sealed class TokenResponse
    {
        [JsonPropertyName("access_token")] public string? AccessToken { get; set; }
        [JsonPropertyName("refresh_token")] public string? RefreshToken { get; set; }
        [JsonPropertyName("error")] public string? Error { get; set; }
        [JsonPropertyName("error_description")] public string? ErrorDescription { get; set; }
    }
}

/// <summary>Sign-in did not finish; the message is for the operator.</summary>
public sealed class SignInException(string message) : Exception(message);
