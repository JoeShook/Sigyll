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
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Sigyll.Contracts;

namespace Sigyll.Status.App.Services;

/// <summary>Reads the status report from Sigyll with the operator's token, refreshing the token once if it has run out.</summary>
public sealed class StatusClient(AppSettings settings, SignInService signIn, HttpClient http)
{
    /// <summary>The report, or null when the operator has to sign in (again).</summary>
    public async Task<StatusReport?> GetAsync(CancellationToken ct = default)
    {
        var token = await signIn.GetAccessTokenAsync();
        if (token == null && !await signIn.RefreshAsync(ct))
            return null;

        using var first = await SendAsync(ct);
        if (first.StatusCode != HttpStatusCode.Unauthorized)
            return await ReadAsync(first, ct);

        if (!await signIn.RefreshAsync(ct))
            return null;
        using var second = await SendAsync(ct);
        if (second.StatusCode == HttpStatusCode.Unauthorized)
        {
            signIn.SignOut();
            return null;
        }
        return await ReadAsync(second, ct);
    }

    private async Task<HttpResponseMessage> SendAsync(CancellationToken ct)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, $"{settings.Server}/api/status");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await signIn.GetAccessTokenAsync());
        return await http.SendAsync(request, ct);
    }

    private static async Task<StatusReport> ReadAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (response.StatusCode == HttpStatusCode.Forbidden)
            throw new StatusException("This account may no longer view Sigyll.");
        if (!response.IsSuccessStatusCode)
            throw new StatusException($"Sigyll answered {(int)response.StatusCode}.");
        return await response.Content.ReadFromJsonAsync<StatusReport>(ct)
            ?? throw new StatusException("Sigyll sent an empty report.");
    }
}

/// <summary>The report could not be read; the message is for the operator.</summary>
public sealed class StatusException(string message) : Exception(message);
