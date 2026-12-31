#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;

namespace Sigyll.Vault.Hosting;

/// <summary>
/// For persistent-mode Vault: handles init, unseal, and which root token to configure Vault with,
/// after the container starts. Polls Vault HTTP directly (not via Aspire health) because
/// Vault starts sealed and the health check would never go green without our intervention.
/// </summary>
internal static class VaultServerConfigurator
{
    /// <summary>
    /// Initializes and unseals Vault as needed and returns the root token to configure it with. The token is never
    /// logged: what goes wrong is logged with the path of the init state file that holds it.
    /// </summary>
    public static async Task<string> EnsureVaultUsableAsync(
        string vaultAddress,
        string initStatePath,
        string formerRootTokenAlias,
        ILogger logger,
        CancellationToken ct)
    {
        using var client = new HttpClient { BaseAddress = new Uri(vaultAddress) };
        return await EnsureVaultUsableAsync(client, initStatePath, formerRootTokenAlias, logger, ct);
    }

    internal static async Task<string> EnsureVaultUsableAsync(
        HttpClient client,
        string initStatePath,
        string formerRootTokenAlias,
        ILogger logger,
        CancellationToken ct)
    {
        var vaultAddress = client.BaseAddress;

        // 1. Wait for Vault to respond at all (container booting)
        await WaitForVaultReachableAsync(client, logger, ct);

        // 2. Initialize if needed
        var initStatus = await GetInitStatusAsync(client, ct);
        VaultInitState? state;
        if (!initStatus.Initialized)
        {
            logger.LogInformation("Initializing Vault at {Address}", vaultAddress);
            state = await InitializeAsync(client, ct);
            VaultInitStateStore.Save(initStatePath, state);
            logger.LogInformation("Vault initialized; init state saved to {Path}", initStatePath);
        }
        else
        {
            state = VaultInitStateStore.TryLoad(initStatePath);
            if (state == null)
            {
                logger.LogError(
                    "Vault at {Address} is already initialized but the init state file is missing at {Path}. " +
                    "Unseal keys are unrecoverable. Delete the Docker volume 'vault-*-data' and restart to start fresh.",
                    vaultAddress, initStatePath);
                // A Vault that is still unsealed from before may hold the token earlier versions made.
                return formerRootTokenAlias;
            }
        }

        // 3. Unseal if sealed
        await UnsealIfSealedAsync(client, state, logger, ct);

        // 4. The root token from the init state file; a fixed one from an earlier version is revoked
        var rootToken = await ChooseRootTokenAsync(client, state.RootToken, initStatePath, formerRootTokenAlias, logger, ct);
        client.DefaultRequestHeaders.Add("X-Vault-Token", rootToken);

        // 5. Mount the default KV v2 secrets engine at secret/ to match Vault dev mode behavior.
        // Server mode doesn't auto-mount this; dev mode does. Restoring parity so the Vault UI
        // looks the same in either mode.
        await EnsureKvSecretsMountedAsync(client, logger, ct);
        return rootToken;
    }

    private static async Task EnsureKvSecretsMountedAsync(HttpClient client, ILogger logger, CancellationToken ct)
    {
        // Check existing mounts
        using var listResponse = await client.GetAsync("/v1/sys/mounts", ct);
        if (listResponse.IsSuccessStatusCode)
        {
            var body = await listResponse.Content.ReadAsStringAsync(ct);
            if (body.Contains("\"secret/\"", StringComparison.Ordinal))
            {
                logger.LogDebug("KV secrets engine already mounted at secret/");
                return;
            }
        }

        var mountRequest = new
        {
            type = "kv",
            options = new Dictionary<string, string> { ["version"] = "2" },
            description = "key/value secret storage"
        };
        using var mountResponse = await client.PostAsJsonAsync("/v1/sys/mounts/secret", mountRequest, ct);
        if (mountResponse.IsSuccessStatusCode)
        {
            logger.LogInformation("Mounted KV v2 secrets engine at secret/");
        }
        else if ((int)mountResponse.StatusCode == 400)
        {
            // Already mounted — Vault returns 400 with "path already in use"
            logger.LogDebug("KV secrets engine already mounted at secret/");
        }
        else
        {
            var body = await mountResponse.Content.ReadAsStringAsync(ct);
            logger.LogWarning("Failed to mount KV secrets engine ({Status}): {Body}",
                mountResponse.StatusCode, body);
        }
    }

    private static async Task WaitForVaultReachableAsync(HttpClient client, ILogger logger, CancellationToken ct)
    {
        var deadline = DateTimeOffset.UtcNow.AddSeconds(60);
        while (DateTimeOffset.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var response = await client.GetAsync("/v1/sys/health?standbyok=true&sealedcode=200&uninitcode=200", ct);
                return;
            }
            catch (HttpRequestException)
            {
                await Task.Delay(500, ct);
            }
        }
        logger.LogWarning("Timed out waiting for Vault to be reachable at {Address}", client.BaseAddress);
    }

    private static async Task<InitStatusResponse> GetInitStatusAsync(HttpClient client, CancellationToken ct)
    {
        using var response = await client.GetAsync("/v1/sys/init", ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<InitStatusResponse>(ct)
            ?? throw new InvalidOperationException("Vault returned an empty init status response");
    }

    private static async Task<VaultInitState> InitializeAsync(HttpClient client, CancellationToken ct)
    {
        // Use 1 unseal key for dev simplicity (production would use 3-of-5 Shamir or auto-unseal)
        var initRequest = new { secret_shares = 1, secret_threshold = 1 };
        using var response = await client.PostAsJsonAsync("/v1/sys/init", initRequest, ct);
        if (!response.IsSuccessStatusCode)
        {
            var body = await response.Content.ReadAsStringAsync(ct);
            throw new InvalidOperationException(
                $"Vault init failed ({(int)response.StatusCode}): {body}");
        }

        var init = await response.Content.ReadFromJsonAsync<InitResponse>(ct)
            ?? throw new InvalidOperationException("Vault init returned an empty response");

        return new VaultInitState(init.RootToken, init.Keys);
    }

    private static async Task UnsealIfSealedAsync(HttpClient client, VaultInitState state, ILogger logger, CancellationToken ct)
    {
        var sealStatus = await GetSealStatusAsync(client, ct);
        if (!sealStatus.Sealed) return;

        logger.LogInformation("Unsealing Vault");
        foreach (var key in state.UnsealKeys)
        {
            using var response = await client.PostAsJsonAsync("/v1/sys/unseal", new { key }, ct);
            if (!response.IsSuccessStatusCode)
            {
                var body = await response.Content.ReadAsStringAsync(ct);
                throw new InvalidOperationException(
                    $"Vault unseal failed ({(int)response.StatusCode}): {body}");
            }
            sealStatus = await response.Content.ReadFromJsonAsync<SealStatusResponse>(ct)
                ?? throw new InvalidOperationException("Vault unseal returned an empty response");
            if (!sealStatus.Sealed) break;
        }
        logger.LogInformation("Vault unsealed");
    }

    private static async Task<SealStatusResponse> GetSealStatusAsync(HttpClient client, CancellationToken ct)
    {
        using var response = await client.GetAsync("/v1/sys/seal-status", ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<SealStatusResponse>(ct)
            ?? throw new InvalidOperationException("Vault returned an empty seal-status response");
    }

    /// <summary>
    /// The root token to configure Vault with: the one in the init state file. Earlier versions also made a second
    /// root token with a fixed, guessable name and used that; where one is left it is revoked. Only when Vault no
    /// longer takes the token in the file is the old one used, and then it stays.
    /// </summary>
    private static async Task<string> ChooseRootTokenAsync(
        HttpClient client, string rootToken, string initStatePath, string formerAlias, ILogger logger, CancellationToken ct)
    {
        if (string.Equals(rootToken, formerAlias, StringComparison.Ordinal))
        {
            return rootToken;
        }

        if (!await IsAcceptedAsync(client, rootToken, ct))
        {
            if (!await IsAcceptedAsync(client, formerAlias, ct))
            {
                throw new InvalidOperationException(
                    $"Vault does not take the root token in the init state file at {initStatePath}, so it can't be configured.");
            }

            logger.LogWarning(
                "Vault does not take the root token in the init state file at {Path}; using the fixed one an earlier version made",
                initStatePath);
            return formerAlias;
        }

        if (await IsAcceptedAsync(client, formerAlias, ct))
        {
            using var request = WithToken(HttpMethod.Post, "/v1/auth/token/revoke", rootToken);
            request.Content = JsonContent.Create(new { token = formerAlias });
            using var response = await client.SendAsync(request, ct);
            if (response.IsSuccessStatusCode)
            {
                logger.LogInformation(
                    "Revoked the fixed root token an earlier version made in Vault. To sign in to Vault yourself, use the one in {Path}",
                    initStatePath);
            }
            else
            {
                // Vault's answer is left out: it is about a token.
                logger.LogWarning("Could not revoke the fixed root token an earlier version made in Vault ({Status})",
                    (int)response.StatusCode);
            }
        }

        return rootToken;
    }

    /// <summary>Whether Vault takes this token. Waits while Vault, just unsealed, is not answering yet.</summary>
    private static async Task<bool> IsAcceptedAsync(HttpClient client, string token, CancellationToken ct)
    {
        var deadline = DateTimeOffset.UtcNow.AddSeconds(30);
        while (true)
        {
            using var request = WithToken(HttpMethod.Get, "/v1/auth/token/lookup-self", token);
            using var response = await client.SendAsync(request, ct);
            if ((int)response.StatusCode < 500)
            {
                return response.IsSuccessStatusCode;
            }

            if (DateTimeOffset.UtcNow > deadline)
            {
                throw new InvalidOperationException($"Vault is not ready to check a token ({(int)response.StatusCode}).");
            }

            await Task.Delay(500, ct);
        }
    }

    private static HttpRequestMessage WithToken(HttpMethod method, string path, string token)
    {
        var request = new HttpRequestMessage(method, path);
        request.Headers.Add("X-Vault-Token", token);
        return request;
    }

    private sealed record InitStatusResponse(
        [property: JsonPropertyName("initialized")] bool Initialized);

    private sealed record InitResponse(
        [property: JsonPropertyName("keys")] List<string> Keys,
        [property: JsonPropertyName("keys_base64")] List<string> KeysBase64,
        [property: JsonPropertyName("root_token")] string RootToken);

    private sealed record SealStatusResponse(
        [property: JsonPropertyName("sealed")] bool Sealed,
        [property: JsonPropertyName("t")] int Threshold,
        [property: JsonPropertyName("n")] int Shares,
        [property: JsonPropertyName("progress")] int Progress);
}
