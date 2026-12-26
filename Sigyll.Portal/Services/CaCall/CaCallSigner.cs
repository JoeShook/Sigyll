#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services.CaCall;

/// <summary>
/// Keeps the private half of the portal's CA call key unreadable where it is stored: encrypted with the portal's
/// data protection keys, as its sign-in key is, under a purpose of its own.
/// </summary>
public sealed class CaCallKeyProtector(IDataProtectionProvider provider)
{
    private readonly IDataProtector _protector = provider.CreateProtector("Sigyll.Portal.CaCallKey.v1");

    public string Protect(string privateKeyPem) => _protector.Protect(privateKeyPem);

    public string Unprotect(string stored) => _protector.Unprotect(stored);
}

/// <summary>
/// Signs the portal's calls to the CA: one token for one request (<see cref="RaCallToken"/>). The key is the one
/// in use on the CA connection page, or the one the deployment's settings hand over
/// (<c>Portal:CaCall:PrivateKey</c>). With neither, nothing is signed and the call goes out as it did before.
/// </summary>
/// <remarks>
/// The key in use is read from the database when first needed, again the moment it is changed on this instance
/// (<see cref="Forget"/>), and every <see cref="Refresh"/> so that every instance takes up a change.
/// </remarks>
public sealed class CaCallSigner(
    IServiceScopeFactory scopes, IOptions<PortalOptions> options, CaCallKeyProtector protector, TimeProvider time,
    ILogger<CaCallSigner> logger)
{
    private static readonly TimeSpan Refresh = TimeSpan.FromSeconds(30);

    private readonly PortalOptions.CaCallOptions _options = options.Value.CaCall;
    private readonly Lazy<Held?> _configured = new(() => FromSettings(options.Value.CaCall.PrivateKey));
    private volatile Loaded? _loaded;

    /// <summary>A private key ready to sign with, and the id the CA knows its public half by.</summary>
    private sealed record Held(byte[] Pkcs8, string KeyId);

    private sealed record Loaded(Held? Key, DateTimeOffset At);

    /// <summary>Whether the deployment's settings hand the key over, so none is made or changed here.</summary>
    public bool SetByDeployment => _configured.Value is not null;

    public string Issuer => string.IsNullOrWhiteSpace(_options.Issuer) ? RaCallToken.DefaultIssuer : _options.Issuer.Trim();

    public string Audience => string.IsNullOrWhiteSpace(_options.Audience) ? RaCallToken.DefaultAudience : _options.Audience.Trim();

    /// <summary>The public half of the key from the settings, for the page to show; null when the key is the portal's own.</summary>
    public (string KeyId, string PublicPem, string PublicJwk)? ConfiguredPublicKey()
    {
        if (_configured.Value is not { } held)
            return null;
        using var key = Open(held);
        return (held.KeyId, key.ExportSubjectPublicKeyInfoPem(), RaCallKey.PublicJwk(key));
    }

    /// <summary>The token for one call, or null when the portal has no key to sign with.</summary>
    public async ValueTask<string?> TokenAsync(string method, string pathAndQuery, ReadOnlyMemory<byte> body, CancellationToken ct = default) =>
        await CurrentAsync(ct) is { } held ? Sign(held, method, pathAndQuery, body) : null;

    /// <summary>A token signed with one stored key, in use or waiting: how a waiting key is tried before it is put in use.</summary>
    public string TokenWith(CaCallKey key, string method, string pathAndQuery, ReadOnlyMemory<byte> body) =>
        Sign(Unprotect(key), method, pathAndQuery, body);

    /// <summary>A token signed with the key from the deployment's settings; null when there is none.</summary>
    public string? TokenWithConfigured(string method, string pathAndQuery, ReadOnlyMemory<byte> body) =>
        _configured.Value is { } held ? Sign(held, method, pathAndQuery, body) : null;

    /// <summary>Drops what this instance remembers of the key in use, after it was changed here.</summary>
    public void Forget() => _loaded = null;

    private string Sign(Held held, string method, string pathAndQuery, ReadOnlyMemory<byte> body)
    {
        using var key = Open(held);
        return RaCallToken.Create(key, held.KeyId, Issuer, Audience, method, pathAndQuery, body.Span, time.GetUtcNow());
    }

    private async ValueTask<Held?> CurrentAsync(CancellationToken ct)
    {
        if (_configured.Value is { } configured)
            return configured;
        var now = time.GetUtcNow();
        if (_loaded is { } loaded && now - loaded.At < Refresh)
            return loaded.Key;

        Held? held = null;
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var stored = await scope.ServiceProvider.GetRequiredService<PortalDbContext>().CaCallKeys.AsNoTracking()
                .SingleOrDefaultAsync(k => k.InUse, ct);
            held = stored is null ? null : Unprotect(stored);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The call still goes out, unsigned, and the CA says what it makes of that.
            logger.LogError(ex, "The portal's CA call key could not be read; calls to the CA go unsigned until it can");
        }
        _loaded = new Loaded(held, now);
        return held;
    }

    private Held Unprotect(CaCallKey stored)
    {
        using var key = ECDsa.Create();
        key.ImportFromPem(protector.Unprotect(stored.ProtectedPrivateKey));
        return new Held(key.ExportPkcs8PrivateKey(), stored.KeyId);
    }

    private static ECDsa Open(Held held)
    {
        var key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(held.Pkcs8, out _);
        return key;
    }

    private static Held? FromSettings(string? configured)
    {
        if (string.IsNullOrWhiteSpace(configured))
            return null;
        try
        {
            using var key = ECDsa.Create();
            var text = configured.Trim();
            if (text.Contains("-----BEGIN", StringComparison.Ordinal))
                key.ImportFromPem(text);
            else
                key.ImportPkcs8PrivateKey(Convert.FromBase64String(string.Concat(text.Where(c => !char.IsWhiteSpace(c)))), out _);
            // Reading its public half back checks the curve too: only P-256 signs ES256.
            var keyId = RaCallKey.Parse(key.ExportSubjectPublicKeyInfoPem()).KeyId;
            return new Held(key.ExportPkcs8PrivateKey(), keyId);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            throw new InvalidOperationException(
                "Portal:CaCall:PrivateKey does not read as an EC P-256 private key (PKCS #8, PEM with or without its BEGIN and END lines).");
        }
    }
}
