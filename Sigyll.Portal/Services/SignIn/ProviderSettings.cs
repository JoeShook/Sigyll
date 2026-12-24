#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services.SignIn;

/// <summary>
/// Keeps the private half of the portal's sign-in key unreadable where it is stored. The one place to change
/// for a deployment that wants the key held somewhere else, such as a secret manager.
/// </summary>
public interface ISignInKeyProtector
{
    string Protect(string privateKeyPem);

    string Unprotect(string stored);
}

/// <summary>
/// Encrypts the key with the portal's data protection keys, the ones behind its sign-in cookies. Those live in
/// the portal's database, themselves encrypted when <c>KeyProtection:MasterKey</c> is set.
/// </summary>
public sealed class DataProtectionSignInKeyProtector(IDataProtectionProvider provider) : ISignInKeyProtector
{
    private readonly IDataProtector _protector = provider.CreateProtector("Sigyll.Portal.SignInProviderKey.v1");

    public string Protect(string privateKeyPem) => _protector.Protect(privateKeyPem);

    public string Unprotect(string stored) => _protector.Unprotect(stored);
}

/// <summary>
/// The sign-in provider in force right now, and the only place the rest of the portal learns it from: it is the
/// portal's <see cref="IOptions{ProviderOptions}"/>, whose value changes while the portal runs.
/// </summary>
/// <remarks>
/// <para>
/// A provider named in the deployment's own settings (<c>Auth:Provider</c>) is used as it is and cannot be
/// changed from the portal. Otherwise the provider is the one a portal admin saved on the Sign-in provider
/// page, read from the database when the portal starts, again the moment it is saved, and every
/// <c>Auth:Provider:RefreshSeconds</c> (30 unless set, 0 for never) so that every instance takes up a change.
/// </para>
/// <para>
/// <c>Auth:Provider:EmergencyAdminSignIn</c> in the deployment's settings opens the emergency sign-in whatever
/// was saved: the way back in when a saved provider has locked every administrator out.
/// </para>
/// </remarks>
public sealed class ProviderSettings(
    IConfiguration configuration,
    IServiceScopeFactory scopes,
    IAuthenticationSchemeProvider schemes,
    IOptionsMonitorCache<OpenIdConnectOptions> signInOptions,
    ISignInKeyProtector keys,
    ILogger<ProviderSettings> logger) : IOptions<ProviderOptions>, IHostedService, IDisposable
{
    private readonly ProviderOptions _deployment = configuration.GetSection(ProviderOptions.Section).Get<ProviderOptions>() ?? new();
    private readonly SemaphoreSlim _applying = new(1, 1);
    private readonly CancellationTokenSource _stopping = new();
    private bool _disposed;
    private volatile ProviderOptions? _saved;
    private string? _stamp;
    private Task? _watching;

    /// <summary>Whether the deployment's settings name the provider, so the portal's own page can't change it.</summary>
    public bool SetByDeployment => _deployment.IsEnabled;

    public ProviderOptions Value => SetByDeployment ? _deployment : _saved ?? _deployment;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (SetByDeployment)
        {
            Apply(_deployment);
            return;
        }

        try
        {
            await ReloadAsync(cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The portal still starts and signs people in itself; the next look at the database may do better.
            logger.LogError(ex, "The saved sign-in provider could not be read");
        }

        var seconds = configuration.GetValue("Auth:Provider:RefreshSeconds", 30);
        if (seconds > 0)
            _watching = WatchAsync(TimeSpan.FromSeconds(seconds), _stopping.Token);
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        // A host can be asked to stop again after its services are gone; there is nothing left to stop then.
        if (_disposed)
            return;

        await _stopping.CancelAsync();
        if (_watching is not null)
            await _watching.WaitAsync(cancellationToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    /// <summary>Reads what was saved and, when it differs from what is in force, puts it in force.</summary>
    public async Task ReloadAsync(CancellationToken ct = default)
    {
        if (SetByDeployment)
            return;

        await _applying.WaitAsync(ct);
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
            var saved = await db.SignInProviderSettings.AsNoTracking().SingleOrDefaultAsync(ct);
            var key = await db.SignInProviderKeys.AsNoTracking().SingleOrDefaultAsync(k => k.InUse, ct);

            var stamp = $"{saved?.UpdatedAt.Ticks}|{key?.KeyId}";
            if (stamp == _stamp)
                return;

            var options = Read(saved, key);
            _saved = options;
            _stamp = stamp;
            Apply(options);
            logger.LogInformation("Sign-in provider in force: {Provider}", options.IsEnabled ? options.Issuer : "none, the portal signs people in itself");
        }
        finally
        {
            _applying.Release();
        }
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        _stopping.Dispose();
        _applying.Dispose();
    }

    private async Task WatchAsync(TimeSpan every, CancellationToken stopping)
    {
        using var timer = new PeriodicTimer(every);
        try
        {
            while (await timer.WaitForNextTickAsync(stopping))
            {
                try
                {
                    await ReloadAsync(stopping);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogWarning(ex, "The saved sign-in provider could not be read; the one in force stays");
                }
            }
        }
        catch (OperationCanceledException)
        {
            // The portal is stopping.
        }
    }

    /// <summary>
    /// The saved settings as the options the sign-in code reads. What the page does not offer (scopes, the
    /// oldest sign-in taken, other addresses, the assertion's audience) comes from the deployment's settings.
    /// </summary>
    private ProviderOptions Read(SignInProviderSettings? saved, SignInProviderKey? key)
    {
        var options = new ProviderOptions
        {
            Scopes = _deployment.Scopes,
            MaxAgeSeconds = _deployment.MaxAgeSeconds,
            OtherAddresses = _deployment.OtherAddresses,
            ClientAssertionAudience = _deployment.ClientAssertionAudience,
        };
        if (saved is not { Enabled: true })
            return options;
        if (!saved.PublicClient && key is null)
        {
            logger.LogWarning("The saved sign-in provider is to be signed in to with a key, and no key is in use; the portal signs people in itself");
            return options;
        }

        options.Issuer = saved.Issuer;
        options.ClientId = saved.ClientId;
        options.DisplayName = saved.DisplayName;
        options.PublicClient = saved.PublicClient;
        options.AllowNewAccounts = saved.AllowNewAccounts;
        options.EmergencyAdminSignIn = saved.EmergencyAdminSignIn || _deployment.EmergencyAdminSignIn;
        var (amr, acr) = (Values(saved.SecondFactorAmr), Values(saved.SecondFactorAcr));
        if (amr.Count > 0 || acr.Count > 0)
            options.SecondFactor = new ProviderOptions.SecondFactorRule { Amr = amr, Acr = acr };
        if (!saved.PublicClient)
        {
            options.ClientKey = keys.Unprotect(key!.ProtectedPrivateKey);
            options.ClientKeyId = key.KeyId;
        }
        return options;
    }

    /// <summary>Space-separated values, as the settings table keeps a list.</summary>
    public static List<string> Values(string? list) =>
        [.. (list ?? "").Split([' ', ',', ';', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.Ordinal)];

    /// <summary>
    /// Offers the provider's button, or takes it away, and has the sign-in handler build its settings afresh
    /// the next time it is used.
    /// </summary>
    private void Apply(ProviderOptions options)
    {
        schemes.RemoveScheme(ProviderSignIn.Scheme);
        if (options.IsEnabled)
            schemes.AddScheme(new AuthenticationScheme(ProviderSignIn.Scheme, options.DisplayName, typeof(OpenIdConnectHandler)));
        signInOptions.TryRemove(ProviderSignIn.Scheme);
    }
}
