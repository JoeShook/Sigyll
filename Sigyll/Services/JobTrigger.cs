#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion


using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Sigyll.Services;

/// <summary>
/// Who may ask Sigyll to run its due recurring jobs (<c>Jobs:Trigger</c>). For a deployment whose host only runs
/// while it is serving a request, so the built-in 30-second poll can't be relied on: an outside scheduler calls
/// <see cref="JobTriggerAuth.Path"/> on a timer instead. The caller proves who it is with an OpenID Connect identity
/// token from <see cref="Issuer"/>. Nothing set leaves the endpoint off.
/// </summary>
public sealed class JobTriggerOptions
{
    /// <summary>The token issuer, an https address that serves OpenID Connect discovery.</summary>
    public string Issuer { get; set; } = "";

    /// <summary>The audience the token must be issued for: this deployment's own address, as the scheduler is told it.</summary>
    public string Audience { get; set; } = "";

    /// <summary>The caller's <c>sub</c> claim. At least one of this and <see cref="Email"/> is needed.</summary>
    public string Subject { get; set; } = "";

    /// <summary>The caller's <c>email</c> claim, which must also be marked verified (a service account's address).</summary>
    public string Email { get; set; } = "";

    public bool IsConfigured => Issuer.Length > 0 || Audience.Length > 0 || Subject.Length > 0 || Email.Length > 0;

    /// <summary>What is wrong with a partly filled-in section, or null.</summary>
    public string? Problem()
    {
        if (!IsConfigured) return null;
        if (!Uri.TryCreate(Issuer, UriKind.Absolute, out var issuer) || issuer.Scheme != Uri.UriSchemeHttps)
            return "Jobs:Trigger:Issuer must be an https address.";
        if (string.IsNullOrWhiteSpace(Audience))
            return "Jobs:Trigger:Audience is needed: the address the scheduler calls this deployment at.";
        if (string.IsNullOrWhiteSpace(Subject) && string.IsNullOrWhiteSpace(Email))
            return "Jobs:Trigger needs Subject or Email: the one caller allowed to run the jobs.";
        return null;
    }
}

/// <summary>Checks the identity token on a call to the job trigger.</summary>
public sealed class JobTriggerAuth
{
    public const string Path = "/api/jobs/run-due";

    private readonly JobTriggerOptions _options;
    private readonly BaseConfigurationManager _issuerKeys;
    private readonly JsonWebTokenHandler _handler = new();

    /// <param name="issuerKeys">The issuer's signing keys; by default read from its discovery document and refreshed.</param>
    public JobTriggerAuth(JobTriggerOptions options, BaseConfigurationManager? issuerKeys = null)
    {
        _options = options;
        _issuerKeys = issuerKeys ?? new ConfigurationManager<OpenIdConnectConfiguration>(
            options.Issuer.TrimEnd('/') + "/.well-known/openid-configuration",
            new OpenIdConnectConfigurationRetriever(),
            new HttpDocumentRetriever { RequireHttps = true });
    }

    /// <summary>True when the Authorization header carries a current token from the issuer, for this audience and caller.</summary>
    public async Task<bool> IsAuthorizedAsync(string? authorization)
    {
        const string scheme = "Bearer ";
        if (authorization == null || !authorization.StartsWith(scheme, StringComparison.OrdinalIgnoreCase))
            return false;

        var result = await _handler.ValidateTokenAsync(authorization[scheme.Length..].Trim(), new TokenValidationParameters
        {
            ConfigurationManager = _issuerKeys,
            ValidIssuer = _options.Issuer,
            ValidAudience = _options.Audience,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256, SecurityAlgorithms.EcdsaSha256],
            RequireSignedTokens = true,
            RequireExpirationTime = true,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromMinutes(1)
        });
        if (!result.IsValid)
            return false;

        if (_options.Subject.Length > 0 && Claim(result, "sub") != _options.Subject)
            return false;
        if (_options.Email.Length > 0
            && !(string.Equals(Claim(result, "email"), _options.Email, StringComparison.OrdinalIgnoreCase)
                 && Claim(result, "email_verified") is "true" or "True"))
            return false;
        return true;
    }

    private static string? Claim(TokenValidationResult result, string name) =>
        result.Claims.TryGetValue(name, out var value) ? value?.ToString() : null;
}
