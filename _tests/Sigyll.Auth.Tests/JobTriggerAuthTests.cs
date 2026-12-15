#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion


using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Shouldly;
using Sigyll.Services;

namespace Sigyll.Auth.Tests;

public class JobTriggerAuthTests
{
    private const string Issuer = "https://tokens.example.test";
    private const string Audience = "https://ca.example.test";
    private const string Email = "scheduler@example.test";

    private readonly RsaSecurityKey _issuerKey = new(RSA.Create(2048)) { KeyId = "k1" };
    private readonly JobTriggerAuth _auth;

    public JobTriggerAuthTests()
    {
        var issuerConfiguration = new OpenIdConnectConfiguration { Issuer = Issuer };
        issuerConfiguration.SigningKeys.Add(_issuerKey);
        _auth = new JobTriggerAuth(
            new JobTriggerOptions { Issuer = Issuer, Audience = Audience, Email = Email },
            new StaticConfigurationManager<OpenIdConnectConfiguration>(issuerConfiguration));
    }

    [Fact]
    public async Task ATokenFromTheIssuer_ForThisAudienceAndCaller_IsAccepted()
    {
        (await _auth.IsAuthorizedAsync("Bearer " + Token())).ShouldBeTrue();
        (await _auth.IsAuthorizedAsync("bearer " + Token(email: "Scheduler@Example.Test"))).ShouldBeTrue();
    }

    [Fact]
    public async Task ACallWithoutABearerToken_IsRefused()
    {
        (await _auth.IsAuthorizedAsync(null)).ShouldBeFalse();
        (await _auth.IsAuthorizedAsync("")).ShouldBeFalse();
        (await _auth.IsAuthorizedAsync("Basic abc")).ShouldBeFalse();
        (await _auth.IsAuthorizedAsync("Bearer not-a-token")).ShouldBeFalse();
        (await _auth.IsAuthorizedAsync(Token())).ShouldBeFalse();
    }

    [Fact]
    public async Task ATokenForAnotherAudienceIssuerOrCaller_IsRefused()
    {
        (await _auth.IsAuthorizedAsync("Bearer " + Token(audience: "https://other.example.test"))).ShouldBeFalse();
        (await _auth.IsAuthorizedAsync("Bearer " + Token(issuer: "https://other.example.test"))).ShouldBeFalse();
        (await _auth.IsAuthorizedAsync("Bearer " + Token(email: "someone-else@example.test"))).ShouldBeFalse();
        (await _auth.IsAuthorizedAsync("Bearer " + Token(emailVerified: false))).ShouldBeFalse();
        (await _auth.IsAuthorizedAsync("Bearer " + Token(email: null))).ShouldBeFalse();
    }

    [Fact]
    public async Task AnExpiredToken_OrOneSignedByAnotherKey_IsRefused()
    {
        (await _auth.IsAuthorizedAsync("Bearer " + Token(expires: DateTime.UtcNow.AddMinutes(-10)))).ShouldBeFalse();

        var otherKey = new RsaSecurityKey(RSA.Create(2048)) { KeyId = "k1" };
        (await _auth.IsAuthorizedAsync("Bearer " + Token(key: otherKey))).ShouldBeFalse();

        var unsigned = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer, Audience = Audience, Expires = DateTime.UtcNow.AddMinutes(5),
            Claims = new Dictionary<string, object> { ["email"] = Email, ["email_verified"] = true }
        });
        (await _auth.IsAuthorizedAsync("Bearer " + unsigned)).ShouldBeFalse();
    }

    [Fact]
    public async Task ASubject_WhenSet_MustMatch()
    {
        var issuerConfiguration = new OpenIdConnectConfiguration { Issuer = Issuer };
        issuerConfiguration.SigningKeys.Add(_issuerKey);
        var auth = new JobTriggerAuth(
            new JobTriggerOptions { Issuer = Issuer, Audience = Audience, Subject = "1234567890" },
            new StaticConfigurationManager<OpenIdConnectConfiguration>(issuerConfiguration));

        (await auth.IsAuthorizedAsync("Bearer " + Token(subject: "1234567890"))).ShouldBeTrue();
        (await auth.IsAuthorizedAsync("Bearer " + Token(subject: "999"))).ShouldBeFalse();
    }

    [Fact]
    public void Options_AreOffWhenEmpty_AndSayWhatIsMissingWhenPartlySet()
    {
        new JobTriggerOptions().IsConfigured.ShouldBeFalse();
        new JobTriggerOptions().Problem().ShouldBeNull();
        new JobTriggerOptions { Issuer = Issuer, Audience = Audience, Email = Email }.Problem().ShouldBeNull();

        new JobTriggerOptions { Issuer = "http://tokens.example.test", Audience = Audience, Email = Email }
            .Problem().ShouldNotBeNull().ShouldContain("https");
        new JobTriggerOptions { Issuer = Issuer, Email = Email }.Problem().ShouldNotBeNull().ShouldContain("Audience");
        new JobTriggerOptions { Issuer = Issuer, Audience = Audience }.Problem().ShouldNotBeNull().ShouldContain("Subject or Email");
    }

    private string Token(string issuer = Issuer, string audience = Audience, string? email = Email,
        bool emailVerified = true, string subject = "1234567890", DateTime? expires = null, SecurityKey? key = null)
    {
        var claims = new Dictionary<string, object> { ["sub"] = subject, ["email_verified"] = emailVerified };
        if (email != null) claims["email"] = email;
        var end = expires ?? DateTime.UtcNow.AddMinutes(5);
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            NotBefore = end.AddMinutes(-20),
            IssuedAt = end.AddMinutes(-20),
            Expires = end,
            Claims = claims,
            SigningCredentials = new SigningCredentials(key ?? _issuerKey, SecurityAlgorithms.RsaSha256)
        });
    }
}
