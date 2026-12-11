#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Sigyll.Data;

namespace Sigyll.Auth.Tests;

/// <summary>
/// A passkey signs an operator in only if the authenticator checked them (PIN, master password, fingerprint) as it
/// signed: the "user verified" flag. Without it a passkey is one factor, not two. The authenticator here is a
/// software one with a P-256 key, so the flag can be set or left out.
/// </summary>
public class PasskeyUserVerificationTests
{
    private const string Email = "uv@sigyll.test";
    private const string Domain = "sigyll.test";

    private const byte UserPresent = 0x01, UserVerified = 0x04, BackupEligible = 0x08, BackedUp = 0x10;

    [Fact]
    public async Task UserVerification_IsRequired()
    {
        await using var identity = Identity();
        using var request = identity.Request();
        request.Http.RequestServices.GetRequiredService<IOptions<IdentityPasskeyOptions>>().Value
            .UserVerificationRequirement.ShouldBe("required");
    }

    [Fact]
    public async Task APasskeyUsedWithTheOperatorChecked_SignsIn()
    {
        var result = await SignInWithPasskeyAsync(UserPresent | UserVerified | BackupEligible | BackedUp);
        result.ShouldNotBeNull().Succeeded.ShouldBeTrue();
    }

    [Fact]
    public async Task APasskeyUsedWithoutTheOperatorChecked_IsRefused()
    {
        var result = await SignInWithPasskeyAsync(UserPresent | BackupEligible | BackedUp);
        (result is { Succeeded: true }).ShouldBeFalse();
    }

    private static TestIdentity Identity() => new(settings: new() { ["Auth:Passkey:ServerDomain"] = Domain });

    private static async Task<SignInResult?> SignInWithPasskeyAsync(byte flags)
    {
        await using var identity = Identity();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var credentialId = RandomNumberGenerator.GetBytes(16);

        // An operator with an authenticator app and this passkey, added as a Bitwarden-like synced passkey.
        await identity.CreateOperatorAsync(Email, authenticator: true);
        SigyllUser user;
        using (var setup = identity.Request())
        {
            user = await setup.UserAsync(Email);
            var p = key.ExportParameters(false);
            (await setup.Users.AddOrUpdatePasskeyAsync(user, new UserPasskeyInfo(
                credentialId, CoseEc2PublicKey(p.Q.X!, p.Q.Y!), DateTimeOffset.UtcNow, signCount: 0,
                transports: ["internal"], isUserVerified: true, isBackupEligible: true, isBackedUp: true,
                attestationObject: [], clientDataJson: []))).Succeeded.ShouldBeTrue();
        }

        // The browser asks for a passkey prompt for this operator; Identity keeps the challenge in a cookie.
        using var prompt = identity.Request();
        var options = JsonDocument.Parse(await prompt.SignIn.MakePasskeyRequestOptionsAsync(user));
        var challenge = options.RootElement.GetProperty("challenge").GetString()!;

        // The authenticator signs authenticatorData || SHA-256(clientDataJSON).
        var clientData = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            type = "webauthn.get", challenge, origin = $"https://{Domain}", crossOrigin = false,
        }));
        var authenticatorData = SHA256.HashData(Encoding.UTF8.GetBytes(Domain))
            .Concat(new[] { flags })
            .Concat(new byte[] { 0, 0, 0, 1 })
            .ToArray();
        var signature = key.SignData([.. authenticatorData, .. SHA256.HashData(clientData)],
            HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

        var credentialJson = JsonSerializer.Serialize(new
        {
            id = WebEncoders.Base64UrlEncode(credentialId),
            rawId = WebEncoders.Base64UrlEncode(credentialId),
            type = "public-key",
            response = new
            {
                clientDataJSON = WebEncoders.Base64UrlEncode(clientData),
                authenticatorData = WebEncoders.Base64UrlEncode(authenticatorData),
                signature = WebEncoders.Base64UrlEncode(signature),
                userHandle = WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(user.Id)),
            },
            clientExtensionResults = new { },
        });

        // The browser posts the answer from Sigyll's own page, so the Origin header matches the passkey's origin.
        using var answer = identity.Request(prompt);
        answer.Http.Request.Headers.Origin = $"https://{Domain}";
        return await answer.OperatorSignIn.PasskeyAsync(credentialJson);
    }

    /// <summary>A COSE EC2 public key (RFC 9053): kty EC2, alg ES256, crv P-256, x, y.</summary>
    private static byte[] CoseEc2PublicKey(byte[] x, byte[] y) =>
        [0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, .. x, 0x22, 0x58, 0x20, .. y];
}
