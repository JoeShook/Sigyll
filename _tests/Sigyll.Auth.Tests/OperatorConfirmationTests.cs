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
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Components.Account;
using Sigyll.Data;
using Sigyll.Tests;

namespace Sigyll.Auth.Tests;

/// <summary>
/// A signed-in operator confirms it's them before exporting or destroying a key (<see cref="OperatorConfirmation"/>):
/// with their passkey, or a fresh authenticator code if they have no passkey. Success re-issues the session cookie
/// with the time of the check, keeping the session's start.
/// </summary>
public class OperatorConfirmationTests
{
    private const string Email = "confirm@sigyll.test";
    private const string Domain = "sigyll.test";

    [Fact]
    public async Task AFreshAuthenticatorCode_StampsTheSession_AndKeepsItsStart()
    {
        await using var identity = Identity();
        await identity.CreateOperatorAsync(Email, authenticator: true);
        var signedIn = await SignInAsync(identity);
        var before = await PrincipalAsync(identity, signedIn);
        OperatorIdentity.FromPrincipal(before).VerifiedAt.ShouldBeNull();

        using var confirm = identity.Request(signedIn);
        await AsSignedInAsync(confirm);
        var user = await confirm.UserAsync(Email);
        var key = (await confirm.Users.GetAuthenticatorKeyAsync(user))!;
        var result = await Confirmation(confirm).AuthenticatorCodeAsync(confirm.Http, user, Totp.Code(key));

        result.Succeeded.ShouldBeTrue(result.Error);
        var after = await PrincipalAsync(identity, confirm);
        var verifiedAt = OperatorIdentity.FromPrincipal(after).VerifiedAt.ShouldNotBeNull();
        (DateTimeOffset.UtcNow - verifiedAt).ShouldBeLessThan(TimeSpan.FromMinutes(1));
        RecentVerification.IsRecent(OperatorIdentity.FromPrincipal(after), DateTimeOffset.UtcNow).ShouldBeTrue();
        after.FindFirst(OperatorSession.StartClaimType)!.Value.ShouldBe(before.FindFirst(OperatorSession.StartClaimType)!.Value);

        (await identity.AuditEventsAsync()).ShouldContain(e => e.Action == AuditActions.OperatorVerified && e.Succeeded);
    }

    [Fact]
    public async Task AWrongCode_IsRefused_CountsTowardsLockout_AndIsRecorded()
    {
        await using var identity = Identity();
        await identity.CreateOperatorAsync(Email, authenticator: true);
        var signedIn = await SignInAsync(identity);

        using var confirm = identity.Request(signedIn);
        await AsSignedInAsync(confirm);
        var user = await confirm.UserAsync(Email);
        var result = await Confirmation(confirm).AuthenticatorCodeAsync(confirm.Http, user, "000000");

        result.Succeeded.ShouldBeFalse();
        (await confirm.Users.GetAccessFailedCountAsync(user)).ShouldBe(1);
        confirm.StartedSession.ShouldBeFalse();
        (await identity.AuditEventsAsync()).ShouldContain(e => e.Action == AuditActions.OperatorVerified && !e.Succeeded);
    }

    [Fact]
    public async Task AnOperatorWithAPasskey_MustConfirmWithIt()
    {
        await using var identity = Identity();
        await identity.CreateOperatorAsync(Email, authenticator: true, passkeys: 1);
        var signedIn = await SignInAsync(identity);

        using var confirm = identity.Request(signedIn);
        await AsSignedInAsync(confirm);
        var user = await confirm.UserAsync(Email);
        var key = (await confirm.Users.GetAuthenticatorKeyAsync(user))!;
        var result = await Confirmation(confirm).AuthenticatorCodeAsync(confirm.Http, user, Totp.Code(key));

        result.Succeeded.ShouldBeFalse();
        result.Error.ShouldNotBeNull().ShouldContain("passkey");
    }

    [Fact]
    public async Task ThePasskey_StampsTheSession()
    {
        await using var identity = Identity();
        await identity.CreateOperatorAsync(Email, authenticator: true);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var credentialId = RandomNumberGenerator.GetBytes(16);
        using (var setup = identity.Request())
        {
            var p = key.ExportParameters(false);
            (await setup.Users.AddOrUpdatePasskeyAsync(await setup.UserAsync(Email), new UserPasskeyInfo(
                credentialId, CoseEc2PublicKey(p.Q.X!, p.Q.Y!), DateTimeOffset.UtcNow, signCount: 0,
                transports: ["internal"], isUserVerified: true, isBackupEligible: true, isBackedUp: true,
                attestationObject: [], clientDataJson: []))).Succeeded.ShouldBeTrue();
        }

        // Signed in, and the confirm page has started the passkey prompt.
        using var prompt = identity.Request();
        var user = await prompt.UserAsync(Email);
        await prompt.SignIn.SignInAsync(user, isPersistent: false);
        var challenge = JsonDocument.Parse(await prompt.SignIn.MakePasskeyRequestOptionsAsync(user))
            .RootElement.GetProperty("challenge").GetString()!;

        using var confirm = identity.Request(prompt);
        await AsSignedInAsync(confirm);
        confirm.Http.Request.Headers.Origin = $"https://{Domain}";
        var result = await Confirmation(confirm).PasskeyAsync(confirm.Http, user, Assertion(key, credentialId, user, challenge));

        result.Succeeded.ShouldBeTrue(result.Error);
        var after = await PrincipalAsync(identity, confirm);
        RecentVerification.IsRecent(OperatorIdentity.FromPrincipal(after), DateTimeOffset.UtcNow).ShouldBeTrue();
        (await identity.AuditEventsAsync()).ShouldContain(e =>
            e.Action == AuditActions.OperatorVerified && e.Succeeded && e.Detail!.Contains("passkey"));
    }

    private static TestIdentity Identity() => new(settings: new() { ["Auth:Passkey:ServerDomain"] = Domain });

    private static OperatorConfirmation Confirmation(TestRequest request) =>
        request.Http.RequestServices.GetRequiredService<OperatorConfirmation>();

    private static async Task<TestRequest> SignInAsync(TestIdentity identity)
    {
        using var request = identity.Request();
        await request.SignIn.SignInAsync(await request.UserAsync(Email), isPersistent: false);
        request.StartedSession.ShouldBeTrue();
        return request;
    }

    /// <summary>
    /// Sets the request's user from its session cookie, as the authentication middleware would. The request itself is
    /// created in the test, not here: the context it sets for Identity doesn't flow back out of an async method.
    /// </summary>
    private static async Task AsSignedInAsync(TestRequest request)
    {
        var auth = await request.Http.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        request.Http.User = auth.Principal ?? new ClaimsPrincipal();
    }

    private static async Task<ClaimsPrincipal> PrincipalAsync(TestIdentity identity, TestRequest previous)
    {
        using var request = identity.Request(previous);
        var auth = await request.Http.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        auth.Succeeded.ShouldBeTrue();
        return auth.Principal!;
    }

    /// <summary>What a passkey app returns: it checked the user (UV), and signed authenticatorData || SHA-256(clientData).</summary>
    private static string Assertion(ECDsa key, byte[] credentialId, SigyllUser user, string challenge)
    {
        var clientData = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            type = "webauthn.get", challenge, origin = $"https://{Domain}", crossOrigin = false,
        }));
        const byte flags = 0x01 | 0x04 | 0x08 | 0x10;   // user present, user verified, backup eligible, backed up
        byte[] authenticatorData = [.. SHA256.HashData(Encoding.UTF8.GetBytes(Domain)), flags, 0, 0, 0, 1];
        var signature = key.SignData([.. authenticatorData, .. SHA256.HashData(clientData)],
            HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

        return JsonSerializer.Serialize(new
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
    }

    /// <summary>A COSE EC2 public key (RFC 9053): kty EC2, alg ES256, crv P-256, x, y.</summary>
    private static byte[] CoseEc2PublicKey(byte[] x, byte[] y) =>
        [0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, .. x, 0x22, 0x58, 0x20, .. y];
}
