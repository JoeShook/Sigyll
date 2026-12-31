#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Common.Services.Audit;
using Sigyll.Components.Account;
using Sigyll.Tests;

namespace Sigyll.Auth.Tests;

/// <summary>
/// Each authenticator code is accepted once (SingleUseAuthenticatorTokenProvider), whichever check it is used for.
/// Two uses at the same moment are tested over PostgreSQL, in AuthenticatorCodeOnceFlowTests.
/// </summary>
public class AuthenticatorCodeOnceTests
{
    private const string Email = "once@sigyll.test";

    [Fact]
    public async Task ACodeThatSignedIn_IsRefusedTheSecondTime_LikeAnyWrongCode_AndTheNextOneWorks()
    {
        await using var identity = new TestIdentity();
        var key = await OperatorWithAuthenticatorAsync(identity);
        var code = Totp.Code(key);

        (await SignInAsync(identity, code)).Succeeded.ShouldBeTrue();
        var again = await SignInAsync(identity, code);
        again.ShouldBe(SignInResult.Failed);
        (await FailedCountAsync(identity)).ShouldBe(1);
        (await SignInAsync(identity, Totp.Code(key))).Succeeded.ShouldBeTrue();

        var events = await identity.AuditEventsAsync();
        events.Select(e => e.Action).ShouldBe(
            [AuditActions.OperatorSignedIn, AuditActions.OperatorSignInFailed, AuditActions.OperatorSignedIn]);
        events[1].Detail.ShouldBe("Wrong authenticator code; from 192.0.2.10");
    }

    [Fact]
    public async Task ACodeFromBeforeTheLastAcceptedOne_IsRefused()
    {
        await using var identity = new TestIdentity();
        var key = await OperatorWithAuthenticatorAsync(identity);
        var step = Totp.Step;

        (await VerifyAsync(identity, Totp.Code(key, step + 1))).ShouldBeTrue();
        (await VerifyAsync(identity, Totp.Code(key, step))).ShouldBeFalse();
    }

    [Fact]
    public async Task AUsedCodeWrittenAnotherWay_IsRefused()
    {
        await using var identity = new TestIdentity();
        var key = await OperatorWithAuthenticatorAsync(identity);
        var code = Totp.Code(key);

        (await VerifyAsync(identity, code)).ShouldBeTrue();
        (await VerifyAsync(identity, "0" + code)).ShouldBeFalse();
        (await VerifyAsync(identity, " " + code)).ShouldBeFalse();
    }

    [Fact]
    public async Task ACodeThatSignedIn_CannotConfirmItsYou()
    {
        await using var identity = new TestIdentity();
        var key = await OperatorWithAuthenticatorAsync(identity);
        var code = Totp.Code(key);
        (await SignInAsync(identity, code)).Succeeded.ShouldBeTrue();

        using var confirm = identity.Request();
        var confirmation = confirm.Http.RequestServices.GetRequiredService<OperatorConfirmation>();
        var result = await confirmation.AuthenticatorCodeAsync(confirm.Http, await confirm.UserAsync(Email), code);

        result.Succeeded.ShouldBeFalse();
        result.Error.ShouldBe("Wrong code.");
        confirm.StartedSession.ShouldBeFalse();
    }

    [Fact]
    public async Task AWrongCode_UsesNothingUp()
    {
        await using var identity = new TestIdentity();
        var key = await OperatorWithAuthenticatorAsync(identity);

        (await VerifyAsync(identity, "000000")).ShouldBeFalse();
        (await VerifyAsync(identity, Totp.Code(key))).ShouldBeTrue();
    }

    [Fact]
    public async Task OneAccountsCode_DoesNotUseUpAnothers()
    {
        await using var identity = new TestIdentity();
        var key = await OperatorWithAuthenticatorAsync(identity);
        const string other = "other@sigyll.test";
        var otherKey = await OperatorWithAuthenticatorAsync(identity, other);
        var step = Totp.Step;

        (await VerifyAsync(identity, Totp.Code(key, step))).ShouldBeTrue();
        (await VerifyAsync(identity, Totp.Code(otherKey, step), other)).ShouldBeTrue();
    }

    [Fact]
    public async Task SavingAnAccountReadBeforeTheCodeWasUsed_DoesNotMakeItUsableAgain()
    {
        await using var identity = new TestIdentity();
        var key = await OperatorWithAuthenticatorAsync(identity);
        var code = Totp.Code(key);

        using (var earlier = identity.Request())
        {
            var user = await earlier.UserAsync(Email);
            (await VerifyAsync(identity, code)).ShouldBeTrue();
            // Identity saves the whole account, as it was read, on every change to it.
            user.DisplayName = "Renamed";
            (await earlier.Users.UpdateAsync(user)).Succeeded.ShouldBeTrue();
        }

        (await VerifyAsync(identity, code)).ShouldBeFalse();
    }

    private static async Task<string> OperatorWithAuthenticatorAsync(TestIdentity identity, string email = Email)
    {
        await identity.CreateOperatorAsync(email, authenticator: true);
        using var request = identity.Request();
        return (await request.Users.GetAuthenticatorKeyAsync(await request.UserAsync(email)))!;
    }

    private static async Task<SignInResult> SignInAsync(TestIdentity identity, string code)
    {
        using var password = identity.Request();
        (await password.OperatorSignIn.PasswordAsync(Email, TestIdentity.Password)).Result.RequiresTwoFactor.ShouldBeTrue();
        using var second = identity.Request(password);
        return await second.SignIn.TwoFactorAuthenticatorSignInAsync(code, isPersistent: false, rememberClient: false);
    }

    private static async Task<bool> VerifyAsync(TestIdentity identity, string code, string email = Email)
    {
        using var request = identity.Request();
        return await request.Users.VerifyTwoFactorTokenAsync(
            await request.UserAsync(email), request.Users.Options.Tokens.AuthenticatorTokenProvider, code);
    }

    private static async Task<int> FailedCountAsync(TestIdentity identity)
    {
        using var request = identity.Request();
        return await request.Users.GetAccessFailedCountAsync(await request.UserAsync(Email));
    }
}
