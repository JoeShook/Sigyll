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
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Pkcs11;
using Sigyll.Pkcs11.Terminal;
using Xunit;

namespace Sigyll.Signing.Tests;

internal static class TerminalFactory
{
    public static Pkcs11Terminal Create(Pkcs11Options options, TestDbContextFactory db, IOperatorContext? who = null)
    {
        who ??= TestOperators.Full;
        return new Pkcs11Terminal(Options.Create(options), who, new AuditTrail(db, who), NullLogger<Pkcs11Terminal>.Instance);
    }

    public static string Text(this TerminalResult result) => string.Join("\n", result.Lines.Select(l => l.Text));

    public static IEnumerable<TerminalLine> Of(this TerminalResult result, TerminalLineKind kind) =>
        result.Lines.Where(l => l.Kind == kind);
}

/// <summary>The terminal's rules that need no token: who may use it, which libraries it loads, how it parses.</summary>
public class Pkcs11TerminalTests
{
    private readonly TestDbContextFactory _db = new();

    [Theory]
    [InlineData("objects", new[] { "objects" })]
    [InlineData("  token   0  ", new[] { "token", "0" })]
    [InlineData("login \"My Token\"", new[] { "login", "My Token" })]
    [InlineData("login \"\"", new[] { "login", "" })]
    public void CommandLine_SplitsWords_AndKeepsQuotedSpaces(string line, string[] expected)
    {
        CommandLine.Split(line).ShouldBe(expected);
    }

    [Fact]
    public async Task AnonymousCaller_IsRefused()
    {
        using var terminal = TerminalFactory.Create(new Pkcs11Options(), _db, TestOperators.Anonymous);
        await Should.ThrowAsync<OperatorAccessDeniedException>(() => terminal.RunAsync("help"));
        await Should.ThrowAsync<OperatorAccessDeniedException>(() => terminal.GetLibrariesAsync());
        await Should.ThrowAsync<OperatorAccessDeniedException>(() => terminal.LoginAsync("1234"));
    }

    [Fact]
    public async Task CaOperator_IsRefused_OnlyAdminsUseIt()
    {
        using var terminal = TerminalFactory.Create(new Pkcs11Options(), _db, TestOperators.With(Permission.View, Permission.Operate));
        await Should.ThrowAsync<OperatorAccessDeniedException>(() => terminal.RunAsync("slots"));
    }

    [Fact]
    public async Task Libraries_AreTheSigningLibrary_ThenTheConfiguredOnes()
    {
        using var terminal = TerminalFactory.Create(new Pkcs11Options
        {
            LibraryPath = "/opt/hsm/vendor.so",
            TerminalLibraries =
            [
                new Pkcs11LibraryEntry { Name = "opensc", Path = "/usr/lib/opensc-pkcs11.so" },
                new Pkcs11LibraryEntry { Name = "SIGNING", Path = "/tmp/shadow.so" }, // can't take the signing name
                new Pkcs11LibraryEntry { Name = "", Path = "/tmp/unnamed.so" },
            ],
        }, _db);

        var libraries = await terminal.GetLibrariesAsync();

        libraries.Select(l => l.Name).ShouldBe([Pkcs11Terminal.SigningLibraryName, "opensc"]);
        libraries[0].Path.ShouldBe("/opt/hsm/vendor.so");
    }

    [Fact]
    public async Task Use_RefusesALibraryThatIsNotConfigured_IncludingATypedPath()
    {
        var notConfigured = Path.Combine(Path.GetTempPath(), "not-configured-pkcs11.dll");
        using var terminal = TerminalFactory.Create(new Pkcs11Options
        {
            TerminalLibraries = [new Pkcs11LibraryEntry { Name = "opensc", Path = "/nowhere/opensc-pkcs11.so" }],
        }, _db);

        (await terminal.RunAsync($"use {notConfigured}")).Of(TerminalLineKind.Error).ShouldHaveSingleItem()
            .Text.ShouldContain("Only libraries in configuration can be loaded");
        (await terminal.RunAsync("use opensc")).Of(TerminalLineKind.Error).ShouldHaveSingleItem()
            .Text.ShouldContain("not on this server");
        terminal.Prompt.ShouldBe("pkcs11> ");
    }

    [Fact]
    public async Task Commands_ThatNeedALibraryOrLogin_SaySo()
    {
        using var terminal = TerminalFactory.Create(new Pkcs11Options(), _db);

        (await terminal.RunAsync("slots")).Text().ShouldContain("No library is loaded");
        (await terminal.RunAsync("selftest")).Text().ShouldContain("Log in first");
        (await terminal.RunAsync("frobnicate")).Text().ShouldContain("Unknown command");
        (await terminal.LoginAsync("1234")).Text().ShouldContain("No login is waiting");
        (await terminal.RunAsync("clear")).Clear.ShouldBeTrue();
    }

    [Fact]
    public async Task Help_ListsCommands_AndNoneThatChangeATokenSetup()
    {
        using var terminal = TerminalFactory.Create(new Pkcs11Options(), _db);
        var commands = (await terminal.RunAsync("help")).Lines
            .Where(l => l.Text.StartsWith("  ", StringComparison.Ordinal))
            .Select(l => l.Text.Trim().Split(' ')[0])
            .ToList();

        commands.ShouldContain("selftest");
        commands.ShouldContain("objects");
        commands.ShouldAllBe(c => !c.Contains("init") && !c.Contains("pin") && !c.Contains("delete") && !c.Contains("destroy"));
        (await terminal.RunAsync("inittoken 0")).Text().ShouldContain("Unknown command");
    }

    [Theory]
    [InlineData("06082A8648CE3D030107", "P-256")]
    [InlineData("06052B81040022", "P-384")]
    [InlineData("06052B81040023", "P-521")]
    public void CurveNames_ComeFromTheOid(string ecParamsHex, string expected)
    {
        Pkcs11Terminal.CurveName(Convert.FromHexString(ecParamsHex)).ShouldBe(expected);
    }
}

/// <summary>The terminal against a real PKCS #11 library: SoftHSM, directly or through the relay.</summary>
[Collection(Pkcs11TokenCollection.Name)]
public class Pkcs11TerminalSoftHsmTests(SoftHsmToken token) : IClassFixture<SoftHsmToken>
{
    private readonly TestDbContextFactory _db = new();

    private Pkcs11Terminal Terminal() => TerminalFactory.Create(new Pkcs11Options
    {
        TerminalLibraries = [new Pkcs11LibraryEntry { Name = "softhsm", Path = token.LibraryPath! }],
    }, _db);

    private async Task<string> SlotOfTokenAsync(Pkcs11Terminal terminal)
    {
        (await terminal.RunAsync("use softhsm")).Of(TerminalLineKind.Error).ShouldBeEmpty();
        return $"\"{token.Label}\"";
    }

    [SoftHsmFact]
    public async Task Use_Slots_Token_Mechanisms_DescribeTheToken()
    {
        using var terminal = Terminal();

        var use = await terminal.RunAsync("use softhsm");
        use.Of(TerminalLineKind.Error).ShouldBeEmpty();
        use.Text().ShouldContain("Cryptoki version");
        terminal.Prompt.ShouldBe("pkcs11:softhsm> ");

        (await terminal.RunAsync("slots")).Text().ShouldContain($"'{token.Label}'");

        var details = (await terminal.RunAsync($"token \"{token.Label}\"")).Text();
        details.ShouldContain($"Label:");
        details.ShouldContain(token.Label);
        details.ShouldContain("user PIN initialized");
        details.ShouldContain("This is SoftHSM");

        var mechanisms = (await terminal.RunAsync($"mechanisms \"{token.Label}\"")).Text();
        mechanisms.ShouldContain("CKM_ECDSA");
        mechanisms.ShouldContain("CKM_RSA_PKCS_KEY_PAIR_GEN");
    }

    [SoftHsmFact]
    public async Task WrongPin_IsRefused_AndAudited_WithoutThePin()
    {
        using var terminal = Terminal();
        var slot = await SlotOfTokenAsync(terminal);
        const string wrongPin = "not-the-pin-0000";

        var login = await terminal.RunAsync($"login {slot}");
        login.NeedsPin.ShouldBeTrue();
        login.PinPrompt.ShouldContain(token.Label);

        var refused = await terminal.LoginAsync(wrongPin);
        refused.Text().ShouldContain("CKR_PIN_INCORRECT");
        refused.Text().ShouldNotContain(wrongPin);
        terminal.Prompt.ShouldBe("pkcs11:softhsm> ");

        await using var db = _db.CreateDbContext();
        var audit = await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.Pkcs11TerminalLogin);
        audit.Succeeded.ShouldBeFalse();
        audit.EntityName.ShouldBe(token.Label);
        (audit.Detail ?? "").ShouldNotContain(wrongPin);
    }

    [SoftHsmFact]
    public async Task Login_Objects_SelfTest_LeaveNothingBehind()
    {
        using var terminal = Terminal();
        var slot = await SlotOfTokenAsync(terminal);

        (await terminal.RunAsync($"login {slot}")).NeedsPin.ShouldBeTrue();
        var login = await terminal.LoginAsync(token.UserPin);
        login.Of(TerminalLineKind.Error).ShouldBeEmpty();
        login.Text().ShouldNotContain(token.UserPin);
        terminal.Prompt.ShouldBe($"pkcs11:softhsm:{token.Label}> ");

        var selfTest = await terminal.RunAsync("selftest all");
        selfTest.Of(TerminalLineKind.Error).ShouldBeEmpty();
        selfTest.Of(TerminalLineKind.Warning).ShouldBeEmpty();
        var text = selfTest.Text();
        text.ShouldContain("Self-test ECDSA P-256");
        text.ShouldContain("Self-test ECDSA P-384");
        text.ShouldContain("Self-test RSA 2048");
        text.ShouldContain("private key is sensitive, never extractable, and was generated on the token");
        selfTest.Lines.Count(l => l.Text.Contains("signature verified")).ShouldBe(3);
        selfTest.Lines.Count(l => l.Text.Contains("destroyed the temporary key")).ShouldBe(3);

        (await terminal.RunAsync("objects")).Text().ShouldNotContain(Pkcs11Terminal.SelfTestLabelPrefix);

        await using var db = _db.CreateDbContext();
        var events = await db.AuditEvents.OrderBy(e => e.Id).ToListAsync();
        events.Select(e => e.Action).ShouldBe(
            [AuditActions.Pkcs11TerminalLogin, AuditActions.Pkcs11SelfTest, AuditActions.Pkcs11SelfTest, AuditActions.Pkcs11SelfTest]);
        events.ShouldAllBe(e => e.Succeeded);
        events.ShouldAllBe(e => !(e.Detail ?? "").Contains(token.UserPin));

        (await terminal.RunAsync("logout")).Text().ShouldContain("Closed the session");
        terminal.Prompt.ShouldBe("pkcs11:softhsm> ");
    }
}

/// <summary>
/// The terminal on a token Sigyll's signing provider is logged in to. PKCS #11 login belongs to the process, so the
/// terminal shares it instead of asking for a PIN it couldn't check. A token of its own keeps this apart from the
/// PIN tests above.
/// </summary>
[Collection(Pkcs11TokenCollection.Name)]
public class Pkcs11TerminalSharedLoginTests(SoftHsmToken token) : IClassFixture<SoftHsmToken>
{
    private readonly TestDbContextFactory _db = new();

    private Pkcs11Terminal Terminal() => TerminalFactory.Create(new Pkcs11Options
    {
        TerminalLibraries = [new Pkcs11LibraryEntry { Name = "softhsm", Path = token.LibraryPath! }],
    }, _db);

    [SoftHsmFact]
    public async Task Login_SharesTheSigningLogin_WithoutAskingForAPin()
    {
        var provider = token.Provider();
        var key = await provider.GenerateKeyAsync("ECDSA", 256, "nistP256");
        try
        {
            using var terminal = Terminal();
            (await terminal.RunAsync("use softhsm")).Of(TerminalLineKind.Error).ShouldBeEmpty();

            var login = await terminal.RunAsync($"login \"{token.Label}\"");
            login.NeedsPin.ShouldBeFalse();
            login.Of(TerminalLineKind.Warning).ShouldHaveSingleItem().Text.ShouldContain("No PIN was asked for or checked");
            terminal.Prompt.ShouldBe($"pkcs11:softhsm:{token.Label}> ");

            await using var db = _db.CreateDbContext();
            var audit = await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.Pkcs11TerminalLogin);
            audit.Succeeded.ShouldBeTrue();
            audit.Detail.ShouldNotBeNull().ShouldContain("shared the process's existing login");
        }
        finally
        {
            await provider.DestroyKeyAsync(key.KeyIdentifier);
        }
    }

    [SoftHsmFact]
    public async Task Objects_ShowAttributes_NeverKeyMaterial()
    {
        var provider = token.Provider();
        var key = await provider.GenerateKeyAsync("RSA", 2048);
        try
        {
            using var terminal = Terminal();
            (await terminal.RunAsync("use softhsm")).Of(TerminalLineKind.Error).ShouldBeEmpty();

            var objects = (await terminal.RunAsync($"objects \"{token.Label}\"")).Text();
            objects.ShouldContain("Sigyll is already logged in to this token");
            objects.ShouldContain($"private key  RSA 2048  label \"{key.KeyIdentifier}\"");
            objects.ShouldContain($"public key  RSA 2048  label \"{key.KeyIdentifier}\"");
            objects.ShouldContain("sensitive, not extractable, never extractable, generated on token, sign");

            using var publicKey = (RSA)await provider.GetPublicKeyAsync(key);
            var modulus = Convert.ToHexString(publicKey.ExportParameters(false).Modulus!);
            objects.ShouldNotContain(modulus[..32]);
        }
        finally
        {
            await provider.DestroyKeyAsync(key.KeyIdentifier);
        }
    }

    [SoftHsmFact]
    public async Task Terminal_AndSigningProvider_ShareALibrary_WithoutBreakingSigning()
    {
        var provider = token.Provider();
        var key = await provider.GenerateKeyAsync("ECDSA", 256, "nistP256");
        try
        {
            var data = "to be signed"u8.ToArray();
            await provider.SignDataAsync(data, HashAlgorithmName.SHA256, key);

            using (var terminal = Terminal())
            {
                (await terminal.RunAsync("use softhsm")).Of(TerminalLineKind.Error).ShouldBeEmpty();
                (await terminal.RunAsync("slots")).Of(TerminalLineKind.Error).ShouldBeEmpty();
                (await terminal.RunAsync($"login \"{token.Label}\"")).Of(TerminalLineKind.Error).ShouldBeEmpty();
                (await terminal.RunAsync("selftest p256")).Of(TerminalLineKind.Error).ShouldBeEmpty();
                await terminal.RunAsync("logout");
            }

            // The terminal closed its session and never logged out or finalised the library: signing carries on.
            var signature = await provider.SignDataAsync(data, HashAlgorithmName.SHA256, key);
            using var publicKey = (ECDsa)await provider.GetPublicKeyAsync(key);
            publicKey.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence).ShouldBeTrue();
        }
        finally
        {
            await provider.DestroyKeyAsync(key.KeyIdentifier);
        }
    }
}
