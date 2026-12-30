#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Sigyll.Common.Services.Frameworks;
using Sigyll.Common.Services.Issuance;
using Sigyll.Contracts;

namespace Sigyll.Signing.Tests;

/// <summary>
/// Trust frameworks as code: the list of them, a framework's settings read from JSON, which pairs cannot be
/// followed together, and what a trust domain's adopted frameworks tell the issuance gate.
/// </summary>
public class TrustFrameworkTests
{
    // ---- the list ----

    [Fact]
    public void TheFrameworks_AreTheseInThisOrder_EachUnderAnIdThatIsItsOwn()
    {
        TrustFrameworks.All.Select(f => f.Id).ShouldBe(["tefca"]);
        TrustFrameworks.All.Select(f => f.Id).ShouldBeUnique();
        // An id goes into a column 64 long, into exports and the catalogue: short, lower case, no spaces.
        TrustFrameworks.All.ShouldAllBe(f => f.Id.Length > 0 && f.Id.Length <= 64 && f.Id.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-'));
        TrustFrameworks.All.ShouldAllBe(f => f.Name.Length > 0 && f.Description.Length > 0);
    }

    [Fact]
    public void AFramework_IsFoundByItsExactId_AndNoOther()
    {
        TrustFrameworks.Find("tefca").ShouldBeOfType<TefcaFramework>();
        TefcaFramework.FrameworkId.ShouldBe("tefca");
        TrustFrameworks.Find("TEFCA").ShouldBeNull();
        TrustFrameworks.Find(" tefca").ShouldBeNull();
        TrustFrameworks.Find("").ShouldBeNull();
        TrustFrameworks.Find(null).ShouldBeNull();
    }

    [Fact]
    public void AFrameworkConflictsOnlyWithOnesThatExist_AndNeverWithItself()
    {
        foreach (var framework in TrustFrameworks.All)
        {
            framework.ConflictsWith.ShouldNotContain(framework.Id);
            framework.ConflictsWith.ShouldAllBe(id => TrustFrameworks.Find(id) != null);
        }
    }

    [Fact]
    public void EveryFrameworksRules_HaveIdsNoOtherRuleHas_WithItsSettingsAsTheyStart()
    {
        foreach (var framework in TrustFrameworks.All)
        {
            var start = framework.ReadSettings(null);
            start.Usable.ShouldBeTrue();
            start.Json.ShouldBe(TrustFramework.NoSettings);
            framework.Rules(start.Settings!).ShouldAllBe(rule => IssuanceGate.Rules.All(own => own.Id != rule.Id));
        }
    }

    // ---- TEFCA's settings ----

    [Theory]
    [InlineData(null, null, "{}")]
    [InlineData("", null, "{}")]
    [InlineData("   ", null, "{}")]
    [InlineData("{}", null, "{}")]
    [InlineData("""{"exchangePurposeQueryParameter":null}""", null, "{}")]
    [InlineData("""{"exchangePurposeQueryParameter":"  "}""", null, "{}")]
    [InlineData("""{"exchangePurposeQueryParameter":" purpose "}""", "purpose", """{"exchangePurposeQueryParameter":"purpose"}""")]
    [InlineData("""{ "ExchangePurposeQueryParameter" : "xp_code-1.a~" }""", "xp_code-1.a~", """{"exchangePurposeQueryParameter":"xp_code-1.a~"}""")]
    public void TefcaSettings_AreReadTrimmed_WithBlankAsNotSet(string? json, string? parameter, string kept)
    {
        var read = new TefcaFramework().ReadSettings(json);

        read.Usable.ShouldBeTrue(read.Error);
        read.Settings.ShouldBeOfType<TefcaFrameworkSettings>().ExchangePurposeQueryParameter.ShouldBe(parameter);
        read.Json.ShouldBe(kept);
    }

    [Theory]
    [InlineData("a b")]
    [InlineData("a=b")]
    [InlineData("a&b")]
    [InlineData("a#b")]
    [InlineData("a?b")]
    [InlineData("a%20b")]
    [InlineData("a/b")]
    [InlineData("purposé")]
    public void ATefcaQueryParameterName_ThatCouldNotBeOneParameterInAUri_IsRefused(string name)
    {
        var read = new TefcaFramework().CheckSettings(new TefcaFrameworkSettings { ExchangePurposeQueryParameter = name });

        read.Usable.ShouldBeFalse();
        read.Settings.ShouldBeNull();
        read.Json.ShouldBeNull();
        read.Error.ShouldBe("The query parameter name may hold only letters, digits, '-', '.', '_' and '~' (for example: purpose).");
    }

    [Fact]
    public void ATefcaQueryParameterName_HasALongestLength()
    {
        var framework = new TefcaFramework();

        framework.CheckSettings(new TefcaFrameworkSettings { ExchangePurposeQueryParameter = new string('a', 64) }).Usable.ShouldBeTrue();
        framework.CheckSettings(new TefcaFrameworkSettings { ExchangePurposeQueryParameter = new string('a', 65) }).Error
            .ShouldBe("The query parameter name is longer than 64 characters.");
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("\"purpose\"")]
    [InlineData("""{"exchangePurposeQueryParameter":7}""")]
    [InlineData("""{"aSettingFromANewerSigyll":true}""")]
    [InlineData("""{"exchangePurposeQueryParameter":"a","ExchangePurposeQueryParameter":"b"}""")]
    public void SettingsThatAreNotTheFrameworks_AreAnError_NotSettingsLeftAsTheyStart(string json)
    {
        var read = new TefcaFramework().ReadSettings(json);

        read.Usable.ShouldBeFalse();
        read.Error.ShouldBe("The settings of the TEFCA framework cannot be read. They may have been written by a newer Sigyll.");
    }

    [Fact]
    public void CheckingSettings_LeavesTheObjectItWasGivenAsItIs()
    {
        var typed = new TefcaFrameworkSettings { ExchangePurposeQueryParameter = " purpose " };

        var read = new TefcaFramework().CheckSettings(typed);

        typed.ExchangePurposeQueryParameter.ShouldBe(" purpose ");
        read.Settings.ShouldBeOfType<TefcaFrameworkSettings>().ExchangePurposeQueryParameter.ShouldBe("purpose");
    }

    // ---- conflicts ----

    internal sealed class Stub(string id, params string[] conflictsWith) : TrustFramework
    {
        public override string Id => id;
        public override string Name => id.ToUpperInvariant();
        public override string Description => "A framework for a test.";
        public override IReadOnlyCollection<string> ConflictsWith => conflictsWith;
        public override FrameworkSettingsReading ReadSettings(string? json) => new(new object(), NoSettings, null);
        public override FrameworkSettingsReading CheckSettings(object settings) => ReadSettings(null);
        public override IReadOnlyList<IssuanceRule> Rules(object settings) => [];
    }

    [Fact]
    public void TwoFrameworksConflict_WhenEitherNamesTheOther()
    {
        var red = new Stub("red", "blue");
        var blue = new Stub("blue");
        var green = new Stub("green");

        TrustFrameworks.Conflict(red, [green, blue]).ShouldBe(blue);
        TrustFrameworks.Conflict(blue, [green, red]).ShouldBe(red);   // blue does not name red; red names blue
        TrustFrameworks.Conflict(green, [red, blue]).ShouldBeNull();
        TrustFrameworks.Conflict(red, []).ShouldBeNull();
        TrustFrameworks.Conflict(red, [red]).ShouldBeNull();          // never with itself
        TrustFrameworks.ConflictMessage(red, blue)
            .ShouldBe("A trust domain cannot follow the RED framework and the BLUE framework together. Stop using BLUE first.");
    }

    // ---- what a trust domain's rows tell the gate ----

    [Fact]
    public void ATrustDomainThatAdoptedNothing_TellsTheGateOfNoFramework()
    {
        AdoptedFrameworks.None.Known.ShouldBeEmpty();
        AdoptedFrameworks.None.Problems.ShouldBeEmpty();
        AdoptedFrameworks.From([]).Known.ShouldBeEmpty();
        AdoptedFrameworks.None.SettingsOf<TefcaFrameworkSettings>("tefca").ShouldBeNull();
    }

    [Fact]
    public void AnAdoptedFramework_ComesWithItsSettingsThere_AndItsRules()
    {
        var adopted = AdoptedFrameworks.From([("tefca", """{"exchangePurposeQueryParameter": "purpose"}""")]);

        adopted.Problems.ShouldBeEmpty();
        var tefca = adopted.Known.ShouldHaveSingleItem();
        tefca.Framework.ShouldBeOfType<TefcaFramework>();
        tefca.Rules.Select(r => r.Id).ShouldBe(["exchange-purpose-listed", "exchange-purposes", "exchange-purpose-required"]);
        adopted.SettingsOf<TefcaFrameworkSettings>("tefca").ShouldNotBeNull().ExchangePurposeQueryParameter.ShouldBe("purpose");
    }

    [Fact]
    public void WhatCannotBeApplied_IsAProblem_AndIsNotAmongTheKnown()
    {
        var adopted = AdoptedFrameworks.From([("zz-unknown", "{}"), ("tefca", "not json")]);

        adopted.Known.ShouldBeEmpty();
        adopted.SettingsOf<TefcaFrameworkSettings>("tefca").ShouldBeNull();
        // Which is told apart from not adopted at all.
        adopted.ProblemWith("tefca").ShouldNotBeNull();
        AdoptedFrameworks.None.ProblemWith("tefca").ShouldBeNull();
        // In the registry's order, with what this Sigyll does not know last.
        adopted.Problems.ShouldBe(
        [
            "The settings of the TEFCA framework cannot be read. They may have been written by a newer Sigyll.",
            "It adopted a framework this Sigyll does not know ('zz-unknown'); a newer Sigyll may have set it.",
        ]);
    }
}
