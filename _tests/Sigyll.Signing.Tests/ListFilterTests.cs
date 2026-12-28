#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Sigyll.UI.Components.Shared;

namespace Sigyll.Signing.Tests;

public class ListFilterTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void NothingTyped_MatchesEveryRow(string? typed) =>
        ListFilterText.Matches(typed, "UDAP Client").ShouldBeTrue();

    [Fact]
    public void AWord_IsFoundInAnyColumn_WhateverItsCase() =>
        ListFilterText.Matches("rsa", "UDAP Client", "RSA-2048 ECDSA-P384").ShouldBeTrue();

    [Fact]
    public void EveryWordMustBeFound_InAnyOrder_AcrossColumns()
    {
        ListFilterText.Matches("p384 udap", "UDAP Client", "RSA-2048 ECDSA-P384").ShouldBeTrue();
        ListFilterText.Matches("udap ml-dsa", "UDAP Client", "RSA-2048 ECDSA-P384").ShouldBeFalse();
    }

    [Fact]
    public void AColumnWithNothingInIt_IsPassedOver() =>
        ListFilterText.Matches("client", null, "UDAP Client").ShouldBeTrue();

    [Fact]
    public void ARowWithNoText_MatchesOnlyWhenNothingIsTyped()
    {
        ListFilterText.Matches("x").ShouldBeFalse();
        ListFilterText.Matches("").ShouldBeTrue();
    }

    [Theory]
    [InlineData("https://ca.example/certificate-profiles", "q", null)]
    [InlineData("https://ca.example/certificate-profiles?q=udap", "q", "udap")]
    [InlineData("https://ca.example/certificate-profiles?type=Client&q=udap+client", "q", "udap client")]
    [InlineData("https://ca.example/certificate-profiles?q=ML-DSA%2087#top", "q", "ML-DSA 87")]
    [InlineData("https://ca.example/certificate-profiles?q", "q", "")]
    [InlineData("https://ca.example/certificate-profiles?qq=1", "q", null)]
    [InlineData("https://ca.example/certificate-profiles?Q=1", "q", null)]
    public void TheAddress_GivesBackWhatWasPutInIt(string uri, string key, string? expected) =>
        ListFilterAddress.Read(uri, key).ShouldBe(expected);
}
